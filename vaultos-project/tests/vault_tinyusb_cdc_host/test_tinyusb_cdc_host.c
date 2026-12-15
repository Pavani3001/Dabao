/*
 * Batch 3D Stage 7B: HOST tests that compile the REAL TinyUSB CDC class driver
 * (third_party/tinyusb/src/class/cdc/cdc_device.c, included below so its
 * static buffers can be inspected) and the real FIFO (tusb_fifo.c) against a
 * fake usbd/DCD layer, plus the real VaultOS transport (VOSP/1 parser).
 *
 * Fake usbd/DCD, modelled on the sources:
 *   - usbd_edpt_claim/release/xfer: busy/claimed per endpoint as in usbd.c
 *     (claim fails while busy or claimed; xfer requires busy == 0).
 *   - IN xfer copies the buffer into a staging buffer BEFORE returning, as
 *     the Corigine dcd_edpt_xfer() does (memcpy into its app buffer).
 *   - IN completion: busy/claimed cleared, then cdcd_xfer_cb(), exactly as
 *     usbd.c tud_task does for DCD_EVENT_XFER_COMPLETE.
 *   - OUT completion: the bytes are copied into the armed user buffer (epout),
 *     as the Corigine driver copies its staging buffer, then cdcd_xfer_cb().
 *   - SET_CONTROL_LINE_STATE: cdcd_control_xfer_cb SETUP then ACK stages.
 *   - Bus reset: FAILED completion for an armed transfer (Corigine
 *     udc_handle_port_status), then cdcd_reset() and usbd state cleared
 *     (usbd.c configuration_reset); the armed transfer is dropped. Whether
 *     real silicon had already fetched it is a HARDWARE question.
 *
 * Host simulation only. Not a USB, controller or hardware test. Synthetic
 * data only. Built twice: VaultOS scrub settings (1/1) and upstream (0/0).
 */
#include "class/cdc/cdc_device.c"
#include "cb_hooks.h"
#include "vault_cdc_transport.h"
#include <stdio.h>
#include <string.h>

static void dump_host(void);
#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "    failure at line %d: %s\n", __LINE__, #c); dump_host(); return 0; } } while (0)

/* ============================ fake usbd / DCD ============================ */
#define EP_IN    0x82u
#define EP_OUT   0x02u
#define EP_NOTIF 0x81u
#define HOST_CAP 32768u

typedef struct { int busy, claimed; } fep_t;
static struct {
    int mounted, suspended;
    fep_t in, out, notif;
    uint8_t stage[CFG_TUD_CDC_EP_BUFSIZE]; uint32_t stage_len;   /* Corigine IN copy */
    uint8_t *out_buf; uint32_t out_len;                          /* armed OUT */
    uint32_t in_xfers, zlps, bad_xfer, max_xfer, mult64;
    uint32_t max_behind;          /* FIFO bytes seen behind an armed data transfer */
    int host_reading;
    uint8_t host[HOST_CAP]; uint32_t host_n;          /* bytes the host read */
    uint8_t pend[HOST_CAP]; uint32_t pend_n, pend_off; /* host -> device bytes */
    uint32_t cb_fifo_at_complete[64]; uint32_t cb_n;
} F;

static void dump_host(void)
{
    uint32_t n = F.host_n < 160u ? F.host_n : 160u;
    fprintf(stderr, "    host stream: %u bytes; first %u: ", (unsigned)F.host_n, (unsigned)n);
    for (uint32_t i = 0; i < n; i++) {
        uint8_t ch = F.host[i];
        if (ch == '\r') fputs("\\r", stderr); else if (ch == '\n') fputs("\\n", stderr);
        else fputc(ch >= 0x20 && ch < 0x7f ? ch : '.', stderr);
    }
    fputc('\n', stderr);
}
static fep_t *fep(uint8_t a) { return a == EP_IN ? &F.in : a == EP_OUT ? &F.out : &F.notif; }
bool tud_mounted(void) { return F.mounted != 0; }
bool tud_suspended(void) { return F.suspended != 0; }
bool usbd_edpt_claim(uint8_t r, uint8_t a)
{
    fep_t *e = fep(a);
    (void)r;
    if (e->busy || e->claimed) return false;
    e->claimed = 1;
    return true;
}
bool usbd_edpt_release(uint8_t r, uint8_t a)
{
    fep_t *e = fep(a);
    (void)r;
    if (!e->claimed || e->busy) return false;
    e->claimed = 0;
    return true;
}
bool usbd_edpt_xfer(uint8_t r, uint8_t a, uint8_t *buf, uint16_t n)
{
    fep_t *e = fep(a);
    (void)r;
    if (e->busy) { F.bad_xfer++; return false; }       /* usbd.c TU_ASSERT(busy == 0) */
    e->busy = 1;
    if (a == EP_IN) {
        if (n > sizeof(F.stage)) { F.bad_xfer++; n = sizeof(F.stage); }
        if (buf != NULL && n > 0) memcpy(F.stage, buf, n);   /* synchronous copy */
        F.stage_len = n;
        F.in_xfers++;
        if (n == 0) F.zlps++;
        if (n > F.max_xfer) F.max_xfer = n;
        if (n > 0 && (n % 64u) == 0) F.mult64++;
    } else if (a == EP_OUT) {
        F.out_buf = buf; F.out_len = n;
    }
    return true;
}
bool usbd_edpt_open(uint8_t r, tusb_desc_endpoint_t const *d) { (void)r; (void)d; return true; }
bool usbd_open_edpt_pair(uint8_t r, uint8_t const *p, uint8_t c, uint8_t t, uint8_t *o, uint8_t *i)
{ (void)r; (void)p; (void)c; (void)t; (void)o; (void)i; return true; }
bool tud_control_xfer(uint8_t r, tusb_control_request_t const *q, void *b, uint16_t l)
{ (void)r; (void)q; (void)b; (void)l; return true; }
bool tud_control_status(uint8_t r, tusb_control_request_t const *q) { (void)r; (void)q; return true; }

static cdcd_interface_t *P(void) { return &_cdcd_itf[0]; }
static cdcd_epbuf_t *EB(void) { return &_cdcd_epbuf[0]; }
static uint32_t txff_count(void) { return tu_fifo_count(&P()->tx_ff); }
static int all_zero(const void *b, uint32_t n)
{
    const uint8_t *p = (const uint8_t *)b;
    for (uint32_t i = 0; i < n; i++) if (p[i]) return 0;
    return 1;
}
static long find(const uint8_t *h, uint32_t hn, const char *s)
{
    uint32_t n = (uint32_t)strlen(s);
    for (uint32_t i = 0; n <= hn && i + n <= hn; i++) if (memcmp(h + i, s, n) == 0) return (long)i;
    return -1;
}

/* USB device "configured": endpoints assigned, OUT armed (cdcd_open's end) */
static void open_itf(void)
{
    P()->itf_num = 0;
    P()->ep_notify = EP_NOTIF; P()->ep_out = EP_OUT; P()->ep_in = EP_IN;
    F.mounted = 1;
    (void)_prep_out_transaction(0);
}
static void set_dtr(int v)                  /* SET_CONTROL_LINE_STATE, both stages */
{
    tusb_control_request_t q;
    memset(&q, 0, sizeof(q));
    q.bmRequestType_bit.type = TUSB_REQ_TYPE_CLASS;
    q.bmRequestType_bit.recipient = TUSB_REQ_RCPT_INTERFACE;
    q.bRequest = CDC_REQUEST_SET_CONTROL_LINE_STATE;
    q.wValue = (uint16_t)(v ? 3u : 0u);
    q.wIndex = 0;
    (void)cdcd_control_xfer_cb(0, CONTROL_STAGE_SETUP, &q);
    (void)cdcd_control_xfer_cb(0, CONTROL_STAGE_ACK, &q);
}
static void fresh(void)
{
    memset(&F, 0, sizeof(F));
    g_hook_tx_complete = NULL; g_hook_line_state = NULL; g_hook_tx_fifo_count = txff_count;
    cdcd_init();
    cdcd_reset(0);
    open_itf();
}
/* the host completed the armed IN transfer (tud_task processing order) */
static void complete_in(xfer_result_t r)
{
    uint32_t n = r == XFER_RESULT_SUCCESS ? F.stage_len : 0u;
    if (r == XFER_RESULT_SUCCESS && F.host_n + n <= HOST_CAP) {
        memcpy(F.host + F.host_n, F.stage, n);
        F.host_n += n;
    }
    F.in.busy = 0; F.in.claimed = 0;
    (void)cdcd_xfer_cb(0, EP_IN, r, n);
}
/* host -> device bytes into an armed OUT transfer */
static uint32_t host_out(const void *d, uint32_t n)
{
    if (!F.out.busy || F.out_buf == NULL) return 0;
    if (n > F.out_len) n = F.out_len;
    memcpy(F.out_buf, d, n);
    F.out.busy = 0; F.out.claimed = 0;
    (void)cdcd_xfer_cb(0, EP_OUT, XFER_RESULT_SUCCESS, n);
    return n;
}
/* bus reset: the DCD fails the armed transfer, then usbd resets everything */
static void bus_reset(void)
{
    if (F.in.busy) complete_in(XFER_RESULT_FAILED);
    cdcd_reset(0);                          /* configuration_reset -> driver->reset */
    memset(&F.in, 0, sizeof(F.in)); memset(&F.out, 0, sizeof(F.out)); memset(&F.notif, 0, sizeof(F.notif));
    F.stage_len = 0; F.out_buf = NULL;      /* armed transfer dropped (model) */
    F.mounted = 0;
}

/* ============================ FIFO / scrub tests ============================ */
static int t_tx_scrub_after_flush(void)
{
    uint8_t d[300];
    fresh();
    for (int i = 0; i < 300; i++) d[i] = (uint8_t)(0xA0 + i % 50);
    set_dtr(1);
    CHECK(tud_cdc_n_write(0, d, 300) == 300 && txff_count() == 300 && !F.in.busy);
    CHECK(tud_cdc_n_write_flush(0) == 300 && F.in.busy && F.stage_len == 300);
    CHECK(memcmp(F.stage, d, 300) == 0);                         /* DCD got the bytes */
    CHECK(txff_count() == 0);
#if CFG_TUD_CDC_SCRUB
    CHECK(all_zero(P()->tx_ff_buf, sizeof(P()->tx_ff_buf)));    /* FIFO storage */
#else
    CHECK(memcmp(P()->tx_ff_buf, d, 300) == 0);                  /* upstream: kept */
#endif
#if CFG_TUD_CDC_SCRUB && CFG_TUD_CDC_SCRUB_EPIN
    CHECK(all_zero(EB()->epin, sizeof(EB()->epin)));             /* after the sync copy */
#else
    CHECK(memcmp(EB()->epin, d, 300) == 0);
#endif
    return 1;
}
static uint32_t g_seen_fifo[8], g_seen_n;
static void rec_complete(uint32_t cnt) { if (g_seen_n < 8) g_seen_fifo[g_seen_n++] = cnt; }
static int t_tx_unread_kept_then_scrubbed(void)
{
    uint8_t a[400], b[200];
    fresh();
    for (int i = 0; i < 400; i++) a[i] = (uint8_t)(1 + i % 200);
    for (int i = 0; i < 200; i++) b[i] = (uint8_t)(0x40 + i % 60);
    set_dtr(1);
    g_seen_n = 0; g_hook_tx_complete = rec_complete;
    CHECK(tud_cdc_n_write(0, a, 400) == 400 && tud_cdc_n_write_flush(0) == 400 && F.in.busy);
    CHECK(tud_cdc_n_write(0, b, 200) == 200 && tud_cdc_n_write_flush(0) == 0);  /* busy */
    CHECK(txff_count() == 200);
    CHECK(!all_zero(P()->tx_ff_buf, sizeof(P()->tx_ff_buf)));    /* unread: never zeroed */
    complete_in(XFER_RESULT_SUCCESS);                            /* chains b */
    CHECK(g_seen_n == 1 && g_seen_fifo[0] == 200);               /* hook runs BEFORE the chain */
    CHECK(F.in.busy && F.stage_len == 200 && memcmp(F.stage, b, 200) == 0 && txff_count() == 0);
#if CFG_TUD_CDC_SCRUB
    CHECK(all_zero(P()->tx_ff_buf, sizeof(P()->tx_ff_buf)));
#endif
    complete_in(XFER_RESULT_SUCCESS);
    CHECK(F.host_n == 600 && memcmp(F.host, a, 400) == 0 && memcmp(F.host + 400, b, 200) == 0);
    CHECK(F.zlps == 0);
    return 1;
}
static int t_tx_clear_scrubs(void)
{
    uint8_t d[100], e[50];
    fresh();
    memset(d, 0x5A, sizeof(d));
    for (int i = 0; i < 50; i++) e[i] = (uint8_t)(i + 1);
    set_dtr(1);
    F.in.busy = 1;                                    /* endpoint busy: bytes stay queued */
    CHECK(tud_cdc_n_write(0, d, 100) == 100 && txff_count() == 100);
    CHECK(tud_cdc_n_write_clear(0) && txff_count() == 0);
#if CFG_TUD_CDC_SCRUB
    CHECK(all_zero(P()->tx_ff_buf, sizeof(P()->tx_ff_buf)));
#else
    CHECK(P()->tx_ff_buf[0] == 0x5A);                 /* indices only (tusb_fifo.c) */
#endif
    F.in.busy = 0;
    CHECK(tud_cdc_n_write(0, e, 50) == 50 && tud_cdc_n_write_flush(0) == 50);
    CHECK(F.stage_len == 50 && memcmp(F.stage, e, 50) == 0);   /* FIFO still works */
    return 1;
}
static int t_rx_epout_and_fifo_scrub(void)
{
    const char *msg = "UNLOCK 00112233445566778899aabbccddeeff\r\n";
    uint32_t n = (uint32_t)strlen(msg);
    uint8_t got[64];
    fresh();
    set_dtr(1);
    CHECK(F.out.busy && F.out_buf == EB()->epout && F.out_len == CFG_TUD_CDC_EP_BUFSIZE);
    CHECK(host_out(msg, n) == n && tud_cdc_n_available(0) == n);
#if CFG_TUD_CDC_SCRUB
    CHECK(all_zero(EB()->epout, sizeof(EB()->epout)));           /* bytes are in rx_ff */
#else
    CHECK(find(EB()->epout, sizeof(EB()->epout), "00112233") >= 0);
#endif
    CHECK(!F.out.busy);                       /* not re-armed: rx_ff has < 512 free */
    CHECK(tud_cdc_n_read(0, got, 10) == 10 && memcmp(got, msg, 10) == 0);
    CHECK(find(P()->rx_ff_buf, sizeof(P()->rx_ff_buf), "00112233") >= 0);   /* unread: kept */
    CHECK(tud_cdc_n_read(0, got + 10, sizeof(got) - 10) == n - 10 && memcmp(got, msg, n) == 0);
    CHECK(tud_cdc_n_available(0) == 0 && F.out.busy);           /* drained, OUT re-armed */
#if CFG_TUD_CDC_SCRUB
    CHECK(all_zero(P()->rx_ff_buf, sizeof(P()->rx_ff_buf)));
#else
    CHECK(find(P()->rx_ff_buf, sizeof(P()->rx_ff_buf), "00112233") >= 0);
#endif
    /* read_char path (what the transport uses) */
    CHECK(host_out("AB", 2) == 2 && tud_cdc_n_read_char(0) == 'A');
    CHECK(P()->rx_ff_buf[1] == 'B' || P()->rx_ff_buf[(P()->rx_ff.rd_idx) % 512] == 'B');
    CHECK(tud_cdc_n_read_char(0) == 'B' && tud_cdc_n_read_char(0) == -1);
#if CFG_TUD_CDC_SCRUB
    CHECK(all_zero(P()->rx_ff_buf, sizeof(P()->rx_ff_buf)));
#endif
    return 1;
}
static int t_rx_flush_and_reset_scrub(void)
{
    uint8_t d[300];
    fresh();
    memset(d, 0x77, sizeof(d));
    set_dtr(1);
    CHECK(host_out(d, 300) == 300);
    tud_cdc_n_read_flush(0);
    CHECK(tud_cdc_n_available(0) == 0);
#if CFG_TUD_CDC_SCRUB
    CHECK(all_zero(P()->rx_ff_buf, sizeof(P()->rx_ff_buf)));
#endif
    CHECK(host_out(d, 200) == 200);
    F.in.busy = 1;
    CHECK(tud_cdc_n_write(0, d, 120) == 120);
    cdcd_reset(0);                                    /* bus reset path */
    CHECK(tud_cdc_n_available(0) == 0 && txff_count() == 0 && P()->line_state == 0);
#if CFG_TUD_CDC_SCRUB
    CHECK(all_zero(P()->rx_ff_buf, sizeof(P()->rx_ff_buf)) && all_zero(P()->tx_ff_buf, sizeof(P()->tx_ff_buf)));
#else
    CHECK(!all_zero(P()->rx_ff_buf, sizeof(P()->rx_ff_buf)));
#endif
    return 1;
}
/* FIFO regression with wrap-around: data integrity in both directions */
static uint32_t g_lcg = 12345u;
static uint32_t rnd(uint32_t m) { g_lcg = g_lcg * 1103515245u + 12345u; return (g_lcg >> 8) % m; }
static int t_fifo_wrap_integrity(void)
{
    static uint8_t src[20000], dst[20000];
    uint32_t sn = 0, dn = 0, sent = 0;
    fresh();
    set_dtr(1);
    for (uint32_t i = 0; i < sizeof(src); i++) src[i] = (uint8_t)(rnd(251) + 1);
    /* RX: random OUT sizes, random read sizes */
    while (dn < 8000) {
        if (F.out.busy && sn < 8000) { uint32_t k = 1 + rnd(500); if (k > 8000 - sn) k = 8000 - sn; sn += host_out(src + sn, k); }
        uint32_t r = 1 + rnd(97);
        dn += tud_cdc_n_read(0, dst + dn, r);
    }
    CHECK(dn == 8000 && memcmp(src, dst, 8000) == 0);
    /* TX: random writes, completions in between */
    F.host_n = 0;
    while (sent < 9000 || F.in.busy || txff_count()) {
        if (sent < 9000) { uint32_t k = 1 + rnd(300); if (k > 9000 - sent) k = 9000 - sent; sent += tud_cdc_n_write(0, src + sent, k); }
        (void)tud_cdc_n_write_flush(0);
        if (F.in.busy && rnd(2)) complete_in(XFER_RESULT_SUCCESS);
        if (sent >= 9000 && F.in.busy) complete_in(XFER_RESULT_SUCCESS);
    }
    CHECK(F.host_n == 9000 && memcmp(F.host, src, 9000) == 0);
    CHECK(F.bad_xfer == 0);
    return 1;
}
/* upstream ZLP rule is unchanged: a 512-byte transfer with an empty FIFO is
 * followed by a zero-length packet */
static int t_zlp_rule(void)
{
    uint8_t d[512];
    fresh();
    memset(d, 0x31, sizeof(d));
    set_dtr(1);
    CHECK(tud_cdc_n_write(0, d, 512) == 512 && F.in.busy && F.stage_len == 512);  /* auto flush */
    complete_in(XFER_RESULT_SUCCESS);
    CHECK(F.zlps == 1 && F.in.busy && F.stage_len == 0);
    complete_in(XFER_RESULT_SUCCESS);
    CHECK(!F.in.busy && F.host_n == 512);
    return 1;
}
/* a FAILED completion still runs the hook and the chained flush: the
 * semantics the transport gate relies on */
static int t_failed_completion_semantics(void)
{
    uint8_t d[100];
    fresh();
    memset(d, 0x22, sizeof(d));
    set_dtr(1);
    g_seen_n = 0; g_hook_tx_complete = rec_complete;
    CHECK(tud_cdc_n_write(0, d, 60) == 60 && tud_cdc_n_write_flush(0) == 60);
    CHECK(tud_cdc_n_write(0, d, 40) == 40);
    complete_in(XFER_RESULT_FAILED);
    CHECK(g_seen_n == 1 && g_seen_fifo[0] == 40 && F.in.busy && F.stage_len == 40);
    return 1;
}

/* ===================== transport + real CDC (stop-and-wait) ===================== */
static vosp_cdc_t T;
static int o_conn(void *c) { (void)c; return tud_cdc_n_connected(0); }
static uint32_t o_rxa(void *c) { (void)c; return tud_cdc_n_available(0); }
static int32_t o_rxc(void *c) { (void)c; return tud_cdc_n_read_char(0); }
static uint32_t o_txa(void *c) { (void)c; return tud_cdc_n_write_available(0); }
static uint32_t o_txw(void *c, const uint8_t *d, uint32_t n) { (void)c; return tud_cdc_n_write(0, d, n); }
static void o_txf(void *c) { (void)c; (void)tud_cdc_n_write_flush(0); }
static void o_rxf(void *c) { (void)c; tud_cdc_n_read_flush(0); }
static void o_txc(void *c) { (void)c; (void)tud_cdc_n_write_clear(0); }
static const vosp_cdc_ops_t OPS = {NULL, o_conn, o_rxa, o_rxc, o_txa, o_txw, o_txf, o_rxf, o_txc};
static int g_latch_on;
static void h_complete(uint32_t cnt) { (void)cnt; vosp_cdc_tx_complete(&T); }   /* main.c mirror */
static void h_line(int dtr) { if (!dtr && g_latch_on) vosp_cdc_link_down(&T); } /* main.c mirror */
static int g_violations;
static void invariants(void)
{
    /* gate: never any FIFO byte behind an armed data transfer */
    if (T.tx_gate && F.in.busy && F.stage_len > 0 && txff_count() > 0) g_violations++;
    if (F.in.busy && F.stage_len > 0 && txff_count() > F.max_behind) F.max_behind = txff_count();
}
static void host_feed(void)
{
    if (F.pend_off < F.pend_n && F.out.busy) {
        uint32_t k = F.pend_n - F.pend_off;
        if (k > 512) k = 512;
        F.pend_off += host_out(F.pend + F.pend_off, k);
    }
}
static void step(void)                       /* one main-loop iteration */
{
    host_feed();
    if (F.host_reading && F.in.busy) complete_in(XFER_RESULT_SUCCESS);   /* tud_task */
    invariants();
    vosp_cdc_poll(&T);
    invariants();
}
static int quiet(void)
{
    return T.tx_count == 0 && txff_count() == 0 && !F.in.busy && F.pend_off == F.pend_n &&
           tud_cdc_n_available(0) == 0;
}
static void drain(void) { for (int i = 0; i < 5000 && !quiet(); i++) step(); }
static void host_queue(const char *s)
{
    uint32_t n = (uint32_t)strlen(s);
    memcpy(F.pend + F.pend_n, s, n);
    F.pend_n += n;
}
static void world(int gate)
{
    fresh();
    g_hook_tx_complete = h_complete; g_hook_line_state = h_line; g_latch_on = 1;
    g_violations = 0;
    (void)vosp_cdc_init(&T, &OPS);
    (void)vosp_cdc_set_tx_gate(&T, gate);
    set_dtr(1);
    F.host_reading = 1;
    step(); step();
}
static const char *BURST = "HELP\r\nSTATUS\r\nHELP\r\nFOO\r\nHELP\r\nSTATUS\r\nHELP\r\nUNLOCK 0011\r\nHELP\r\n";

static int t_gate_stream_equivalence(void)
{
    static uint8_t ref[HOST_CAP];
    uint32_t refn, ung_behind, ung_zlp;
    world(0);
    host_queue(BURST); drain();
    CHECK(quiet() && F.host_n > 1500);       /* several transfers' worth */
    memcpy(ref, F.host, F.host_n); refn = F.host_n;
    ung_behind = F.max_behind; ung_zlp = F.zlps;
    world(1);
    host_queue(BURST); drain();
    CHECK(quiet() && F.host_n == refn && memcmp(F.host, ref, refn) == 0);   /* same bytes, same order */
    CHECK(g_violations == 0 && F.max_behind == 0);           /* nothing ever behind a transfer */
    CHECK(F.zlps == 0 && F.mult64 == 0 && F.max_xfer <= VOSP_CDC_TX_CHUNK);
    CHECK(T.tx_arms == F.in_xfers && T.tx_completions == F.in_xfers && T.tx_inflight == 0);
    CHECK(F.bad_xfer == 0);
    /* model check: the ungated transport does queue bytes behind a transfer */
    CHECK(ung_behind > 0);
    (void)ung_zlp;
    return 1;
}
static int t_gate_slow_host_and_wrap(void)
{
    static uint8_t ref[HOST_CAP];
    uint32_t refn;
    world(0);
    for (int i = 0; i < 6; i++) host_queue(BURST);
    drain(); memcpy(ref, F.host, F.host_n); refn = F.host_n;
    world(1);
    for (int i = 0; i < 6; i++) host_queue(BURST);
    for (int i = 0; i < 20000 && !quiet(); i++) { F.host_reading = (i % 3) == 0; step(); }
    F.host_reading = 1; drain();
    CHECK(quiet() && F.host_n == refn && memcmp(F.host, ref, refn) == 0);
    CHECK(g_violations == 0 && F.zlps == 0 && F.mult64 == 0);
    CHECK(T.responses_dropped == 0 && T.tx_errors == 0);
    return 1;
}
/* stall with output queued: one transfer armed, the rest stays in the
 * (zeroable) transport queue, not in the TinyUSB FIFO */
static int arm_and_stall(void)
{
    world(1);
    F.host_reading = 0;
    host_queue("HELP\r\nHELP\r\n");
    for (int i = 0; i < 6; i++) step();
    return F.in.busy && F.stage_len > 0 && F.stage_len <= VOSP_CDC_TX_CHUNK && txff_count() == 0 &&
           T.tx_count > 0 && T.tx_inflight == 1;
}
static int t_gate_disconnect_in_flight_host_stops(void)
{
    uint8_t armed[512];
    uint32_t armed_n, st0;
    CHECK(arm_and_stall());
    memcpy(armed, F.stage, F.stage_len); armed_n = F.stage_len;
    set_dtr(0);                                   /* host closes: ACK -> latch + clear */
    step(); step();
    CHECK(T.tx_count == 0 && txff_count() == 0 && T.was_connected == 0);
    for (uint32_t i = 0; i < VOSP_CDC_TX_QUEUE; i++) CHECK(T.tx[i] == 0);
#if CFG_TUD_CDC_SCRUB
    CHECK(all_zero(P()->tx_ff_buf, sizeof(P()->tx_ff_buf)) && all_zero(EB()->epin, sizeof(EB()->epin)));
#endif
    CHECK(F.in.busy && F.stage_len == armed_n && T.tx_inflight == 1);   /* R-USB1: not cancelled */
    /* new session, host reads again */
    F.host_n = 0;
    set_dtr(1);
    st0 = T.sessions;
    host_queue("STATUS\r\n");
    F.host_reading = 1;
    drain();
    CHECK(T.sessions == st0 + 1);
    /* the stale armed transfer arrives first (R-USB1 residual, <= one chunk),
     * then only the new session's own reply */
    CHECK(F.host_n > armed_n && memcmp(F.host, armed, armed_n) == 0);
    CHECK(find(F.host + armed_n, F.host_n - armed_n, "OK STATUS") == 0);
    CHECK(find(F.host + armed_n, F.host_n - armed_n, "HELP") < 0);     /* nothing else old */
    CHECK(g_violations == 0);
    return 1;
}
/* R-USB3 as modelled in the TX-path suite: the completion is processed in the
 * same tud_task as the DTR-drop ACK, before it */
static int t_gate_completion_before_ack_no_chain(void)
{
    uint32_t armed_n;
    CHECK(arm_and_stall());
    armed_n = F.stage_len;
    F.host_n = 0;
    complete_in(XFER_RESULT_SUCCESS);             /* host read it, then closed */
    CHECK(!F.in.busy && txff_count() == 0);       /* nothing chained */
    set_dtr(0);
    step(); step(); step();
    CHECK(F.host_n == armed_n && !F.in.busy && T.tx_count == 0);   /* only the in-flight chunk */
    return 1;
}
/* the SETUP->ACK window the model above does not cover: a main-loop pass with
 * DTR still set can arm one more chunk. Bounded to one transfer. */
static int t_gate_setup_ack_window_bound(void)
{
    uint32_t first;
    CHECK(arm_and_stall());
    first = F.stage_len;
    F.host_n = 0;
    complete_in(XFER_RESULT_SUCCESS);
    vosp_cdc_poll(&T);                            /* DTR ACK not processed yet */
    CHECK(F.in.busy && F.stage_len > 0 && F.stage_len <= VOSP_CDC_TX_CHUNK && txff_count() == 0);
    set_dtr(0);
    step();
    F.host_reading = 1;
    for (int i = 0; i < 20; i++) step();
    CHECK(F.host_n <= first + VOSP_CDC_TX_CHUNK);  /* at most ONE extra chunk */
    CHECK(T.tx_count == 0 && txff_count() == 0 && !F.in.busy);
    return 1;
}
static int t_gate_bus_reset_and_remount(void)
{
    CHECK(arm_and_stall());
    F.host_n = 0;
    bus_reset();                                  /* FAILED completion -> hook */
    CHECK(T.tx_inflight == 0);
    step(); step();                               /* not mounted: disconnect */
    CHECK(T.was_connected == 0 && T.tx_count == 0 && txff_count() == 0);
#if CFG_TUD_CDC_SCRUB
    CHECK(all_zero(P()->tx_ff_buf, sizeof(P()->tx_ff_buf)) && all_zero(P()->rx_ff_buf, sizeof(P()->rx_ff_buf)));
    CHECK(all_zero(EB()->epin, sizeof(EB()->epin)) && all_zero(EB()->epout, sizeof(EB()->epout)));
#endif
    open_itf(); vosp_cdc_tx_reset(&T);            /* tud_mount_cb mirror */
    set_dtr(1);
    host_queue("STATUS\r\n");
    F.host_reading = 1;
    drain();
    CHECK(find(F.host, F.host_n, "OK STATUS") == 0 && find(F.host, F.host_n, "HELP") < 0);
    CHECK(g_violations == 0);
    return 1;
}
/* reconfiguration without any completion event (SET_CONFIG switch closes the
 * endpoints, usbd.c): the gate would stay shut without tx_reset on mount */
static int t_gate_reconfig_needs_mount_reset(void)
{
    CHECK(arm_and_stall());
    cdcd_reset(0);
    memset(&F.in, 0, sizeof(F.in)); memset(&F.out, 0, sizeof(F.out)); F.stage_len = 0;
    open_itf();
    set_dtr(1);
    F.host_n = 0; F.host_reading = 1;
    host_queue("STATUS\r\n");
    for (int i = 0; i < 50; i++) step();
    CHECK(T.tx_inflight == 1 && F.host_n == 0 && T.tx_count > 0);   /* model check: stuck */
    vosp_cdc_tx_reset(&T);                        /* tud_mount_cb */
    drain();
    CHECK(find(F.host, F.host_n, "OK STATUS") >= 0 && quiet());
    return 1;
}
/* Stage 7C: SET_CONFIG(0), the unmount. usbd.c closes the endpoints and resets
 * CDC (cdcd_reset) with no completion event, then calls tud_umount_cb, which
 * main.c implements as tx_reset + link_down. The remount then works cleanly. */
static int t_gate_unmount_sequence(void)
{
    uint32_t s0;
    CHECK(arm_and_stall());
    s0 = T.sessions;
    cdcd_reset(0);
    memset(&F.in, 0, sizeof(F.in)); memset(&F.out, 0, sizeof(F.out)); memset(&F.notif, 0, sizeof(F.notif));
    F.stage_len = 0; F.out_buf = NULL; F.mounted = 0;     /* endpoints closed: armed chunk dropped (model) */
    vosp_cdc_tx_reset(&T);                                /* tud_umount_cb mirror */
    vosp_cdc_link_down(&T);
    CHECK(T.tx_inflight == 0 && txff_count() == 0);
    step(); step();
    CHECK(T.was_connected == 0 && T.tx_count == 0 && txff_count() == 0 && !F.in.busy);
    for (uint32_t i = 0; i < VOSP_CDC_TX_QUEUE; i++) CHECK(T.tx[i] == 0);
#if CFG_TUD_CDC_SCRUB
    CHECK(all_zero(P()->tx_ff_buf, sizeof(P()->tx_ff_buf)) && all_zero(P()->rx_ff_buf, sizeof(P()->rx_ff_buf)));
    CHECK(all_zero(EB()->epin, sizeof(EB()->epin)) && all_zero(EB()->epout, sizeof(EB()->epout)));
#endif
    open_itf(); vosp_cdc_tx_reset(&T);                    /* tud_mount_cb mirror */
    set_dtr(1);
    F.host_n = 0; F.host_reading = 1;
    host_queue("STATUS\r\n");
    drain();
    CHECK(T.sessions == s0 + 1 && find(F.host, F.host_n, "OK STATUS") == 0 && find(F.host, F.host_n, "HELP") < 0);
    CHECK(g_violations == 0 && F.bad_xfer == 0);
    return 1;
}
/* endpoint busy at our flush (unknown transfer, e.g. ZLP): bytes wait in the
 * FIFO, the gate stays shut and only retries the flush, nothing is added */
static int t_gate_endpoint_busy_at_flush(void)
{
    world(1);
    F.host_reading = 0;
    F.in.busy = 1; F.stage_len = 0;               /* a zero-length transfer in flight */
    host_queue("HELP\r\nHELP\r\n");
    for (int i = 0; i < 6; i++) step();
    CHECK(txff_count() > 0 && txff_count() <= VOSP_CDC_TX_CHUNK && T.tx_inflight == 1);
    {
        uint32_t c = txff_count(), arms = T.tx_arms;
        for (int i = 0; i < 5; i++) step();
        CHECK(txff_count() == c && T.tx_arms == arms);           /* nothing added */
    }
    complete_in(XFER_RESULT_SUCCESS);             /* hook sees FIFO bytes: stays shut */
    CHECK(T.tx_inflight == 1 && F.in.busy && F.stage_len > 0 && txff_count() == 0);
    F.host_reading = 1; drain();
    CHECK(quiet() && T.tx_inflight == 0 && find(F.host, F.host_n, "OK HELP") >= 0);
    return 1;
}
static int t_gate_failed_completion_mid_session(void)
{
    CHECK(arm_and_stall());
    complete_in(XFER_RESULT_FAILED);              /* bytes lost by the controller */
    CHECK(T.tx_inflight == 0);
    F.host_reading = 1; drain();
    CHECK(quiet() && find(F.host, F.host_n, "OK HELP") >= 0);
    return 1;
}
/* received secrets do not linger in TinyUSB buffers once consumed */
static int t_rx_secret_not_retained(void)
{
    world(1);
    host_queue("UNLOCK 0011223344556677\r\n");      /* synthetic; within VOSP/1 token limits */
    drain();
    /* any VOSP/1 rejection; the argument is never echoed */
    CHECK(find(F.host, F.host_n, "ERR ") == 0 && find(F.host, F.host_n, "00112233") < 0);
#if CFG_TUD_CDC_SCRUB
    CHECK(find(P()->rx_ff_buf, sizeof(P()->rx_ff_buf), "00112233") < 0);
    CHECK(find(EB()->epout, sizeof(EB()->epout), "00112233") < 0);
#else
    CHECK(find(P()->rx_ff_buf, sizeof(P()->rx_ff_buf), "00112233") >= 0);   /* upstream */
#endif
    return 1;
}
/* repeated DTR toggles and disconnects with the gate on */
static int t_gate_repeated_disconnects(void)
{
    world(1);
    for (int r = 0; r < 20; r++) {
        F.host_reading = (r % 2) == 0;
        host_queue("HELP\r\nSTATUS\r\n");
        for (int i = 0; i < 3; i++) step();
        set_dtr(0); step();
        set_dtr(1); step();
        CHECK(g_violations == 0 && txff_count() <= VOSP_CDC_TX_CHUNK);
    }
    F.host_reading = 1; F.pend_off = F.pend_n;
    tud_cdc_n_read_flush(0);
    drain();
    F.host_n = 0;
    host_queue("STATUS\r\n"); drain();
    CHECK(quiet() && find(F.host, F.host_n, "OK STATUS") >= 0 && g_violations == 0);
    return 1;
}

static int runt(const char *name, int (*fn)(void))
{
    int ok = fn();
    printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
    return ok;
}
int main(void)
{
    int p = 0, n = 0;
#define T_(name, fn) do { n++; p += runt(name, fn); } while (0)
    printf("HOST tests: real TinyUSB CDC + FIFO, fake usbd/DCD, scrub=%d epin=%d\n",
           CFG_TUD_CDC_SCRUB, CFG_TUD_CDC_SCRUB_EPIN);
    T_("U1 TX FIFO and epin after flush", t_tx_scrub_after_flush);
    T_("U2 unread TX bytes kept; hook before chained flush; scrub when empty", t_tx_unread_kept_then_scrubbed);
    T_("U3 write_clear zeroes storage; FIFO still works", t_tx_clear_scrubs);
    T_("U4 epout and RX FIFO after consumption (read and read_char)", t_rx_epout_and_fifo_scrub);
    T_("U5 read_flush and bus-reset cdcd_reset", t_rx_flush_and_reset_scrub);
    T_("U6 FIFO wrap-around integrity, both directions", t_fifo_wrap_integrity);
    T_("U7 upstream ZLP rule unchanged", t_zlp_rule);
    T_("U8 FAILED completion runs the hook and the chained flush", t_failed_completion_semantics);
    T_("G1 gate: same byte stream as ungated, no FIFO byte behind a transfer, no ZLP", t_gate_stream_equivalence);
    T_("G2 gate: slow host, many responses, queue wrap", t_gate_slow_host_and_wrap);
    T_("G3 gate: disconnect in flight, host stops: one stale chunk only (R-USB1)", t_gate_disconnect_in_flight_host_stops);
    T_("G4 gate: completion before DTR ACK: nothing chained (R-USB3)", t_gate_completion_before_ack_no_chain);
    T_("G5 gate: SETUP->ACK window: at most one more chunk", t_gate_setup_ack_window_bound);
    T_("G6 gate: bus reset and remount", t_gate_bus_reset_and_remount);
    T_("G7 gate: reconfiguration needs the mount reset", t_gate_reconfig_needs_mount_reset);
    T_("G8 gate: endpoint busy at flush: wait, add nothing", t_gate_endpoint_busy_at_flush);
    T_("G9 gate: FAILED completion mid-session", t_gate_failed_completion_mid_session);
    T_("G10 received secret not retained in RX buffers", t_rx_secret_not_retained);
    T_("G11 gate: repeated disconnects and DTR toggles", t_gate_repeated_disconnects);
    T_("G12 gate: unmount (SET_CONFIG 0) then remount", t_gate_unmount_sequence);
    printf("%d/%d tests passed\n", p, n);
    return p == n ? 0 : 1;
}
