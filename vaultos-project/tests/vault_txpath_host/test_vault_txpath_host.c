/*
 * Batch 3D Stage 2: HOST regression tests for the USB TX path and the F1
 * queue-clear behaviour. TEST HARNESS ONLY: no firmware file is changed.
 *
 * The real firmware wiring (vault_app.c, transport, VOSP/2, session, store,
 * meta, format, presence, repair) runs against a THREE-STAGE fake CDC device
 * modelled on the TinyUSB / Corigine sources in third_party/tinyusb:
 *
 *   app TX ring (vosp_cdc_t.tx, real code)
 *     -> stage 2: 512-byte TX FIFO  (cdc_device.c tx_ff, CFG_TUD_CDC_TX_BUFSIZE)
 *          tx_write  = tud_cdc_n_write: copies min(n, free) (tu_fifo_write_n),
 *                      then flushes itself once the FIFO holds >= 512 bytes
 *                      (BULK_PACKET_SIZE at high speed, cdc_device.c:251-263)
 *          tx_flush  = tud_cdc_n_write_flush: no-op while the IN endpoint is
 *                      claimed/busy; else moves up to 512 bytes to the
 *                      endpoint buffer and starts a transfer (:267-290)
 *          tx_clear  = tud_cdc_n_write_clear -> tu_fifo_clear: resets the
 *                      indices ONLY; memory is not zeroed (tusb_fifo.c:895)
 *          DTR low   = FIFO becomes overwritable (cdc_device.c:484-488)
 *     -> stage 3: in-flight endpoint buffer, up to 512 bytes (epin +
 *          Corigine staging copy, dcd_corigine_udc.c:1399). tx_clear CANNOT
 *          touch it. It is released only when the host has read it all; the
 *          completion then chains the next flush (cdcd_xfer_cb :551-566).
 *          A DTR change never aborts it; only a bus reset would
 *          (dcd_corigine_udc.c:836-846), which these tests do not model.
 *     -> host delivery, modelled separately: the host reads the endpoint
 *          only while it issues IN tokens. After a port close the host may
 *          either keep reading (in-flight bytes go to the CLOSING session) or
 *          stop (bytes stay armed and reach the NEXT session). Both outcomes
 *          are tested; neither is assumed to be what real hosts do.
 *
 * No FIFO-occupancy API is added: the firmware sees only the existing ops.
 *
 * Batch 3D Stage 7B: the fake now also models (a) tud_cdc_tx_complete_cb,
 * called on every IN completion BEFORE the chained flush, (b) TinyUSB's ZLP
 * rule (a transfer that is a multiple of 512 with an empty FIFO is followed by
 * a zero-length packet) and (c) the VaultOS CFG_TUD_CDC_SCRUB setting (FIFO
 * storage zeroed when it is emptied or cleared). These three behaviours are
 * verified against the REAL cdc_device.c in tests/vault_tinyusb_cdc_host.
 * Tests run in the firmware configuration (stop-and-wait gate on) unless
 * marked [ungated mode]; those keep the pre-7B expectations for the transport's
 * ungated mode, whose Option A/B and R3-1 logic is unchanged.
 *
 * Result kinds: CHECK = hard requirement (must hold today). KNOWN = the
 * desired property from the Stage 1 audit that the CURRENT firmware does not
 * meet; it is recorded as XFAIL. If a KNOWN property starts to hold, it is
 * reported as XPASS and the suite fails, so expectations get reviewed.
 *
 * Host simulation only. Not a USB, TinyUSB or hardware test. Synthetic
 * secrets only.
 */
#include "vault_app.h"
#include "vault_keys.h"
#include "aes_reference.h"
#include "trng_reference.h"
#include "hmac_sha256_reference.h"
#include "sim_rram.h"
#include <stdio.h>
#include <string.h>

#if defined(VAULTOS_SIM_ERASED_FF)
#error "this suite must use firmware presence rules"
#endif

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "    failure at line %d: %s\n", __LINE__, #c); return 0; } } while (0)

static int g_xfail, g_xpass;
#define KNOWN(cond, id, text) do { if (cond) { g_xpass++; \
    printf("    XPASS %s: %s (expected to fail today; review)\n", id, text); } \
    else { g_xfail++; printf("    XFAIL %s: %s\n", id, text); } } while (0)

/* ======================= three-stage fake CDC ======================= */
#define FF_DEPTH  512u      /* CFG_TUD_CDC_TX_BUFSIZE */
#define EP_BUF    512u      /* CFG_TUD_CDC_EP_BUFSIZE / UDC_APP_BUF_LEN */
#define BULK_PKT  512u      /* BULK_PACKET_SIZE, high speed */
#define RX_DEPTH  512u      /* CFG_TUD_CDC_RX_BUFSIZE */
#define HOST_CAP  65536u

static struct {
    int ready, dtr, overwritable;
    uint8_t rx[RX_DEPTH]; uint32_t rx_rd, rx_n;
    uint8_t ff[FF_DEPTH]; uint32_t ff_rd, ff_n;
    uint8_t ep[EP_BUF]; uint32_t ep_len, ep_off; int ep_busy, ep_done;
    int host_reading, to_old; uint32_t host_rate;
    uint8_t cur[HOST_CAP]; uint32_t cur_n;     /* current host session */
    uint8_t old[HOST_CAP]; uint32_t old_n;     /* bytes read after the port closed */
    int art_zero; uint32_t art_limit;          /* ARTIFICIAL write behaviour (T9) */
    uint32_t tx_clear_calls, write_calls, flush_calls, xfers, writes_disconnected;
    /* Stage 4C: SET_CONTROL_LINE_STATE ACKs are events processed inside
     * usb_task() (= tud_task), where TinyUSB sets line_state and then calls
     * tud_cdc_line_state_cb (cdc_device.c:481-493). host_port_open is the
     * host's view and is separate from the device-side DTR. */
    int host_port_open;
    int ls_q[8]; uint32_t ls_n;
    int ls_first;                              /* process line-state before a completion */
    int ls_hook_on;                            /* run the main.c callback mirror */
    /* Stage 7B: tud_cdc_tx_complete_cb mirror (main.c) and the ZLP rule */
    int txc_hook_on;                           /* call vault_app_tx_complete */
    uint32_t zlps, max_behind, data_xfers;     /* max_behind: FIFO bytes behind an armed transfer */
    int scrub;                                 /* CFG_TUD_CDC_SCRUB (firmware: 1) */
} U;
/* Stage 7B: 1 = firmware configuration (stop-and-wait gate on, set in boot());
 * 0 = the ungated transport mode, kept for the legacy model checks */
static int g_gate = 1;

static uint32_t ep_flush(void)                 /* tud_cdc_n_write_flush */
{
    uint32_t n, i;
    U.flush_calls++;
    if (!U.ready || U.ff_n == 0 || U.ep_busy) return 0;   /* tud_ready / claim */
    n = U.ff_n < EP_BUF ? U.ff_n : EP_BUF;
    for (i = 0; i < n; i++) U.ep[i] = U.ff[(U.ff_rd + i) % FF_DEPTH];
    U.ff_rd = (U.ff_rd + n) % FF_DEPTH;
    U.ff_n -= n;
    if (U.scrub && U.ff_n == 0) memset(U.ff, 0, sizeof(U.ff));     /* CDCD_SCRUB_IF_EMPTY */
    U.ep_len = n; U.ep_off = 0; U.ep_busy = 1; U.ep_done = 0; U.xfers++; U.data_xfers++;
    return n;
}
static uint32_t ff_write(const uint8_t *d, uint32_t n)     /* tu_fifo_write_n */
{
    uint32_t i;
    if (U.overwritable) {          /* simplified: newest bytes win (never expected) */
        if (n > FF_DEPTH) { d += n - FF_DEPTH; n = FF_DEPTH; }
        while (n > FF_DEPTH - U.ff_n) { U.ff_rd = (U.ff_rd + 1) % FF_DEPTH; U.ff_n--; }
    } else if (n > FF_DEPTH - U.ff_n) {
        n = FF_DEPTH - U.ff_n;
    }
    for (i = 0; i < n; i++) U.ff[(U.ff_rd + U.ff_n + i) % FF_DEPTH] = d[i];
    U.ff_n += n;
    return n;
}
static int u_connected(void *c) { (void)c; return U.ready && U.dtr; }    /* tud_cdc_n_connected */
static uint32_t u_rx_avail(void *c) { (void)c; return U.rx_n; }
static int32_t u_rx_char(void *c)
{
    int32_t v;
    (void)c;
    if (U.rx_n == 0) return -1;
    v = U.rx[U.rx_rd];
    U.rx_rd = (U.rx_rd + 1) % RX_DEPTH;
    U.rx_n--;
    if (U.scrub && U.rx_n == 0) memset(U.rx, 0, sizeof(U.rx));
    return v;
}
static uint32_t u_tx_avail(void *c) { (void)c; return FF_DEPTH - U.ff_n; }  /* tu_fifo_remaining */
static uint32_t u_tx_write(void *c, const uint8_t *d, uint32_t n)          /* tud_cdc_n_write */
{
    (void)c;
    U.write_calls++;
    if (!U.dtr) U.writes_disconnected++;
    if (U.art_zero) return 0;                              /* ARTIFICIAL */
    if (U.art_limit && n > U.art_limit) n = U.art_limit;   /* ARTIFICIAL */
    n = ff_write(d, n);
    if (U.ff_n >= BULK_PKT) (void)ep_flush();
    return n;
}
static void u_tx_flush(void *c) { (void)c; (void)ep_flush(); }
static void u_rx_flush(void *c)                 /* indices; storage too with the scrub */
{
    (void)c; U.rx_rd = 0; U.rx_n = 0;
    if (U.scrub) memset(U.rx, 0, sizeof(U.rx));
}
static void u_tx_clear(void *c)
{
    (void)c; U.tx_clear_calls++; U.ff_rd = 0; U.ff_n = 0;
    if (U.scrub) memset(U.ff, 0, sizeof(U.ff));
}
static const vosp_cdc_ops_t OPS = {NULL, u_connected, u_rx_avail, u_rx_char, u_tx_avail,
                                   u_tx_write, u_tx_flush, u_rx_flush, u_tx_clear};

static void set_dtr(int v);
static void main_line_state_cb(int dtr);       /* mirror of main.c, defined below */
static void process_line_state(void)
{
    for (uint32_t i = 0; i < U.ls_n; i++) {
        set_dtr(U.ls_q[i]);                    /* line_state, then the callback */
        if (U.ls_hook_on) main_line_state_cb(U.ls_q[i]);
    }
    U.ls_n = 0;
}
/* device-side USB task: transfer completion releases the endpoint and chains a
 * flush; queued line-state ACKs are processed before or after it */
static void main_tx_complete_cb(void);         /* mirror of main.c, defined below */
static void usb_task(void)
{
    if (U.ls_first) process_line_state();
    if (U.ep_busy && U.ep_done) {
        uint32_t x = U.ep_len;
        U.ep_busy = 0; U.ep_done = 0;
        if (U.txc_hook_on) main_tx_complete_cb();   /* tud_cdc_tx_complete_cb, before the flush */
        if (ep_flush() == 0 && U.ff_n == 0 && x != 0 && (x % BULK_PKT) == 0) {
            U.ep_len = 0; U.ep_off = 0; U.ep_busy = 1; U.ep_done = 0; U.zlps++;   /* ZLP */
        }
    }
    process_line_state();
}
/* host side */
static void host_step(void)
{
    uint32_t n;
    if (!U.host_reading || !U.ep_busy || U.ep_done) return;
    if (U.ep_len == 0) { U.ep_done = 1; return; }          /* zero-length packet */
    n = U.ep_len - U.ep_off;
    if (n > U.host_rate) n = U.host_rate;
    if (U.to_old) { memcpy(U.old + U.old_n, U.ep + U.ep_off, n); U.old_n += n; }
    else          { memcpy(U.cur + U.cur_n, U.ep + U.ep_off, n); U.cur_n += n; }
    U.ep_off += n;
    if (U.ep_off == U.ep_len) U.ep_done = 1;
}
static void set_dtr(int v) { U.dtr = v; U.overwritable = !v; }
static uint32_t host_send(const void *d, uint32_t n)
{
    const uint8_t *p = (const uint8_t *)d;
    uint32_t i = 0;
    if (!U.host_port_open) return 0;            /* port closed: the host cannot write */
    while (i < n && U.rx_n < RX_DEPTH) { U.rx[(U.rx_rd + U.rx_n) % RX_DEPTH] = p[i++]; U.rx_n++; }
    return i;
}
static void host_str(const char *s) { (void)host_send(s, (uint32_t)strlen(s)); }
#define CLOSE_HOST_READS_ON 1   /* outcome A: in-flight bytes reach the closing session */
#define CLOSE_HOST_STOPS    2   /* outcome B: in-flight bytes stay armed */
static void queue_line_state(int dtr) { if (U.ls_n < 8) U.ls_q[U.ls_n++] = dtr; }
static void host_close(int outcome)
{
    U.host_port_open = 0;
    queue_line_state(0);                       /* the device sees it in the next usb_task */
    if (outcome == CLOSE_HOST_READS_ON) { U.to_old = 1; U.host_reading = 1; }
    else { U.host_reading = 0; }
}
static void host_open(void)
{
    U.to_old = 0; U.cur_n = 0; U.host_reading = 1; U.host_port_open = 1;
    queue_line_state(1);
}
static void stall(void) { U.host_reading = 0; }
static void resume(void) { U.host_reading = 1; }

/* ======================= firmware world ======================= */
static vault_app_t A;
static vault_backend_t be;
static uint32_t NOW;
static uint8_t g_seed;
static uint32_t nowf(void *c) { (void)c; return NOW; }
static int ent(void *c, uint8_t *o, uint32_t n) { (void)c; g_seed++; for (uint32_t i = 0; i < n; i++) o[i] = (uint8_t)(g_seed * 41u + i * 13u + 3u); return 0; }
static char MHEX[65], IDHEX[33], SALTHEX[65];          /* SYNTHETIC values only */
static void hexs(char *o, const uint8_t *b, int n) { for (int i = 0; i < n; i++) sprintf(o + 2 * i, "%02x", b[i]); }

/* Mirror of main.c tud_cdc_line_state_cb (VOSP/2 build): latch on a DTR drop. */
static void main_line_state_cb(int dtr) { if (!dtr) vault_app_link_down(&A); }
/* Stage 7B mirror of main.c tud_cdc_tx_complete_cb */
static void main_tx_complete_cb(void) { vault_app_tx_complete(&A); }
static void track(void) { if (U.ep_busy && U.ep_len > 0 && U.ff_n > U.max_behind) U.max_behind = U.ff_n; }
static void step(void) { host_step(); usb_task(); track(); vault_app_poll(&A); track(); }
static void steps(int n) { for (int i = 0; i < n; i++) step(); }
static int quiet(void) { return A.cdc.tx_count == 0 && U.ff_n == 0 && !U.ep_busy && U.rx_n == 0; }
static void drain(void) { for (int i = 0; i < 4000 && !quiet(); i++) step(); }

static long find(const uint8_t *h, uint32_t hn, const char *needle)
{
    uint32_t n = (uint32_t)strlen(needle);
    for (uint32_t i = 0; n <= hn && i <= hn - n; i++) if (memcmp(h + i, needle, n) == 0) return (long)i;
    return -1;
}
static uint32_t count_finals(const uint8_t *b, uint32_t n)
{
    uint32_t c = 0, s = 0;
    for (uint32_t i = 0; i + 1 < n; i++) {
        if (b[i] == '\r' && b[i + 1] == '\n') {
            if ((i - s >= 3 && memcmp(b + s, "OK ", 3) == 0) || (i - s >= 4 && memcmp(b + s, "ERR ", 4) == 0)) c++;
            s = i + 2; i++;
        }
    }
    return c;
}
static int well_formed(const uint8_t *b, uint32_t n)
{
    uint32_t s = 0;
    if (n < 2 || b[n - 2] != '\r' || b[n - 1] != '\n') return 0;
    for (uint32_t i = 0; i + 1 < n; i++) {
        if (b[i] == '\r' && b[i + 1] == '\n') {
            const uint8_t *l = b + s;
            uint32_t len = i - s;
            int ok = (len >= 2 && l[0] == '#' && l[1] == ' ') || (len >= 3 && memcmp(l, "OK ", 3) == 0) ||
                     (len >= 4 && memcmp(l, "ERR ", 4) == 0);
            if (!ok) return 0;
            /* a final line must contain exactly one final keyword (no merge) */
            if (find(l, len, "OK ") > 0 || find(l, len, "ERR ") > 0) return 0;
            s = i + 2; i++;
        }
    }
    return 1;
}
#define NOTICE     VOSP2_DISCARD_NOTICE
#define NOTICE_LEN VOSP2_DISCARD_NOTICE_LEN
static uint32_t count_occ(const uint8_t *b, uint32_t n, const char *needle)
{
    uint32_t c = 0, off = 0;
    long at;
    while (off < n && (at = find(b + off, n - off, needle)) >= 0) { c++; off += (uint32_t)at + 1u; }
    return c;
}
/* well_formed() after removing empty lines (hosts ignore them; VOSP2 rule) */
static int well_formed_ignoring_empty(const uint8_t *b, uint32_t n)
{
    static uint8_t t[HOST_CAP];
    uint32_t tn = 0, s = 0;
    for (uint32_t i = 0; i + 1 < n; i++) {
        if (b[i] == '\r' && b[i + 1] == '\n') {
            if (i > s) { memcpy(t + tn, b + s, i - s + 2); tn += i - s + 2; }
            s = i + 2; i++;
        }
    }
    if (s != n) return 0;                       /* trailing partial line */
    return tn == 0 || well_formed(t, tn);
}
static int ring_zero(void)
{
    for (uint32_t i = 0; i < VOSP_CDC_TX_QUEUE; i++) if (A.cdc.tx[i]) return 0;
    return 1;
}
static int ring_has(const char *s)
{
    for (uint32_t i = 0; i < A.cdc.tx_count; i++) {
        uint32_t k = 0;
        while (s[k] && i + k < A.cdc.tx_count &&
               A.cdc.tx[(A.cdc.tx_head + i + k) % VOSP_CDC_TX_QUEUE] == (uint8_t)s[k]) k++;
        if (!s[k]) return 1;
    }
    return 0;
}

/* One command, one at a time, responsive host. Returns the bytes received. */
static char R[HOST_CAP + 1];
static uint32_t RN;
static const char *cmd1(const char *line)
{
    uint32_t start = U.cur_n;
    resume();
    if (U.host_rate == 0) U.host_rate = 512;
    host_str(line); host_str("\r\n");
    step();
    drain();
    RN = U.cur_n - start;
    memcpy(R, U.cur + start, RN);
    R[RN] = 0;
    return R;
}
static int final_is(const char *prefix)
{
    char *ln;
    if (RN < 2 || R[RN - 1] != '\n') return 0;
    ln = R + RN - 2;
    while (ln > R && ln[-1] != '\n') ln--;
    return strncmp(ln, prefix, strlen(prefix)) == 0;
}

static char HELP_REF[600]; static uint32_t HELP_LEN;
static char STATUS_REF[400]; static uint32_t STATUS_LEN;
#define GET9 "# data=C0FFEE11\r\n# gen=1 flags=none\r\nOK GET len=4\r\n"
#define OK_LOCK "OK LOCK\r\n"

static void synth(void)
{
    uint8_t m[32], id[16], s[32];
    for (int i = 0; i < 32; i++) { m[i] = (uint8_t)(0x31 + i); s[i] = (uint8_t)(0xD0 - i); }
    for (int i = 0; i < 16; i++) id[i] = (uint8_t)(0x50 + i);
    hexs(MHEX, m, 32); hexs(IDHEX, id, 16); hexs(SALTHEX, s, 32);
}
static int engine_format(uint32_t max_steps)
{
    vault_format_t vf;
    int r = 0;
    if (vf_begin(&vf, &be, ent, NULL, NOW, 1) != 0) return 0;
    for (uint32_t i = 0; i < max_steps && r == 0; i++) r = vf_step(&vf, 64);
    return max_steps < 10 ? 1 : r == 1;
}
static void world(void)
{
    synth();
    vault_keys_lock();
    hkdf_host_hmac_reset(); aes_host_reset(); trng_host_reset();
    sim_rram_reset(); sim_rram_make_backend(&be);
    memset(&U, 0, sizeof(U));
    U.ready = 1; U.host_rate = 512; U.ls_hook_on = 1; U.txc_hook_on = 1; U.scrub = 1;
    host_open();
    NOW = 1000; g_seed = 1;
}
static int boot(int time_reliable)
{
    if (vault_app_init(&A, &OPS, &be, ent, NULL, nowf, NULL, time_reliable) != 0) return 0;
    if (vault_app_set_tx_gate(&A, g_gate) != 0) return 0;     /* main.c: gate on */
    steps(4);
    drain();
    U.cur_n = 0;
    return 1;
}
static int world_locked(int time_reliable)
{
    char l[200];
    world();
    if (!engine_format(100) || !boot(time_reliable)) return 0;
    cmd1("HELP"); if (!final_is("OK HELP") || RN >= sizeof(HELP_REF)) return 0;
    memcpy(HELP_REF, R, RN); HELP_LEN = RN;
    snprintf(l, sizeof(l), "PROV BEGIN %s %s", IDHEX, SALTHEX); cmd1(l); if (!final_is("OK PROV BEGIN")) return 0;
    snprintf(l, sizeof(l), "PROV SECRET %s", MHEX); cmd1(l); if (!final_is("OK PROV DONE state=LOCKED")) return 0;
    cmd1("STATUS"); if (!final_is("OK STATUS") || RN >= sizeof(STATUS_REF)) return 0;
    memcpy(STATUS_REF, R, RN); STATUS_LEN = RN;
    return A.sess.state == VSESS_LOCKED && !vault_keys_is_unlocked() && quiet();
}
static int world_unlocked(int time_reliable)
{
    char l[200];
    if (!world_locked(time_reliable)) return 0;
    snprintf(l, sizeof(l), "UNLOCK %s", MHEX); cmd1(l); if (!final_is("OK UNLOCK")) return 0;
    cmd1("STORE 9 C0FFEE11"); if (!final_is("OK STORE gen=1")) return 0;
    cmd1("GET 9"); if (strcmp(R, GET9) != 0) return 0;
    return A.sess.state == VSESS_UNLOCKED && quiet();
}
/* 3 x HELP behind a stalled host.
 *   ungated: endpoint 512, FIFO 512, ring 3*HELP-1024
 *   gated (firmware): endpoint VOSP_CDC_TX_CHUNK, FIFO 0, ring the rest */
#define PRE_EP   (g_gate ? (uint32_t)VOSP_CDC_TX_CHUNK : 512u)
#define PRE_FF   (g_gate ? 0u : 512u)
#define PRE_RING (3u * HELP_LEN - PRE_EP - PRE_FF)
static int prefill3help(void)
{
    if (!quiet()) return 0;
    stall();
    host_str("HELP\r\nHELP\r\nHELP\r\n");
    step();
    return U.ep_busy && U.ep_len == PRE_EP && U.ff_n == PRE_FF && A.cdc.tx_count == PRE_RING;
}
static void help3(uint8_t *o) { for (int i = 0; i < 3; i++) memcpy(o + (uint32_t)i * HELP_LEN, HELP_REF, HELP_LEN); }

/* ======================= T0: model fidelity ======================= */
static int test_model_fidelity(void)
{
    uint8_t d[600], snap[FF_DEPTH];
    for (int i = 0; i < 600; i++) d[i] = (uint8_t)(i * 7 + 1);
    memset(&U, 0, sizeof(U));
    U.ready = 1; U.host_rate = 64; host_open();
    CHECK(u_connected(NULL) == 0 && U.ls_n == 1);     /* DTR reaches the device in usb_task */
    usb_task();
    CHECK(u_connected(NULL) == 1 && U.ls_n == 0);
    set_dtr(0); CHECK(u_connected(NULL) == 0 && U.overwritable == 1);   /* DTR = connected */
    set_dtr(1); CHECK(U.overwritable == 0);
    U.ready = 0; CHECK(u_connected(NULL) == 0); U.ready = 1;             /* tud_ready && DTR */
    /* write copies min(n, free) and flushes itself at 512 */
    CHECK(u_tx_write(NULL, d, 600) == 512 && U.ep_busy && U.ep_len == 512 && U.ff_n == 0);
    CHECK(memcmp(U.ep, d, 512) == 0);
    /* flush is a no-op while the endpoint is busy */
    CHECK(u_tx_write(NULL, d + 512, 88) == 88 && U.ff_n == 88);
    u_tx_flush(NULL); CHECK(U.ff_n == 88 && U.ep_len == 512 && U.xfers == 1);
    /* tx_clear resets FIFO indices only and cannot touch the endpoint */
    memcpy(snap, U.ff, FF_DEPTH);
    u_tx_clear(NULL);
    CHECK(U.ff_n == 0 && U.ff_rd == 0 && memcmp(snap, U.ff, FF_DEPTH) == 0);  /* memory kept */
    CHECK(U.ep_busy && U.ep_len == 512 && memcmp(U.ep, d, 512) == 0);
    /* host reads in packets; completion releases the endpoint and chains a flush */
    for (int i = 0; i < 7; i++) host_step();
    CHECK(!U.ep_done && U.cur_n == 448);
    host_step(); CHECK(U.ep_done && U.cur_n == 512);
    CHECK(u_tx_write(NULL, d, 10) == 10);
    usb_task(); CHECK(U.ep_busy && U.ep_len == 10 && U.ff_n == 0);     /* chained flush */
    /* the endpoint buffer keeps old bytes beyond the new length */
    CHECK(memcmp(U.ep + 10, d + 10, 502) == 0);
    /* rx_flush resets indices only */
    CHECK(host_send("abc", 3) == 3); u_rx_flush(NULL); CHECK(U.rx_n == 0 && u_rx_char(NULL) == -1);
    /* a closed port cannot send */
    U.host_port_open = 0; CHECK(host_send("x", 1) == 0);
    return 1;
}

/* ======================= T1: LOCK while already LOCKED ======================= */
static int test_lock_while_locked_partial(void)
{
    uint8_t ref[1600], epc[EP_BUF];
    uint32_t c0;
    CHECK(world_locked(0));
    help3(ref);
    U.cur_n = 0;
    CHECK(prefill3help());
    memcpy(epc, U.ep, EP_BUF);
    CHECK(memcmp(epc, ref, PRE_EP) == 0);
    c0 = U.tx_clear_calls;
    host_str("LOCK\r\n"); step();
    CHECK(A.sess.state == VSESS_LOCKED && !vault_keys_is_unlocked());
    /* F1-L1 fixed (Option A): LOCK while LOCKED does not clear the TX path */
    CHECK(U.tx_clear_calls == c0);
    CHECK(A.cdc.tx_count == PRE_RING + 9u && ring_has(OK_LOCK) && U.ff_n == PRE_FF);
    CHECK(U.ep_busy && memcmp(U.ep, epc, EP_BUF) == 0);
    resume(); drain();
    /* F1-L2 fixed: every reply arrives, complete and in order */
    CHECK(U.cur_n == 3u * HELP_LEN + 9u && memcmp(U.cur, ref, 3u * HELP_LEN) == 0 &&
          memcmp(U.cur + 3u * HELP_LEN, OK_LOCK, 9) == 0);
    CHECK(count_finals(U.cur, U.cur_n) == 4 && well_formed(U.cur, U.cur_n));
    return 1;
}

/* ======================= T2: STATUS while RECOVERY_REQUIRED ======================= */
static int test_status_in_recovery(void)
{
    static char st[400];
    uint32_t stn, c0;
    uint8_t ref[1600];
    CHECK(world_locked(0));
    help3(ref);
    memset(sim_rram_raw(VL_SB_A + VM_META_OFFSET), 0, VM_META_SIZE);
    memset(sim_rram_raw(VL_SB_B + VM_META_OFFSET), 0, VM_META_SIZE);
    cmd1("STATUS");
    CHECK(A.sess.state == VSESS_RECOVERY_REQUIRED && strstr(R, "state=RECOVERY_REQUIRED layout=META_INVALID"));
    memcpy(st, R, RN); stn = RN;
    /* (a) one at a time: every response complete; F1-S1 fixed: no clear per STATUS */
    c0 = U.tx_clear_calls;
    for (int i = 0; i < 3; i++) { cmd1("STATUS"); CHECK(RN == stn && memcmp(R, st, stn) == 0); }
    CHECK(U.tx_clear_calls == c0);
    CHECK(A.sess.state == VSESS_RECOVERY_REQUIRED && !vault_keys_is_unlocked());
    /* (b) pending output, then STATUS: F1-S2 fixed, nothing is cut */
    U.cur_n = 0;
    CHECK(prefill3help());
    host_str("STATUS\r\n"); step();
    CHECK(A.sess.state == VSESS_RECOVERY_REQUIRED && !vault_keys_is_unlocked() && U.tx_clear_calls == c0);
    CHECK(A.cdc.tx_count == PRE_RING + stn && U.ff_n == PRE_FF);
    resume(); drain();
    CHECK(U.cur_n == 3u * HELP_LEN + stn && memcmp(U.cur, ref, 3u * HELP_LEN) == 0 &&
          memcmp(U.cur + 3u * HELP_LEN, st, stn) == 0);
    CHECK(count_finals(U.cur, U.cur_n) == 4 && well_formed(U.cur, U.cur_n));
    return 1;
}

/* ======================= T3: FORMAT completion ======================= */
static int start_resume_format(void)
{
    char c[9], l[64];
    const char *p;
    world();
    if (!engine_format(2) || !boot(0)) return 0;
    cmd1("HELP"); memcpy(HELP_REF, R, RN); HELP_LEN = RN;
    cmd1("FORMAT RESUME");
    if (!final_is("OK FORMAT RESUME") || !(p = strstr(R, "# confirm="))) return 0;
    memcpy(c, p + 10, 8); c[8] = 0;
    snprintf(l, sizeof(l), "FORMAT CONFIRM %s", c);
    cmd1(l);
    return final_is("OK FORMAT STARTED") && A.sess.formatting == 1 && quiet();
}
static int test_format_completion_success(void)
{
    uint8_t ref[1600];
    uint32_t c0;
    CHECK(start_resume_format());
    help3(ref);
    U.cur_n = 0;
    CHECK(prefill3help() && A.sess.formatting == 1);
    c0 = U.tx_clear_calls;
    for (int i = 0; i < 400 && A.sess.formatting; i++) step();       /* host still stalled */
    CHECK(A.sess.formatting == 0 && A.sess.last_format_error == 0 && A.sess.state == VSESS_LOCKED);
    CHECK(U.tx_clear_calls == c0);                       /* successful completion: no clear */
    resume(); drain();
    CHECK(U.cur_n == 3u * HELP_LEN && memcmp(U.cur, ref, U.cur_n) == 0 && count_finals(U.cur, U.cur_n) == 3);
    return 1;
}
static int test_format_completion_failure(void)
{
    uint8_t ref[1600];
    uint32_t c0;
    CHECK(start_resume_format());
    help3(ref);
    U.cur_n = 0;
    CHECK(prefill3help() && A.sess.formatting == 1);
    c0 = U.tx_clear_calls;
    sim_rram_fail_write_call(1, SIM_RRAM_ERR_IO);        /* the next FORMAT write fails */
    for (int i = 0; i < 400 && A.sess.formatting; i++) step();
    CHECK(A.sess.formatting == 0 && A.sess.last_format_error != 0);
    CHECK(A.sess.state == VSESS_RECOVERY_REQUIRED && !vault_keys_is_unlocked());
    /* F1-F1 fixed: a failed FORMAT completing in a locked state does not clear */
    CHECK(U.tx_clear_calls == c0);
    resume(); drain();
    /* F1-F2 fixed: the queued responses arrive complete */
    CHECK(U.cur_n == 3u * HELP_LEN && memcmp(U.cur, ref, U.cur_n) == 0);
    CHECK(count_finals(U.cur, U.cur_n) == 3 && well_formed(U.cur, U.cur_n));
    cmd1("STATUS"); CHECK(strstr(R, "last_format_error=yes") != NULL);
    return 1;
}

/* ======================= T4: idle timeout (reliable time) ======================= */
static int test_idle_timeout_lock(void)
{
    uint8_t ref[1600];
    CHECK(world_unlocked(1));
    help3(ref);
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\nHELP\r\nGET 9\r\n");
    step();
    CHECK(U.ep_len == 512 && U.ff_n == 512 && ring_has("# data=C0FFEE11"));  /* plaintext pending */
    NOW += VSESS_IDLE_TIMEOUT_MS + 1u;
    step();                                              /* vosp2_tick -> check_idle -> do_lock */
    CHECK(A.sess.state == VSESS_LOCKED && !vault_keys_is_unlocked());
    /* queue and FIFO discarded; only the ERR 308 notice is queued (Option B) */
    CHECK(A.cdc.tx_count == NOTICE_LEN && ring_has(NOTICE) && !ring_has("C0FFEE11") && U.ff_n == 0);
    CHECK(A.discard_notices == 1u);
    resume(); drain();
    /* in-flight bytes, then the notice; the cut line is terminated by its CRLF */
    CHECK(U.cur_n == 512 + NOTICE_LEN && memcmp(U.cur, ref, 512) == 0 &&
          memcmp(U.cur + 512, NOTICE, NOTICE_LEN) == 0);
    CHECK(find(U.cur, U.cur_n, "# PROV BEGIN \r\nERR 308 OUTPUT_DISCARDED\r\n") >= 0);
    CHECK(find(U.cur, U.cur_n, "C0FFEE11") < 0);                        /* plaintext never sent */
    CHECK(count_occ(U.cur, U.cur_n, "ERR 308") == 1 && well_formed(U.cur, U.cur_n));
    /* F1-I1 resolved by the Option B contract: the loss is signalled. The lost
     * replies (2 HELP and the GET) are not restored: discarding them is the
     * purpose of the idle lock. Final lines seen: OK HELP and ERR 308. */
    CHECK(count_finals(U.cur, U.cur_n) == 2);
    return 1;
}

/* ======================= T5: disconnect during an in-flight response ======================= */
static int get_in_flight(void)
{
    if (!world_unlocked(0)) return 0;
    U.cur_n = 0;
    stall();
    host_str("GET 9\r\n");
    step();
    return U.ep_busy && U.ep_len == (uint32_t)strlen(GET9) && memcmp(U.ep, GET9, U.ep_len) == 0 &&
           A.cdc.tx_count == 0 && U.ff_n == 0 && ring_zero();
}
static int test_disconnect_in_flight_host_reads_on(void)
{
    CHECK(get_in_flight());
    host_close(CLOSE_HOST_READS_ON);
    steps(4);
    CHECK(A.sess.state == VSESS_LOCKED && !vault_keys_is_unlocked() && ring_zero() && U.ff_n == 0);
    CHECK(U.old_n == strlen(GET9) && memcmp(U.old, GET9, U.old_n) == 0);   /* reached the CLOSING session */
    host_open(); steps(4);
    cmd1("STATUS");
    CHECK(RN == STATUS_LEN && memcmp(R, STATUS_REF, RN) == 0);
    CHECK(U.cur_n == STATUS_LEN && memcmp(U.cur, STATUS_REF, STATUS_LEN) == 0);   /* whole new session clean */
    CHECK(U.writes_disconnected == 0);
    return 1;
}
static int test_disconnect_in_flight_host_stops(void)
{
    CHECK(get_in_flight());
    host_close(CLOSE_HOST_STOPS);
    steps(4);
    CHECK(A.sess.state == VSESS_LOCKED && !vault_keys_is_unlocked() && ring_zero() && U.ff_n == 0);
    CHECK(U.ep_busy && find(U.ep, U.ep_len, "C0FFEE11") >= 0);            /* still armed */
    /* Stage 7B: the plaintext never reached the FIFO (gate) and FIFO storage
     * is zeroed when emptied (CFG_TUD_CDC_SCRUB, real code in vault_tinyusb_cdc_host) */
    CHECK(find(U.ff, FF_DEPTH, "C0FFEE11") < 0);
    KNOWN(find(U.ep, EP_BUF, "C0FFEE11") < 0, "R-USB2",
          "the armed transfer's staging copy (Corigine app buffer) still holds the plaintext after "
          "disconnect; it is not scrubbed (no proof of when the controller has finished with it)");
    host_open(); steps(4);
    cmd1("STATUS");
    /* the whole new-session stream: stale bytes arrive before the command is even sent */
    CHECK(U.cur_n == strlen(GET9) + STATUS_LEN && memcmp(U.cur, GET9, strlen(GET9)) == 0 &&
          memcmp(U.cur + strlen(GET9), STATUS_REF, STATUS_LEN) == 0);
    KNOWN(find(U.cur, U.cur_n, "C0FFEE11") < 0, "R-USB1a",
          "plaintext armed before the disconnect is delivered to the NEXT session (residual, not fixed by A/B)");
    CHECK(U.writes_disconnected == 0);
    return 1;
}

/* ======================= T6: reconnect and stale in-flight bytes ======================= */
static int two_help_in_flight(void)
{
    if (!world_locked(0)) return 0;
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\n");
    step();
    return U.ep_len == 512 && U.ff_n == 2u * HELP_LEN - 512u && A.cdc.tx_count == 0;
}
/* [ungated mode] pre-7B expectations. The fast-host part is now a model check
 * of the hazard the gate removes (the completion chains one more FIFO transfer
 * before the DTR-drop ACK); T6g is the firmware configuration. */
static int test_reconnect_stale_in_flight_ungated(void)
{
    uint8_t ref[1600];
    /* outcome A, slow host: the transport sees the disconnect before the transfer
     * completes, so the FIFO part is cleared and only the in-flight 512 bytes go out */
    CHECK(two_help_in_flight());
    help3(ref);
    U.host_rate = 64;
    host_close(CLOSE_HOST_READS_ON); steps(12);
    CHECK(U.ff_n == 0 && !U.ep_busy && U.old_n == 512 && memcmp(U.old, ref, 512) == 0);
    host_open(); steps(4);
    cmd1("STATUS");
    CHECK(U.cur_n == STATUS_LEN && memcmp(U.cur, STATUS_REF, STATUS_LEN) == 0);     /* new session clean */
    /* outcome A, fast host: the transfer completes in the same loop iteration as the
     * DTR drop; tud_task chains a flush BEFORE vault_app_poll sees the disconnect, so
     * the FIFO part still leaves the device after the port closed */
    CHECK(two_help_in_flight());
    host_close(CLOSE_HOST_READS_ON); steps(4);
    CHECK(U.ff_n == 0 && !U.ep_busy);
    CHECK(U.old_n == 2u * HELP_LEN && memcmp(U.old, ref, U.old_n) == 0);
    /* the R-USB3 expectation now holds in the firmware configuration (T6g) */
    host_open(); steps(4);
    cmd1("STATUS");
    CHECK(U.cur_n == STATUS_LEN && memcmp(U.cur, STATUS_REF, STATUS_LEN) == 0);
    /* outcome B: the host stops reading; the armed transfer reaches the new session */
    CHECK(two_help_in_flight());
    host_close(CLOSE_HOST_STOPS); steps(4);
    CHECK(U.ff_n == 0 && U.ep_busy);
    host_open(); steps(4);
    cmd1("STATUS");
    CHECK(U.cur_n == 512 + STATUS_LEN && memcmp(U.cur, ref, 512) == 0 &&
          memcmp(U.cur + 512, STATUS_REF, STATUS_LEN) == 0);
    return 1;
}

/* ======================= T7: response ordering with a clear ======================= */
static int test_ordering_with_clear(void)
{
    static const char tail[] = OK_LOCK "ERR 106 BAD_ARG_COUNT\r\n";
    uint32_t c0;
    CHECK(world_locked(0));
    /* (a) one burst, responsive host, LOCK while LOCKED in the middle.
     * F1-O1 fixed (Option A): no clear, all four replies in order */
    U.cur_n = 0;
    c0 = U.tx_clear_calls;
    resume();
    host_str("HELP\r\nFOO\r\nLOCK\r\nSTATUS X\r\n");
    step(); drain();
    CHECK(U.tx_clear_calls == c0);
    CHECK(U.cur_n == HELP_LEN + 25u + strlen(tail) && memcmp(U.cur, HELP_REF, HELP_LEN) == 0 &&
          memcmp(U.cur + HELP_LEN, "ERR 105 UNKNOWN_COMMAND\r\n", 25) == 0 &&
          memcmp(U.cur + HELP_LEN + 25u, tail, strlen(tail)) == 0);
    CHECK(count_finals(U.cur, U.cur_n) == 4 && well_formed(U.cur, U.cur_n));
    /* (b) one at a time: all four replies, in order */
    U.cur_n = 0;
    cmd1("HELP"); CHECK(RN == HELP_LEN && memcmp(R, HELP_REF, RN) == 0);
    cmd1("FOO"); CHECK(strcmp(R, "ERR 105 UNKNOWN_COMMAND\r\n") == 0);
    cmd1("LOCK"); CHECK(strcmp(R, OK_LOCK) == 0);
    cmd1("STATUS X"); CHECK(strcmp(R, "ERR 106 BAD_ARG_COUNT\r\n") == 0);
    CHECK(count_finals(U.cur, U.cur_n) == 4 && well_formed(U.cur, U.cur_n));
    return 1;
}

/* ======================= T8: mid-line truncation ======================= */
static int test_mid_line_truncation(void)
{
    uint8_t ref[700];
    CHECK(world_unlocked(0));
    memcpy(ref, HELP_REF, HELP_LEN); memcpy(ref + HELP_LEN, GET9, strlen(GET9));
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nGET 9\r\n");
    step();
    CHECK(U.ep_len == 512 && U.ff_n == HELP_LEN + strlen(GET9) - 512);
    CHECK(find(U.ep, U.ep_len, "# data=C0FFEE11") >= 0);                 /* plaintext in flight */
    host_str("LOCK\r\n"); step();
    CHECK(!vault_keys_is_unlocked() && A.sess.state == VSESS_LOCKED && A.cdc.tx_count == 0 && ring_zero());
    CHECK(A.discard_notices == 1u && U.ff_n == NOTICE_LEN + 9u);         /* notice, then OK LOCK */
    resume(); drain();
    CHECK(U.cur_n == 512 + NOTICE_LEN + 9 && memcmp(U.cur, ref, 512) == 0 &&
          memcmp(U.cur + 512, NOTICE, NOTICE_LEN) == 0 && memcmp(U.cur + 512 + NOTICE_LEN, OK_LOCK, 9) == 0);
    /* the notice's CRLF ends the cut line: no merge any more */
    CHECK(find(U.cur, U.cur_n, "OK GET le\r\nERR 308 OUTPUT_DISCARDED\r\nOK LOCK\r\n") >= 0);
    CHECK(find(U.cur, U.cur_n, "OK GET leOK LOCK") < 0);
    CHECK(find(U.cur, U.cur_n, "C0FFEE11") >= 0);    /* in-flight plaintext is not recalled by LOCK */
    KNOWN(well_formed(U.cur, U.cur_n) && count_finals(U.cur, U.cur_n) == 3, "F1-M1",
          "a cut inside the in-flight transfer leaves 'OK GET le', which looks like a final line; "
          "ERR 308 marks the loss but cannot repair an in-flight transfer");
    return 1;
}

/* ======================= T9: zero-byte and partial writes plus a clear ======================= */
static int test_zero_partial_writes_with_clear(void)
{
    uint8_t ref[1600];
    uint32_t wc, cnt;
    CHECK(world_locked(0));
    help3(ref);
    U.cur_n = 0;
    CHECK(prefill3help());
    cnt = A.cdc.tx_count;
    /* natural zero progress: FIFO full, endpoint busy, no write attempted, no spin */
    wc = U.write_calls;
    steps(5);
    CHECK(A.cdc.tx_count == cnt && U.write_calls == wc);
    /* ARTIFICIAL zero-byte writes with free space (TinyUSB returns 0 only when full) */
    U.art_zero = 1;
    U.host_reading = 1; U.host_rate = 512; step(); stall();
    CHECK(U.cur_n == 512 && U.ep_busy && U.ep_len == 512 && U.ff_n == 0);
    CHECK(A.cdc.tx_count == cnt && U.write_calls > wc);
    step(); CHECK(A.cdc.tx_count == cnt);
    /* ARTIFICIAL partial writes of 7 bytes: two bounded pump passes per poll */
    U.art_zero = 0; U.art_limit = 7;
    step();
    CHECK(A.cdc.tx_count == cnt - 112u && U.ff_n == 112u);
    for (uint32_t i = 0; i < 112u; i++) CHECK(U.ff[(U.ff_rd + i) % FF_DEPTH] == ref[1024u + i]);
    /* LOCK while LOCKED during partial writes. F1-Z1 fixed (Option A): no clear */
    {
        uint32_t c0 = U.tx_clear_calls;
        host_str("LOCK\r\n"); step();
        CHECK(U.tx_clear_calls == c0 && A.cdc.tx_count > 0 && ring_has(OK_LOCK));
        /* conservation: queued + FIFO + in flight + delivered == everything produced */
        CHECK(A.cdc.tx_count + U.ff_n + (U.ep_len - U.ep_off) + U.cur_n == 3u * HELP_LEN + 9u);
    }
    U.art_limit = 0;
    resume(); drain();
    CHECK(U.cur_n == 3u * HELP_LEN + 9u && memcmp(U.cur, ref, 3u * HELP_LEN) == 0 &&
          memcmp(U.cur + 3u * HELP_LEN, OK_LOCK, 9) == 0);
    CHECK(count_finals(U.cur, U.cur_n) == 4 && well_formed(U.cur, U.cur_n));
    CHECK(A.cdc.tx_count == 0 && ring_zero());          /* sent bytes still cleared from the ring */
    return 1;
}

/* ======================= T10: queue wraparound plus a clear ======================= */
static int test_wraparound_with_clear(void)
{
    uint8_t ref[1600];
    int i;
    CHECK(world_locked(0));
    help3(ref);
    for (i = 0; i < 200 && !(A.cdc.tx_head >= 650u && A.cdc.tx_head < 1024u); i++) {
        cmd1("FOO"); CHECK(strcmp(R, "ERR 105 UNKNOWN_COMMAND\r\n") == 0);
    }
    CHECK(A.cdc.tx_head >= 650u && A.cdc.tx_head < 1024u);
    U.cur_n = 0;
    CHECK(prefill3help());
    CHECK(A.cdc.tx_head + A.cdc.tx_count > VOSP_CDC_TX_QUEUE);           /* pending bytes wrap */
    {
        uint32_t c0 = U.tx_clear_calls;
        host_str("LOCK\r\n"); step();
        /* F1-W1 fixed (Option A): no clear; the wrapped tail and OK LOCK stay queued */
        CHECK(U.tx_clear_calls == c0 && A.cdc.tx_count == PRE_RING + 9u && ring_has(OK_LOCK));
    }
    resume(); drain();
    CHECK(U.cur_n == 3u * HELP_LEN + 9u && memcmp(U.cur, ref, 3u * HELP_LEN) == 0 &&
          memcmp(U.cur + 3u * HELP_LEN, OK_LOCK, 9) == 0);
    CHECK(count_finals(U.cur, U.cur_n) == 4 && well_formed(U.cur, U.cur_n));
    CHECK(A.cdc.tx_count == 0 && ring_zero());                          /* wrapped bytes cleared once sent */
    cmd1("HELP"); CHECK(RN == HELP_LEN && memcmp(R, HELP_REF, RN) == 0);  /* ring usable after */
    cmd1("HELP"); CHECK(RN == HELP_LEN && memcmp(R, HELP_REF, RN) == 0);
    return 1;
}

/* ======================= T11: repeated LOCK ======================= */
static int test_repeated_lock(void)
{
    uint32_t c0;
    CHECK(world_unlocked(0));
    c0 = U.tx_clear_calls;
    cmd1("LOCK"); CHECK(strcmp(R, OK_LOCK) == 0 && !vault_keys_is_unlocked());
    CHECK(U.tx_clear_calls == c0 + 1u);                    /* leaving UNLOCKED: exactly one clear */
    c0 = U.tx_clear_calls;
    for (int i = 0; i < 3; i++) { cmd1("LOCK"); CHECK(strcmp(R, OK_LOCK) == 0 && A.sess.state == VSESS_LOCKED); }
    CHECK(U.tx_clear_calls == c0);                          /* F1-R1 fixed: no repeated clear */
    U.cur_n = 0;
    resume();
    host_str("LOCK\r\nLOCK\r\nLOCK\r\n");
    step(); drain();
    CHECK(U.tx_clear_calls == c0);
    CHECK(U.cur_n == 27 && memcmp(U.cur, OK_LOCK OK_LOCK OK_LOCK, 27) == 0);   /* F1-R2 fixed */
    /* three pipelined LOCKs from UNLOCKED: the first clears (nothing pending), all replies arrive */
    {
        char l[100];
        snprintf(l, sizeof(l), "UNLOCK %s", MHEX); cmd1(l); CHECK(final_is("OK UNLOCK"));
        U.cur_n = 0;
        c0 = U.tx_clear_calls;
        host_str("LOCK\r\nLOCK\r\nLOCK\r\n");
        step(); drain();
        CHECK(U.tx_clear_calls == c0 + 1u && !vault_keys_is_unlocked() && A.sess.state == VSESS_LOCKED);
        CHECK(U.cur_n == 27 && memcmp(U.cur, OK_LOCK OK_LOCK OK_LOCK, 27) == 0);
    }
    return 1;
}

/* ======================= T12: '# data=' only while UNLOCKED ======================= */
static uint32_t g_data_lines;
static int tracked(const char *line)          /* returns 0 if the invariant is broken */
{
    vsess_state_t pre = A.sess.state;
    int pre_keys = vault_keys_is_unlocked();
    long at;
    uint32_t off = 0;
    if (U.cur_n > HOST_CAP - 4096) U.cur_n = 0;
    cmd1(line);
    while ((at = find((const uint8_t *)R + off, RN - off, "# data=")) >= 0) {
        g_data_lines++;
        if (pre != VSESS_UNLOCKED || !pre_keys) return 0;
        off += (uint32_t)at + 7u;
    }
    /* candidate keys must never remain installed outside UNLOCKED */
    if (A.sess.state != VSESS_UNLOCKED && vault_keys_is_unlocked()) return 0;
    return 1;
}
static int code_of(char *c9)
{
    const char *p = strstr(R, "# confirm=");
    if (!p) return 0;
    memcpy(c9, p + 10, 8); c9[8] = 0;
    return 1;
}
static int forge_meta(void)
{
    vm_scan_t sc; vm_meta_t f;
    if (vm_scan(&be, &sc) != 0 || sc.state != VM_L_PROVISIONED) return 0;
    f = sc.meta; f.salt[0] ^= 0x5A; f.verifier[1] ^= 0x33;
    return vm_meta_write(&be, 0, &f) == 0 && vm_meta_write(&be, 1, &f) == 0;
}
static int test_plaintext_only_while_unlocked(void)
{
    char l[260], c[9];
    g_data_lines = 0;
    CHECK(world_unlocked(0));                    /* one positive GET inside the setup */
    g_data_lines = 1;
    /* locked */
    cmd1("LOCK");
    CHECK(tracked("GET 9") && final_is("ERR 303 WRONG_STATE"));
    CHECK(tracked("LIST 0") && tracked("VERIFY") && tracked("VERIFY 9"));
    /* META REPAIR flow, including GET right after SECRET in the same burst */
    CHECK(forge_meta());
    snprintf(l, sizeof(l), "UNLOCK %s", MHEX); CHECK(tracked(l) && final_is("ERR 301 UNLOCK_FAILED"));
    snprintf(l, sizeof(l), "META REPAIR BEGIN %s %s", IDHEX, SALTHEX); CHECK(tracked(l) && final_is("OK META REPAIR BEGIN"));
    snprintf(l, sizeof(l), "META REPAIR SECRET %s\r\nGET 9", MHEX); CHECK(tracked(l));
    CHECK(strstr(R, "# proof=ok") && strstr(R, "ERR 303 WRONG_STATE") && !vault_keys_is_unlocked());
    snprintf(l, sizeof(l), "META REPAIR BEGIN %s %s", IDHEX, SALTHEX); CHECK(tracked(l));
    snprintf(l, sizeof(l), "META REPAIR SECRET %s", MHEX); CHECK(tracked(l) && final_is("OK META REPAIR SECRET") && code_of(c));
    snprintf(l, sizeof(l), "META REPAIR CONFIRM %s", c); CHECK(tracked(l) && final_is("OK META REPAIR DONE state=LOCKED"));
    CHECK(tracked("GET 9") && final_is("ERR 303 WRONG_STATE"));
    /* FORMAT AUTH flow (not confirmed), with GET right after SECRET */
    snprintf(l, sizeof(l), "FORMAT AUTH BEGIN %s", SALTHEX); CHECK(tracked(l) && final_is("OK FORMAT AUTH BEGIN"));
    snprintf(l, sizeof(l), "FORMAT AUTH SECRET %s\r\nGET 9", MHEX); CHECK(tracked(l));
    CHECK(strstr(R, "# proven=1 remaining=0") && strstr(R, "ERR 303 WRONG_STATE") && !vault_keys_is_unlocked());
    CHECK(tracked("VERIFY 9") && tracked("LIST 0"));
    /* positive control after repair */
    snprintf(l, sizeof(l), "UNLOCK %s", MHEX); CHECK(tracked(l) && final_is("OK UNLOCK"));
    CHECK(tracked("GET 9") && strstr(R, "# data=C0FFEE11\r\n"));
    cmd1("LOCK");
    /* recovery */
    memset(sim_rram_raw(VL_SB_A + VM_META_OFFSET), 0, VM_META_SIZE);
    memset(sim_rram_raw(VL_SB_B + VM_META_OFFSET), 0, VM_META_SIZE);
    CHECK(tracked("STATUS") && A.sess.state == VSESS_RECOVERY_REQUIRED);
    CHECK(tracked("GET 9") && final_is("ERR 306 RECOVERY_REQUIRED"));
    snprintf(l, sizeof(l), "UNLOCK %s\r\nGET 9", MHEX); CHECK(tracked(l));
    CHECK(g_data_lines == 2);                     /* exactly the two UNLOCKED GETs */
    return 1;
}

/* ======================= T13: Option B, ERR 308 OUTPUT_DISCARDED ======================= */
static int test_b_no_pending_no_notice(void)
{
    uint32_t c0;
    /* one command at a time: LOCK from UNLOCKED clears, nothing pending, no notice */
    CHECK(world_unlocked(0));
    c0 = U.tx_clear_calls;
    cmd1("LOCK");
    CHECK(strcmp(R, OK_LOCK) == 0 && U.tx_clear_calls == c0 + 1u && A.discard_notices == 0u);
    /* repeated LOCK (LOCKED): no clear, no notice */
    for (int i = 0; i < 3; i++) { cmd1("LOCK"); CHECK(strcmp(R, OK_LOCK) == 0); }
    CHECK(U.tx_clear_calls == c0 + 1u && A.discard_notices == 0u);
    /* reply entirely in flight, queue and FIFO empty: nothing is lost, no notice;
     * the in-flight reply (plaintext) is still delivered */
    {
        char l[100];
        snprintf(l, sizeof(l), "UNLOCK %s", MHEX); cmd1(l); CHECK(final_is("OK UNLOCK"));
    }
    U.cur_n = 0;
    stall();
    host_str("GET 9\r\n"); step();
    CHECK(U.ep_busy && U.ep_len == strlen(GET9) && U.ff_n == 0 && A.cdc.tx_count == 0);
    host_str("LOCK\r\n"); step();
    CHECK(!vault_keys_is_unlocked() && A.discard_notices == 0u);
    resume(); drain();
    CHECK(U.cur_n == strlen(GET9) + 9u && memcmp(U.cur, GET9, strlen(GET9)) == 0 &&
          memcmp(U.cur + strlen(GET9), OK_LOCK, 9) == 0);
    return 1;
}
static int test_b_fifo_only_and_empty_line(void)
{
    CHECK(world_unlocked(0));
    U.cur_n = 0;
    stall();
    host_str("HELP\r\n"); step();                                       /* HELP in flight */
    CHECK(U.ep_busy && U.ep_len == HELP_LEN && U.ff_n == 0);
    host_str("GET 9\r\n"); step();                                      /* GET only in the FIFO */
    CHECK(U.ff_n == strlen(GET9) && A.cdc.tx_count == 0);
    host_str("LOCK\r\n"); step();
    CHECK(!vault_keys_is_unlocked() && A.discard_notices == 1u);
    resume(); drain();
    /* the cut fell on a line boundary: the notice yields an empty line */
    CHECK(U.cur_n == HELP_LEN + NOTICE_LEN + 9u && memcmp(U.cur, HELP_REF, HELP_LEN) == 0 &&
          memcmp(U.cur + HELP_LEN, NOTICE, NOTICE_LEN) == 0 &&
          memcmp(U.cur + HELP_LEN + NOTICE_LEN, OK_LOCK, 9) == 0);
    CHECK(find(U.cur, U.cur_n, "OK HELP\r\n\r\nERR 308") >= 0);          /* empty line */
    CHECK(!well_formed(U.cur, U.cur_n) && well_formed_ignoring_empty(U.cur, U.cur_n));
    CHECK(find(U.cur, U.cur_n, "C0FFEE11") < 0 && count_occ(U.cur, U.cur_n, "ERR 308") == 1);
    return 1;
}
static int test_b_ring_and_fifo_partial_line(void)
{
    CHECK(world_unlocked(0));
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\nHELP\r\nGET 9\r\n"); step();
    CHECK(U.ep_len == 512 && U.ff_n == 512 && A.cdc.tx_count == 3u * HELP_LEN + strlen(GET9) - 1024u);
    /* LOCK followed by a second LOCK in the same burst: exactly one notice,
     * ordered after the surviving bytes and before the first OK LOCK */
    host_str("LOCK\r\nLOCK\r\n"); step();
    CHECK(!vault_keys_is_unlocked() && A.discard_notices == 1u);
    resume(); drain();
    CHECK(U.cur_n == 512 + NOTICE_LEN + 18u && memcmp(U.cur, HELP_REF, HELP_LEN) == 0 &&
          memcmp(U.cur + 512, NOTICE, NOTICE_LEN) == 0 &&
          memcmp(U.cur + 512 + NOTICE_LEN, OK_LOCK OK_LOCK, 18) == 0);
    CHECK(find(U.cur, U.cur_n, "# PROV BEGIN \r\nERR 308 OUTPUT_DISCARDED\r\n") >= 0);   /* cut line ended */
    CHECK(count_occ(U.cur, U.cur_n, "ERR 308") == 1 && well_formed(U.cur, U.cur_n));
    CHECK(find(U.cur, U.cur_n, "C0FFEE11") < 0);
    return 1;
}
static int test_b_ring_only(void)
{
    CHECK(world_unlocked(0));
    U.cur_n = 0;
    U.art_zero = 1;                                   /* ARTIFICIAL: nothing reaches the FIFO */
    host_str("GET 9\r\n"); step();
    CHECK(A.cdc.tx_count == strlen(GET9) && U.ff_n == 0 && !U.ep_busy);
    host_str("LOCK\r\n"); step();
    CHECK(!vault_keys_is_unlocked() && A.discard_notices == 1u && !ring_has("C0FFEE11"));
    U.art_zero = 0;
    drain();
    CHECK(U.cur_n == NOTICE_LEN + 9u && memcmp(U.cur, NOTICE, NOTICE_LEN) == 0 &&
          memcmp(U.cur + NOTICE_LEN, OK_LOCK, 9) == 0);
    CHECK(well_formed_ignoring_empty(U.cur, U.cur_n));
    return 1;
}
static int test_b_wipe_vault_from_unlocked(void)
{
    char l[64];
    CHECK(world_unlocked(0));
    U.cur_n = 0;
    stall();
    host_str("HELP\r\n"); step();                                       /* in flight */
    host_str("WIPE REQUEST VAULT\r\n"); step();                         /* reply stays in the FIFO */
    CHECK(U.ff_n > 0 && A.sess.pend_op == VSESS_OP_WIPE_VAULT);
    snprintf(l, sizeof(l), "WIPE CONFIRM %08X\r\n", (unsigned)A.sess.pend_code);   /* white-box code */
    host_str(l); step();
    CHECK(A.sess.formatting == 1 && !vault_keys_is_unlocked() && A.discard_notices == 1u);
    resume(); drain();
    CHECK(U.cur_n == HELP_LEN + NOTICE_LEN + strlen("OK WIPE VAULT STARTED\r\n"));
    CHECK(memcmp(U.cur, HELP_REF, HELP_LEN) == 0 && memcmp(U.cur + HELP_LEN, NOTICE, NOTICE_LEN) == 0 &&
          memcmp(U.cur + HELP_LEN + NOTICE_LEN, "OK WIPE VAULT STARTED\r\n", 23) == 0);
    CHECK(find(U.cur, U.cur_n, "# confirm=") < 0);                     /* the discarded reply */
    for (int i = 0; i < 400 && A.sess.formatting; i++) step();
    CHECK(A.sess.formatting == 0 && A.discard_notices == 1u);          /* completion: no notice */
    cmd1("STATUS"); CHECK(strstr(R, "state=LOCKED layout=UNPROVISIONED") != NULL);
    return 1;
}
static int test_b_no_notice_on_disconnect_or_connect(void)
{
    /* host keeps reading after the close */
    CHECK(world_unlocked(0));
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\nHELP\r\nGET 9\r\n"); step();
    CHECK(U.ff_n == 512 && A.cdc.tx_count > 0);
    host_close(CLOSE_HOST_READS_ON); steps(8);
    CHECK(!vault_keys_is_unlocked() && A.sess.state == VSESS_LOCKED && A.discard_notices == 0u);
    CHECK(find(U.old, U.old_n, "ERR 308") < 0);
    host_open(); steps(4);
    cmd1("STATUS");
    CHECK(U.cur_n == STATUS_LEN && memcmp(U.cur, STATUS_REF, STATUS_LEN) == 0 && A.discard_notices == 0u);
    /* host stops reading */
    CHECK(world_unlocked(0));
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\nHELP\r\nGET 9\r\n"); step();
    host_close(CLOSE_HOST_STOPS); steps(8);
    CHECK(!vault_keys_is_unlocked() && A.discard_notices == 0u && A.cdc.tx_count == 0 && U.ff_n == 0);
    host_open(); steps(4);
    cmd1("STATUS");
    CHECK(find(U.cur, U.cur_n, "ERR 308") < 0 && A.discard_notices == 0u);
    CHECK(U.cur_n == 512 + STATUS_LEN);              /* stale in-flight bytes (R-USB1), no notice */
    return 1;
}

/* ======================= T14: R3-1 latch and R3-1b FIFO clear ======================= */
/* UNLOCKED; HELP, HELP, GET 9 behind a stalled host: endpoint 512, FIFO 471
 * (the rest of HELP 2 and the GET plaintext), queue empty */
static int two_help_and_get(void)
{
    if (!world_unlocked(0)) return 0;
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\nGET 9\r\n");
    step();
    return U.ep_len == 512 && U.ff_n == 2u * HELP_LEN + strlen(GET9) - 512u && A.cdc.tx_count == 0 &&
           find(U.ff, FF_DEPTH, "C0FFEE11") >= 0;
}
static int test_r31_dtr_first_clears_fifo(void)
{
    uint32_t ev;
    CHECK(two_help_and_get());
    ev = A.cdc.link_down_events;
    U.ls_first = 1;                          /* DTR ACK before the bulk completion */
    host_close(CLOSE_HOST_READS_ON);
    host_step();                             /* host finished reading the 512 bytes */
    usb_task();                              /* = tud_task: ACK -> callback, then completion */
    /* immediate FIFO clear; the completion found nothing to chain */
    /* Stage 7B model fix: the 512-byte transfer completed with an empty FIFO,
     * so TinyUSB queues a zero-length packet (cdcd_xfer_cb ZLP rule) */
    CHECK(U.ff_n == 0 && (!U.ep_busy || U.ep_len == 0) && U.xfers > 0);
    /* the callback did no teardown: still UNLOCKED until the poll */
    CHECK(A.sess.state == VSESS_UNLOCKED && vault_keys_is_unlocked());
    CHECK(A.cdc.link_down_events == ev + 1u && A.cdc.link_down_seen == ev);
    vault_app_poll(&A);
    CHECK(!vault_keys_is_unlocked() && A.sess.state == VSESS_LOCKED && A.discard_notices == 0);
    CHECK(A.cdc.link_down_seen == A.cdc.link_down_events && A.cdc.tx_count == 0);
    steps(8);
    CHECK(U.old_n == 512 && memcmp(U.old, HELP_REF, HELP_LEN) == 0);      /* only the in-flight bytes */
    CHECK(find(U.old, U.old_n, "C0FFEE11") < 0 && find(U.old, U.old_n, "ERR 308") < 0);
    host_open(); steps(4);
    cmd1("STATUS");
    CHECK(U.cur_n == STATUS_LEN && memcmp(U.cur, STATUS_REF, STATUS_LEN) == 0);
    return 1;
}
static int test_r31_completion_first_bound(void)
{
    /* the other ordering: the completion chains one FIFO transfer first (R-USB3
     * residual); bounded to one endpoint buffer, then the FIFO is cleared */
    CHECK(two_help_and_get());
    U.ls_first = 0;
    host_close(CLOSE_HOST_READS_ON);
    host_step();
    usb_task();
    CHECK(U.ep_busy && U.ep_len == 2u * HELP_LEN + strlen(GET9) - 512u && U.ff_n == 0);
    vault_app_poll(&A);
    CHECK(!vault_keys_is_unlocked() && A.discard_notices == 0);
    steps(8);
    CHECK(U.old_n == 2u * HELP_LEN + strlen(GET9) && U.old_n - 512u <= EP_BUF);
    CHECK(find(U.old, U.old_n, "ERR 308") < 0);
    return 1;
}
static int test_r31_fast_toggle_one_usb_task(void)
{
    uint32_t s0;
    /* drop and rise processed in ONE tud_task (only possible with interrupt
     * delivery, which this firmware does not use; defence in depth) */
    CHECK(world_unlocked(0));
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\nHELP\r\nGET 9\r\n"); step();
    CHECK(U.ep_len == 512 && U.ff_n == 512 && ring_has("C0FFEE11"));
    s0 = A.cdc.sessions;
    queue_line_state(0); queue_line_state(1);
    step();                                  /* usb_task: drop (latch, FIFO clear), rise; then poll */
    CHECK(u_connected(NULL) == 1);
    CHECK(!vault_keys_is_unlocked() && A.sess.state == VSESS_LOCKED);
    CHECK(A.cdc.sessions == s0 + 1 && A.discard_notices == 0 && A.cdc.tx_count == 0 && ring_zero() && U.ff_n == 0);
    CHECK(U.ep_busy && U.ep_len == 512);     /* the armed transfer is not cancelled */
    resume(); drain();
    CHECK(U.cur_n == 512 && memcmp(U.cur, HELP_REF, HELP_LEN) == 0);
    CHECK(find(U.cur, U.cur_n, "C0FFEE11") < 0 && find(U.cur, U.cur_n, "ERR 308") < 0);
    U.cur_n = 0;
    cmd1("GET 9"); CHECK(final_is("ERR 303 WRONG_STATE") && !strstr(R, "data="));
    cmd1("STATUS"); CHECK(strstr(R, "state=LOCKED") != NULL);
    {
        char l[100];
        snprintf(l, sizeof(l), "UNLOCK %s", MHEX); cmd1(l); CHECK(final_is("OK UNLOCK"));
    }
    cmd1("GET 9"); CHECK(strcmp(R, GET9) == 0);
    /* three drops (with rises) in one tud_task: one teardown */
    s0 = A.cdc.sessions;
    queue_line_state(0); queue_line_state(1); queue_line_state(0);
    queue_line_state(1); queue_line_state(0); queue_line_state(1);
    step(); steps(3);
    CHECK(!vault_keys_is_unlocked() && A.cdc.sessions == s0 + 1 && A.discard_notices == 0);
    return 1;
}
static int test_r31_without_latch_is_missed(void)
{
    /* model check: the same toggle with the main.c callback disabled leaves the
     * session UNLOCKED -- the hazard R3-1 removes */
    CHECK(world_unlocked(0));
    U.ls_hook_on = 0;
    queue_line_state(0); queue_line_state(1);
    step(); steps(2);
    CHECK(A.sess.state == VSESS_UNLOCKED && vault_keys_is_unlocked());
    U.ls_hook_on = 1;
    queue_line_state(0); queue_line_state(1);
    step();
    CHECK(A.sess.state == VSESS_LOCKED && !vault_keys_is_unlocked());
    return 1;
}

/* ======================= T15-T21: Stage 7B stop-and-wait (firmware configuration) ======================= */
#define CH ((uint32_t)VOSP_CDC_TX_CHUNK)
static uint32_t chunk_of(uint32_t n) { uint32_t c = n < CH ? n : CH; if (c >= 64u && (c & 63u) == 0) c--; return c; }
/* nothing ever waited in the FIFO behind an armed data transfer, and no ZLP */
static int gate_clean(void) { return U.max_behind == 0 && U.zlps == 0 && A.cdc.tx_gate == 1; }
static int test_g_multiple_queued(void)
{
    uint8_t ref[1600];
    uint32_t x0, a0;
    CHECK(world_locked(0));
    help3(ref);
    U.cur_n = 0;
    CHECK(prefill3help() && A.cdc.tx_inflight == 1);
    x0 = U.data_xfers; a0 = A.cdc.tx_arms;
    resume(); drain();
    CHECK(U.cur_n == 3u * HELP_LEN && memcmp(U.cur, ref, U.cur_n) == 0);
    CHECK(count_finals(U.cur, U.cur_n) == 3 && well_formed(U.cur, U.cur_n));
    CHECK(U.data_xfers - x0 == A.cdc.tx_arms - a0 && U.data_xfers - x0 >= (3u * HELP_LEN - CH + CH - 1u) / CH);
    CHECK(gate_clean() && A.cdc.tx_inflight == 0 && ring_zero());
    return 1;
}
static int test_g_no_automatic_chain(void)
{
    uint32_t rest;
    CHECK(world_locked(0));
    U.cur_n = 0;
    CHECK(prefill3help());
    rest = A.cdc.tx_count;
    resume();
    host_step();                                 /* host read the armed chunk */
    usb_task();                                  /* completion: hook, then TinyUSB's flush */
    CHECK(!U.ep_busy && U.ff_n == 0 && A.cdc.tx_inflight == 0);   /* nothing chained */
    CHECK(U.cur_n == CH && A.cdc.tx_count == rest);
    vault_app_poll(&A);                          /* the transport arms the next chunk */
    CHECK(U.ep_busy && U.ep_len == chunk_of(rest) && U.ff_n == 0 && A.cdc.tx_inflight == 1);
    drain();
    CHECK(U.cur_n == 3u * HELP_LEN && gate_clean());
    return 1;
}
static int test_g_idle_lock_err308(void)
{
    uint8_t ref[1600];
    CHECK(world_unlocked(1));
    help3(ref);
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\nHELP\r\nGET 9\r\n");
    step();
    /* only one chunk left the queue; the plaintext waits in the zeroable queue */
    CHECK(U.ep_len == CH && U.ff_n == 0 && ring_has("# data=C0FFEE11") && find(U.ff, FF_DEPTH, "C0FFEE11") < 0);
    NOW += VSESS_IDLE_TIMEOUT_MS + 1u;
    step();
    CHECK(A.sess.state == VSESS_LOCKED && !vault_keys_is_unlocked());
    CHECK(A.cdc.tx_count == NOTICE_LEN && ring_has(NOTICE) && !ring_has("C0FFEE11") && U.ff_n == 0);
    CHECK(A.discard_notices == 1u);
    resume(); drain();
    CHECK(U.cur_n == CH + NOTICE_LEN && memcmp(U.cur, ref, CH) == 0 && memcmp(U.cur + CH, NOTICE, NOTICE_LEN) == 0);
    CHECK(find(U.cur, U.cur_n, "C0FFEE11") < 0 && count_occ(U.cur, U.cur_n, "ERR 308") == 1);
    CHECK(well_formed(U.cur, U.cur_n) && gate_clean());
    return 1;
}
static int test_g_lock_with_plaintext_queued(void)
{
    uint8_t ref[1600];
    CHECK(world_unlocked(0));
    memcpy(ref, HELP_REF, HELP_LEN); memcpy(ref + HELP_LEN, HELP_REF, HELP_LEN);
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\nGET 9\r\n");
    step();
    CHECK(U.ep_len == CH && U.ff_n == 0 && ring_has("C0FFEE11"));
    host_str("LOCK\r\n"); step();
    CHECK(!vault_keys_is_unlocked() && A.sess.state == VSESS_LOCKED && A.discard_notices == 1u);
    CHECK(A.cdc.tx_count == NOTICE_LEN + 9u && !ring_has("C0FFEE11") && U.ff_n == 0);
    resume(); drain();
    CHECK(U.cur_n == CH + NOTICE_LEN + 9u && memcmp(U.cur, ref, CH) == 0 &&
          memcmp(U.cur + CH, NOTICE, NOTICE_LEN) == 0 && memcmp(U.cur + CH + NOTICE_LEN, OK_LOCK, 9) == 0);
    /* the GET plaintext was still in the transport queue: discarded, never sent
     * (ungated, part of it was in the FIFO and left the device, T8) */
    CHECK(find(U.cur, U.cur_n, "C0FFEE11") < 0 && gate_clean());
    return 1;
}
static int test_g_err308_queue_only_and_order(void)
{
    uint32_t c1 = chunk_of(HELP_LEN);
    /* (b) HELP in flight, GET only in the queue (the FIFO stays empty) */
    CHECK(world_unlocked(0));
    U.cur_n = 0;
    stall();
    host_str("HELP\r\n"); step();
    CHECK(U.ep_busy && U.ep_len == c1 && U.ff_n == 0);
    host_str("GET 9\r\n"); step();
    CHECK(U.ff_n == 0 && A.cdc.tx_count == HELP_LEN - c1 + strlen(GET9) && ring_has("C0FFEE11"));
    host_str("LOCK\r\n"); step();
    CHECK(!vault_keys_is_unlocked() && A.discard_notices == 1u);
    resume(); drain();
    CHECK(U.cur_n == c1 + NOTICE_LEN + 9u && memcmp(U.cur, HELP_REF, c1) == 0 &&
          memcmp(U.cur + c1, NOTICE, NOTICE_LEN) == 0 && memcmp(U.cur + c1 + NOTICE_LEN, OK_LOCK, 9) == 0);
    CHECK(find(U.cur, U.cur_n, "C0FFEE11") < 0 && count_occ(U.cur, U.cur_n, "ERR 308") == 1);
    CHECK(well_formed_ignoring_empty(U.cur, U.cur_n) && gate_clean());
    /* (c) queue discard, two LOCKs in one burst: exactly one notice, in order */
    CHECK(world_unlocked(0));
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\nHELP\r\nGET 9\r\n"); step();
    CHECK(U.ep_len == CH && U.ff_n == 0);
    host_str("LOCK\r\nLOCK\r\n"); step();
    CHECK(!vault_keys_is_unlocked() && A.discard_notices == 1u);
    resume(); drain();
    CHECK(U.cur_n == CH + NOTICE_LEN + 18u && memcmp(U.cur, HELP_REF, HELP_LEN < CH ? HELP_LEN : CH) == 0 &&
          memcmp(U.cur + CH, NOTICE, NOTICE_LEN) == 0 && memcmp(U.cur + CH + NOTICE_LEN, OK_LOCK OK_LOCK, 18) == 0);
    CHECK(count_occ(U.cur, U.cur_n, "ERR 308") == 1 && well_formed(U.cur, U.cur_n));
    CHECK(find(U.cur, U.cur_n, "C0FFEE11") < 0 && gate_clean());
    return 1;
}
static int test_g_wipe_vault(void)
{
    char l[64];
    uint32_t c1 = chunk_of(HELP_LEN);
    CHECK(world_unlocked(0));
    U.cur_n = 0;
    stall();
    host_str("HELP\r\n"); step();
    host_str("WIPE REQUEST VAULT\r\n"); step();
    CHECK(U.ff_n == 0 && A.cdc.tx_count > 0 && A.sess.pend_op == VSESS_OP_WIPE_VAULT);   /* reply queued */
    snprintf(l, sizeof(l), "WIPE CONFIRM %08X\r\n", (unsigned)A.sess.pend_code);
    host_str(l); step();
    CHECK(A.sess.formatting == 1 && !vault_keys_is_unlocked() && A.discard_notices == 1u);
    resume(); drain();
    CHECK(U.cur_n == c1 + NOTICE_LEN + 23u && memcmp(U.cur, HELP_REF, c1) == 0 &&
          memcmp(U.cur + c1, NOTICE, NOTICE_LEN) == 0 &&
          memcmp(U.cur + c1 + NOTICE_LEN, "OK WIPE VAULT STARTED\r\n", 23) == 0);
    CHECK(find(U.cur, U.cur_n, "# confirm=") < 0 && gate_clean());
    for (int i = 0; i < 400 && A.sess.formatting; i++) step();
    CHECK(A.sess.formatting == 0 && A.discard_notices == 1u);
    return 1;
}
static int test_g_no_notice_on_disconnect(void)
{
    /* host keeps reading: only the armed chunk reaches the closing session */
    CHECK(world_unlocked(0));
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\nHELP\r\nGET 9\r\n"); step();
    CHECK(U.ep_len == CH && U.ff_n == 0 && A.cdc.tx_count > 0);
    host_close(CLOSE_HOST_READS_ON); steps(8);
    CHECK(!vault_keys_is_unlocked() && A.sess.state == VSESS_LOCKED && A.discard_notices == 0u);
    CHECK(U.old_n == CH && find(U.old, U.old_n, "ERR 308") < 0 && find(U.old, U.old_n, "C0FFEE11") < 0);
    host_open(); steps(4);
    cmd1("STATUS");
    CHECK(U.cur_n == STATUS_LEN && memcmp(U.cur, STATUS_REF, STATUS_LEN) == 0 && A.discard_notices == 0u);
    /* host stops: the armed chunk is stale in the next session (R-USB1), no notice */
    CHECK(world_unlocked(0));
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\nHELP\r\nGET 9\r\n"); step();
    host_close(CLOSE_HOST_STOPS); steps(8);
    CHECK(!vault_keys_is_unlocked() && A.discard_notices == 0u && A.cdc.tx_count == 0 && U.ff_n == 0);
    host_open(); steps(4);
    cmd1("STATUS");
    CHECK(U.cur_n == CH + STATUS_LEN && find(U.cur, U.cur_n, "ERR 308") < 0 && find(U.cur, U.cur_n, "C0FFEE11") < 0);
    CHECK(gate_clean());
    return 1;
}
/* T6g: the pre-7B R-USB3 XFAIL, in the firmware configuration */
static int gtwo_help_in_flight(void)
{
    if (!world_locked(0)) return 0;
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\n");
    step();
    return U.ep_len == CH && U.ff_n == 0 && A.cdc.tx_count == 2u * HELP_LEN - CH;
}
static int test_g_reconnect_stale(void)
{
    uint8_t ref[1600];
    /* outcome A, slow host */
    CHECK(gtwo_help_in_flight());
    help3(ref);
    U.host_rate = 64;
    host_close(CLOSE_HOST_READS_ON); steps(12);
    CHECK(U.ff_n == 0 && !U.ep_busy && U.old_n == CH && memcmp(U.old, ref, CH) == 0);
    host_open(); steps(4);
    cmd1("STATUS");
    CHECK(U.cur_n == STATUS_LEN && memcmp(U.cur, STATUS_REF, STATUS_LEN) == 0);
    /* outcome A, fast host: the completion is processed before the DTR ACK in
     * the same tud_task; with the gate nothing is in the FIFO to chain */
    CHECK(gtwo_help_in_flight());
    host_close(CLOSE_HOST_READS_ON); steps(4);
    CHECK(U.ff_n == 0 && !U.ep_busy);
    CHECK(U.old_n == CH && memcmp(U.old, ref, CH) == 0);          /* R-USB3 (was XFAIL) */
    host_open(); steps(4);
    cmd1("STATUS");
    CHECK(U.cur_n == STATUS_LEN && memcmp(U.cur, STATUS_REF, STATUS_LEN) == 0);
    /* outcome B: the host stops reading; the armed chunk reaches the new session */
    CHECK(gtwo_help_in_flight());
    host_close(CLOSE_HOST_STOPS); steps(4);
    CHECK(U.ff_n == 0 && U.ep_busy && U.ep_len == CH);
    host_open(); steps(4);
    cmd1("STATUS");
    CHECK(U.cur_n == CH + STATUS_LEN && memcmp(U.cur, ref, CH) == 0 &&
          memcmp(U.cur + CH, STATUS_REF, STATUS_LEN) == 0);
    KNOWN(U.cur_n == STATUS_LEN, "R-USB1b",
          "a stale armed chunk (<= 511 bytes) precedes the first reply of a new session; no safe "
          "cancellation exists (Batch 3C gate step 4 would STOP)");
    CHECK(gate_clean());
    return 1;
}
/* T14 in the firmware configuration */
static int gtwo_help_and_get(void)
{
    if (!world_unlocked(0)) return 0;
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\nGET 9\r\n");
    step();
    return U.ep_len == CH && U.ff_n == 0 && A.cdc.tx_count == 2u * HELP_LEN + strlen(GET9) - CH &&
           ring_has("C0FFEE11") && find(U.ff, FF_DEPTH, "C0FFEE11") < 0;
}
static int test_g_latch_dtr_first(void)
{
    uint32_t ev;
    CHECK(gtwo_help_and_get());
    ev = A.cdc.link_down_events;
    U.ls_first = 1;
    host_close(CLOSE_HOST_READS_ON);
    host_step();
    usb_task();
    CHECK(U.ff_n == 0 && !U.ep_busy);
    CHECK(A.sess.state == VSESS_UNLOCKED && vault_keys_is_unlocked());       /* no teardown in the callback */
    CHECK(A.cdc.link_down_events == ev + 1u && A.cdc.link_down_seen == ev);
    vault_app_poll(&A);
    CHECK(!vault_keys_is_unlocked() && A.sess.state == VSESS_LOCKED && A.discard_notices == 0 && ring_zero());
    steps(8);
    CHECK(U.old_n == CH && find(U.old, U.old_n, "C0FFEE11") < 0 && find(U.old, U.old_n, "ERR 308") < 0);
    host_open(); steps(4);
    cmd1("STATUS");
    CHECK(U.cur_n == STATUS_LEN && memcmp(U.cur, STATUS_REF, STATUS_LEN) == 0 && gate_clean());
    return 1;
}
static int test_g_latch_completion_first(void)
{
    CHECK(gtwo_help_and_get());
    U.ls_first = 0;
    host_close(CLOSE_HOST_READS_ON);
    host_step();
    usb_task();
    CHECK(!U.ep_busy && U.ff_n == 0);            /* nothing chained (ungated: T14b chains) */
    vault_app_poll(&A);
    CHECK(!vault_keys_is_unlocked() && A.discard_notices == 0 && ring_zero());
    steps(8);
    CHECK(U.old_n == CH && find(U.old, U.old_n, "C0FFEE11") < 0 && gate_clean());
    return 1;
}
static int test_g_fast_toggles(void)
{
    uint32_t s0;
    char l[100];
    CHECK(world_unlocked(0));
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\nHELP\r\nGET 9\r\n"); step();
    CHECK(U.ep_len == CH && U.ff_n == 0 && ring_has("C0FFEE11"));
    s0 = A.cdc.sessions;
    queue_line_state(0); queue_line_state(1);
    step();
    CHECK(u_connected(NULL) == 1 && !vault_keys_is_unlocked() && A.sess.state == VSESS_LOCKED);
    CHECK(A.cdc.sessions == s0 + 1 && A.discard_notices == 0 && A.cdc.tx_count == 0 && ring_zero() && U.ff_n == 0);
    CHECK(U.ep_busy && U.ep_len == CH);          /* the armed chunk is not cancelled */
    resume(); drain();
    CHECK(U.cur_n == CH && memcmp(U.cur, HELP_REF, HELP_LEN < CH ? HELP_LEN : CH) == 0);
    CHECK(find(U.cur, U.cur_n, "C0FFEE11") < 0 && find(U.cur, U.cur_n, "ERR 308") < 0);
    U.cur_n = 0;
    cmd1("GET 9"); CHECK(final_is("ERR 303 WRONG_STATE") && !strstr(R, "data="));
    snprintf(l, sizeof(l), "UNLOCK %s", MHEX); cmd1(l); CHECK(final_is("OK UNLOCK"));
    cmd1("GET 9"); CHECK(strcmp(R, GET9) == 0);
    /* repeated disconnects with output pending, alternating host behaviour */
    for (int r = 0; r < 12; r++) {
        if (r % 2) stall(); else resume();
        host_str("HELP\r\nGET 9\r\n"); step();
        queue_line_state(0); step();
        CHECK(!vault_keys_is_unlocked() && A.sess.state == VSESS_LOCKED && A.cdc.tx_count == 0);
        queue_line_state(1); step();
        snprintf(l, sizeof(l), "UNLOCK %s\r\n", MHEX); resume(); drain(); host_str(l); step(); drain();
    }
    CHECK(gate_clean());
    return 1;
}
/* bus reset (DCD fails the armed transfer, usbd resets CDC) and remount */
static void bus_reset_fake(void)
{
    if (U.ep_busy) {                              /* XFER_RESULT_FAILED, then cdcd_xfer_cb */
        U.ep_busy = 0; U.ep_done = 0;
        if (U.txc_hook_on) main_tx_complete_cb();
        (void)ep_flush();                         /* tud_ready still true here */
    }
    U.ff_rd = 0; U.ff_n = 0; if (U.scrub) memset(U.ff, 0, sizeof(U.ff));   /* cdcd_reset */
    U.rx_rd = 0; U.rx_n = 0; if (U.scrub) memset(U.rx, 0, sizeof(U.rx));
    U.ep_busy = 0; U.ep_len = 0; U.ep_done = 0;   /* armed transfer dropped (hardware gap) */
    U.ready = 0; set_dtr(0);                       /* unmounted, line_state cleared */
    U.host_reading = 0; U.host_port_open = 0; U.ls_n = 0;
}
static int test_g_bus_reset_remount(void)
{
    uint32_t x0;
    CHECK(world_unlocked(0));
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\nHELP\r\nGET 9\r\n"); step();
    CHECK(U.ep_len == CH && A.cdc.tx_inflight == 1);
    x0 = U.xfers;
    bus_reset_fake();
    CHECK(A.cdc.tx_inflight == 0 && U.xfers == x0);    /* FAILED hook opened the gate; nothing re-armed */
    steps(3);
    CHECK(!vault_keys_is_unlocked() && A.sess.state == VSESS_LOCKED && ring_zero() && A.discard_notices == 0);
    U.ready = 1; vault_app_tx_reset(&A);               /* tud_mount_cb */
    host_open(); steps(4);
    U.cur_n = 0;
    cmd1("STATUS");
    CHECK(RN == STATUS_LEN && memcmp(R, STATUS_REF, RN) == 0 && U.cur_n == STATUS_LEN);
    CHECK(find(U.cur, U.cur_n, "C0FFEE11") < 0 && find(U.old, U.old_n, "C0FFEE11") < 0 && gate_clean());
    return 1;
}
/* FAILED completion mid-session, then a reconfiguration without any completion */
static int test_g_failed_and_reconfig(void)
{
    uint8_t ref[1600];
    CHECK(world_locked(0));
    help3(ref);
    U.cur_n = 0;
    CHECK(prefill3help());
    U.ep_busy = 0; U.ep_done = 0;                       /* controller failed the transfer */
    main_tx_complete_cb(); (void)ep_flush();
    CHECK(A.cdc.tx_inflight == 0 && !U.ep_busy);
    resume(); drain();
    CHECK(U.cur_n == 3u * HELP_LEN - CH && memcmp(U.cur, ref + CH, U.cur_n) == 0);   /* lost chunk only */
    /* SET_CONFIG switch: endpoints closed, no event; the gate stays shut until mount */
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nHELP\r\n"); step();
    CHECK(U.ep_busy && A.cdc.tx_inflight == 1);
    U.ep_busy = 0; U.ep_done = 0; U.ep_len = 0;
    resume(); steps(10);
    CHECK(A.cdc.tx_inflight == 1 && U.cur_n == 0 && A.cdc.tx_count > 0);   /* model check: stuck */
    vault_app_tx_reset(&A);                             /* tud_mount_cb */
    drain();
    CHECK(U.cur_n == 2u * HELP_LEN - CH && memcmp(U.cur, ref + CH, U.cur_n) == 0 && quiet());
    return 1;
}
/* Stage 7C: F1-M1 under the gate. The first chunk (511 bytes) ends inside the
 * final line of the GET reply; LOCK discards the rest. ERR 308 marks the loss
 * but cannot repair the cut line, which looks like a final "OK" line. */
static int test_g_mid_line_truncation(void)
{
    uint8_t ref[700];
    uint32_t rest;
    CHECK(world_unlocked(0));
    CHECK(HELP_LEN < CH && HELP_LEN + strlen(GET9) > CH);          /* the cut falls in the GET reply */
    memcpy(ref, HELP_REF, HELP_LEN); memcpy(ref + HELP_LEN, GET9, strlen(GET9));
    rest = HELP_LEN + (uint32_t)strlen(GET9) - CH;
    U.cur_n = 0;
    stall();
    host_str("HELP\r\nGET 9\r\n");
    step();
    CHECK(U.ep_busy && U.ep_len == CH && U.ff_n == 0 && A.cdc.tx_count == rest);
    CHECK(find(U.ep, U.ep_len, "# data=C0FFEE11") >= 0);             /* plaintext already in flight */
    host_str("LOCK\r\n"); step();
    CHECK(!vault_keys_is_unlocked() && A.sess.state == VSESS_LOCKED && A.discard_notices == 1u);
    CHECK(A.cdc.tx_count == NOTICE_LEN + 9u && U.ff_n == 0 && ring_zero() == 0);   /* notice + OK LOCK queued */
    resume(); drain();
    CHECK(U.cur_n == CH + NOTICE_LEN + 9u && memcmp(U.cur, ref, CH) == 0 &&
          memcmp(U.cur + CH, NOTICE, NOTICE_LEN) == 0 && memcmp(U.cur + CH + NOTICE_LEN, OK_LOCK, 9) == 0);
    CHECK(find(U.cur, U.cur_n, "OK GET l\r\nERR 308 OUTPUT_DISCARDED\r\nOK LOCK\r\n") >= 0);   /* cut line ended by the notice */
    CHECK(find(U.cur, U.cur_n, "len=4") < 0);                                   /* the discarded tail never left */
    CHECK(find(U.cur, U.cur_n, "C0FFEE11") >= 0);                               /* in-flight plaintext is not recalled */
    KNOWN(well_formed(U.cur, U.cur_n) && count_finals(U.cur, U.cur_n) == 3, "F1-M1 (gated)",
          "a cut inside the in-flight chunk leaves 'OK GET l', which looks like a final line; "
          "ERR 308 marks the loss but cannot repair an in-flight transfer");
    CHECK(gate_clean());
    return 1;
}
/* ZLP: the gate never produces a multiple-of-512 transfer; ungated it does */
static int test_g_zlp(void)
{
    CHECK(world_locked(0));
    for (int i = 0; i < 6; i++) { U.cur_n = 0; CHECK(prefill3help()); resume(); drain(); }
    CHECK(U.zlps == 0 && gate_clean());
    /* model check, ungated: bytes wait behind an armed transfer, and a reply
     * 512-byte transfer that completes with an empty FIFO gets a ZLP */
    g_gate = 0;
    CHECK(world_locked(0));
    U.cur_n = 0; CHECK(prefill3help()); resume(); drain();
    CHECK(U.max_behind > 0 && U.cur_n == 3u * HELP_LEN);
    {
        uint32_t z0 = U.zlps;
        uint8_t d[512];
        memset(d, 'x', sizeof(d));
        stall();
        CHECK(u_tx_write(NULL, d, 512) == 512 && U.ep_busy && U.ep_len == 512 && U.ff_n == 0);
        resume(); host_step(); usb_task();
        CHECK(U.zlps == z0 + 1u && U.ep_busy && U.ep_len == 0);   /* fake follows the real rule (U7) */
        host_step(); usb_task();
        CHECK(!U.ep_busy);
    }
    g_gate = 1;
    return 1;
}
/* artificial short writes: one write per transfer, order kept */
static int test_g_short_writes(void)
{
    uint8_t ref[1600];
    CHECK(world_locked(0));
    help3(ref);
    U.cur_n = 0;
    U.art_limit = 7;
    resume();
    host_str("HELP\r\n"); step(); drain();
    CHECK(U.cur_n == HELP_LEN && memcmp(U.cur, HELP_REF, HELP_LEN) == 0);
    U.art_limit = 0;
    CHECK(gate_clean() && A.cdc.tx_errors == 0);
    return 1;
}

static int runt(const char *name, int (*fn)(void))
{
    int ok = fn();
    vault_keys_lock();
    printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
    return ok;
}
int main(void)
{
    int p = 0, n = 0;
#define T_(name, fn) do { g_gate = 1; n++; p += runt(name, fn); } while (0)          /* firmware */
#define TU_(name, fn) do { g_gate = 0; n++; p += runt(name " [ungated mode]", fn); g_gate = 1; } while (0)
#define TB_(name, fn) do { T_(name, fn); TU_(name, fn); } while (0)
    printf("HOST tests: USB TX path, three-stage fake CDC (TinyUSB/Corigine semantics), F1 regression\n");
    T_("T0 model fidelity: FIFO, endpoint, clear, DTR, completion chain", test_model_fidelity);
    TB_("T1 partial TX then LOCK while already LOCKED", test_lock_while_locked_partial);
    TB_("T2 STATUS while already RECOVERY_REQUIRED", test_status_in_recovery);
    TB_("T3a FORMAT completion (success) keeps queued output", test_format_completion_success);
    TB_("T3b FORMAT completion (failure) enters recovery", test_format_completion_failure);
    TU_("T4 idle timeout lock with reliable time", test_idle_timeout_lock);
    T_("T5a disconnect with response in flight, host keeps reading", test_disconnect_in_flight_host_reads_on);
    T_("T5b disconnect with response in flight, host stops reading", test_disconnect_in_flight_host_stops);
    TU_("T6 reconnect and stale in-flight bytes, both host outcomes", test_reconnect_stale_in_flight_ungated);
    T_("T7 response ordering when a clear occurs between commands", test_ordering_with_clear);
    TU_("T8 mid-line truncation", test_mid_line_truncation);
    TU_("T9 zero-byte and partial writes combined with a clear", test_zero_partial_writes_with_clear);
    TB_("T10 queue wraparound combined with a clear", test_wraparound_with_clear);
    T_("T11 repeated LOCK", test_repeated_lock);
    T_("T12 '# data=' only while UNLOCKED (incl. META REPAIR, FORMAT AUTH)", test_plaintext_only_while_unlocked);
    T_("T13a ERR 308: none without pending output, repeated LOCK, in-flight only", test_b_no_pending_no_notice);
    TU_("T13b ERR 308: FIFO-only discard, empty-line case", test_b_fifo_only_and_empty_line);
    TU_("T13c ERR 308: queue+FIFO discard, partial line, exactly one, order", test_b_ring_and_fifo_partial_line);
    T_("T13d ERR 308: queue-only discard", test_b_ring_only);
    TU_("T13e ERR 308: WIPE VAULT from UNLOCKED", test_b_wipe_vault_from_unlocked);
    TU_("T13f ERR 308: never on disconnect or connect", test_b_no_notice_on_disconnect_or_connect);
    TU_("T14a R3-1b DTR-ACK first: FIFO cleared at once, plaintext not chained", test_r31_dtr_first_clears_fifo);
    TU_("T14b completion first: one chained transfer at most, no ERR 308", test_r31_completion_first_bound);
    TU_("T14c R3-1 drop+rise in one tud_task: locked fresh session, ERR 303 until UNLOCK", test_r31_fast_toggle_one_usb_task);
    T_("T14d model check: without the latch the toggle is missed", test_r31_without_latch_is_missed);
    T_("T15a gate: multiple queued responses, one transfer at a time", test_g_multiple_queued);
    T_("T15b gate: no automatic chained transfer", test_g_no_automatic_chain);
    T_("T15c gate: ZLP never generated (ungated model check)", test_g_zlp);
    T_("T15d gate: artificial short writes keep order", test_g_short_writes);
    T_("T16a gate: idle lock, ERR 308 after the in-flight chunk, plaintext never sent", test_g_idle_lock_err308);
    T_("T16b gate: LOCK with plaintext queued: discarded, never sent", test_g_lock_with_plaintext_queued);
    T_("T16c gate: ERR 308 queue-only discard, FIFO stays empty, exactly one, order", test_g_err308_queue_only_and_order);
    T_("T16d gate: ERR 308 on WIPE VAULT from UNLOCKED", test_g_wipe_vault);
    T_("T16e gate: no ERR 308 on disconnect; one chunk to the closing session", test_g_no_notice_on_disconnect);
    T_("T17 gate: reconnect and stale in-flight bytes (T6g, R-USB3)", test_g_reconnect_stale);
    T_("T18a gate: DTR-ACK first, latch, no plaintext chained", test_g_latch_dtr_first);
    T_("T18b gate: completion first: nothing chained (R-USB3)", test_g_latch_completion_first);
    T_("T18c gate: fast toggles and repeated disconnects", test_g_fast_toggles);
    T_("T19 gate: bus reset and remount", test_g_bus_reset_remount);
    T_("T20 gate: FAILED completion; reconfiguration needs the mount reset", test_g_failed_and_reconfig);
    T_("T21 gate: mid-line cut inside the in-flight chunk (F1-M1 under the gate)", test_g_mid_line_truncation);
    printf("%d/%d tests passed; known failures (XFAIL) %d; unexpected passes (XPASS) %d (HELP_LEN %u, chunk %u)\n",
           p, n, g_xfail, g_xpass, (unsigned)HELP_LEN, (unsigned)VOSP_CDC_TX_CHUNK);
    return (p == n && g_xpass == 0) ? 0 : 1;
}
