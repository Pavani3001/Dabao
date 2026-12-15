/*
 * HOST tests for the VOSP/1 USB CDC transport adapter (Milestone 4D).
 *
 * A fake CDC device stands in for TinyUSB: a 512-byte receive FIFO and a
 * small transmit FIFO that a simulated host drains. No USB, no board, no
 * hardware. The functions that look like vault or RRAM entry points are
 * TRAPS; if the transport or parser ever referenced one, backend_calls
 * would be non-zero.
 */
#include "vault_cdc_transport.h"
#include <stdio.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "    failure at line %d: %s\n", __LINE__, #c); return 0; } } while (0)

/* ---------- trap doubles for every backend ---------- */
static unsigned backend_calls;
int vault_store_put() { backend_calls++; return -1; }
int vault_store_get() { backend_calls++; return -1; }
int vault_store_init() { backend_calls++; return -1; }
int vault_keys_unlock() { backend_calls++; return -1; }
void vault_keys_lock() { backend_calls++; }
int vault_keys_is_unlocked() { backend_calls++; return 0; }
int vault_record_encrypt() { backend_calls++; return -1; }
int vault_record_decrypt() { backend_calls++; return -1; }
int vault_rram_adapter_read() { backend_calls++; return -1; }
int vault_rram_adapter_write_page() { backend_calls++; return -1; }
void rram_read() { backend_calls++; }
int rram_write() { backend_calls++; return -1; }
int rram_write_page() { backend_calls++; return -1; }
int aes_set_key() { backend_calls++; return -1; }
int hmac_sha256() { backend_calls++; return -1; }
int hkdf_sha256_extract() { backend_calls++; return -1; }
int trng_generate() { backend_calls++; return -1; }

/* ---------- fake CDC device ---------- */
#define RX_CAP 512u
#define HOST_CAP 262144u

typedef struct {
    uint8_t guard_lo[32];
    uint8_t rx[RX_CAP];
    uint32_t rx_head, rx_count;
    uint8_t tx[4096];
    uint32_t tx_cap, tx_count;          /* device TX FIFO, capacity configurable */
    uint8_t guard_hi[32];
    int connected;
    uint32_t write_limit;               /* max bytes accepted per tx_write, 0 = no limit */
    int write_zero, write_overreport, read_char_fail, avail_zero;
    uint32_t read_calls, write_calls, flush_calls, rx_flush_calls, tx_clear_calls, write_offered_max;
    uint8_t *host;                      /* bytes the simulated host has received */
    uint32_t host_len;
} fake_t;

static fake_t F;
static uint8_t host_buf[HOST_CAP];

static void fake_reset(uint32_t tx_cap)
{
    memset(&F, 0, sizeof(F));
    memset(F.guard_lo, 0xC5, sizeof(F.guard_lo));
    memset(F.guard_hi, 0xC5, sizeof(F.guard_hi));
    F.tx_cap = tx_cap;
    F.connected = 1;
    F.host = host_buf;
    memset(host_buf, 0, sizeof(host_buf));
}
static int fake_guards_ok(void)
{
    for (size_t i = 0; i < sizeof(F.guard_lo); i++)
        if (F.guard_lo[i] != 0xC5 || F.guard_hi[i] != 0xC5) return 0;
    return 1;
}

static int f_connected(void *c) { (void)c; return F.connected; }
static uint32_t f_rx_available(void *c) { (void)c; return F.rx_count; }
static int32_t f_rx_read_char(void *c)
{
    int32_t v;
    (void)c;
    F.read_calls++;
    if (F.read_char_fail || F.rx_count == 0) return -1;
    v = F.rx[F.rx_head];
    F.rx_head = (F.rx_head + 1) % RX_CAP;
    F.rx_count--;
    return v;
}
static uint32_t f_tx_available(void *c)
{
    (void)c;
    return F.tx_cap - F.tx_count;
}
static uint32_t f_tx_write(void *c, const uint8_t *d, uint32_t n)
{
    uint32_t take = n;
    (void)c;
    F.write_calls++;
    if (n > F.write_offered_max) F.write_offered_max = n;
    if (F.write_zero) return 0;
    if (take > F.tx_cap - F.tx_count) take = F.tx_cap - F.tx_count;
    if (F.write_limit && take > F.write_limit) take = F.write_limit;
    memcpy(F.tx + F.tx_count, d, take);
    F.tx_count += take;
    return F.write_overreport ? take + 5u : take;
}
static void f_tx_flush(void *c) { (void)c; F.flush_calls++; }
static void f_rx_flush(void *c) { (void)c; F.rx_head = F.rx_count = 0; F.rx_flush_calls++; }
static void f_tx_clear(void *c) { (void)c; F.tx_count = 0; F.tx_clear_calls++; }

static const vosp_cdc_ops_t OPS = {NULL, f_connected, f_rx_available, f_rx_read_char,
                                   f_tx_available, f_tx_write, f_tx_flush, f_rx_flush, f_tx_clear};

/* instance with guard bytes on both sides */
static struct { uint8_t lo[64]; vosp_cdc_t c; uint8_t hi[64]; } G;
#define C (G.c)

static int instance_guards_ok(void)
{
    for (size_t i = 0; i < sizeof(G.lo); i++) if (G.lo[i] != 0xA7 || G.hi[i] != 0xA7) return 0;
    return 1;
}
static int invariants_ok(void)
{
    return C.tx_count <= VOSP_CDC_TX_QUEUE && C.tx_head < VOSP_CDC_TX_QUEUE &&
           C.proto.len <= VOSP_MAX_LINE && fake_guards_ok() && instance_guards_ok() &&
           F.rx_count <= RX_CAP && F.tx_count <= F.tx_cap;
}

static void setup(uint32_t tx_cap)
{
    fake_reset(tx_cap);
    memset(G.lo, 0xA7, sizeof(G.lo));
    memset(G.hi, 0xA7, sizeof(G.hi));
    vosp_cdc_init(&C, &OPS);
}

/* host side */
static uint32_t host_send(const void *d, uint32_t n)    /* returns bytes the FIFO accepted */
{
    const uint8_t *p = (const uint8_t *)d;
    uint32_t i = 0;
    while (i < n && F.rx_count < RX_CAP) {
        F.rx[(F.rx_head + F.rx_count) % RX_CAP] = p[i++];
        F.rx_count++;
    }
    return i;
}
static void host_drain(uint32_t max)
{
    uint32_t n = F.tx_count < max ? F.tx_count : max;
    if (F.host_len + n > HOST_CAP) n = HOST_CAP - F.host_len;
    memcpy(F.host + F.host_len, F.tx, n);
    F.host_len += n;
    memmove(F.tx, F.tx + n, F.tx_count - n);
    F.tx_count -= n;
}
/* One poll followed by a fully responsive host. */
static int poll_drain(void)
{
    vosp_cdc_poll(&C);
    host_drain(0xFFFFFFFFu);
    return invariants_ok();
}
/* Send everything through the 512-byte FIFO with a responsive host. */
static int send_all(const void *d, uint32_t n)
{
    const uint8_t *p = (const uint8_t *)d;
    uint32_t off = 0, idle = 0;
    while (off < n && idle < 100000) {
        uint32_t took = host_send(p + off, n - off);
        off += took;
        idle = took ? 0 : idle + 1;
        if (!poll_drain()) return 0;
    }
    for (int i = 0; i < 64; i++) if (!poll_drain()) return 0;
    return off == n;
}
static const char *out(void)
{
    static char text[HOST_CAP + 1];
    memcpy(text, F.host, F.host_len);
    text[F.host_len] = 0;
    return text;
}

#define STATUS_OK "OK STATUS proto=VOSP/1 backend=disabled hardware=unverified vault=not_reported\r\n"
#define LOCK_OK   "OK LOCK protocol_only vault_state=unchanged\r\n"
#define NI(x)     "ERR 200 NOT_IMPLEMENTED " x "\r\n"
#define E100 "ERR 100 EMPTY\r\n"
#define E101 "ERR 101 LINE_TOO_LONG\r\n"
#define E102 "ERR 102 BAD_CHAR\r\n"
#define E103 "ERR 103 TOO_MANY_TOKENS\r\n"
#define E105 "ERR 105 UNKNOWN_COMMAND\r\n"
#define E106 "ERR 106 BAD_ARG_COUNT\r\n"
#define E107 "ERR 107 BAD_ARGUMENT\r\n"

/* reference response text, produced by the parser alone */
static char ref_buf[HOST_CAP];
static uint32_t ref_len;
static int ref_sink(void *ctx, const uint8_t *d, uint32_t n)
{
    (void)ctx;
    memcpy(ref_buf + ref_len, d, n);
    ref_len += n;
    return 0;
}
static const char *reference(const char *in, uint32_t n)
{
    vosp_t p;
    ref_len = 0;
    vosp_init(&p, ref_sink, NULL);
    vosp_feed(&p, (const uint8_t *)in, n);
    ref_buf[ref_len] = 0;
    return ref_buf;
}

/* ================= tests ================= */

static int test_one_command(void)
{
    setup(512);
    CHECK(send_all("STATUS\n", 7));
    CHECK(strcmp(out(), STATUS_OK) == 0);
    CHECK(C.sessions == 1 && C.responses_dropped == 0 && C.tx_errors == 0 && C.rx_errors == 0);
    CHECK(F.flush_calls >= 1);
    return 1;
}

static int test_split_packets(void)
{
    static const char *chunks[] = {"ST", "AT", "US", "\n"};
    setup(512);
    for (int i = 0; i < 4; i++) {
        host_send(chunks[i], (uint32_t)strlen(chunks[i]));
        CHECK(poll_drain());
        CHECK(i == 3 || F.host_len == 0);              /* nothing before the line ends */
    }
    CHECK(strcmp(out(), STATUS_OK) == 0);
    /* one byte per packet */
    setup(512);
    {
        const char *s = "GET 5\nLOCK\n";
        for (size_t i = 0; i < strlen(s); i++) { host_send(s + i, 1); CHECK(poll_drain()); }
    }
    CHECK(strcmp(out(), NI("GET") LOCK_OK) == 0);
    return 1;
}

static int test_multiple_commands_in_one_packet(void)
{
    static const char in[] = "STATUS\nLOCK\nGET 1\nFOO\n\nUNLOCK\nSTORE 1 2\nLIST\nVERIFY\nVERIFY 3\n";
    setup(512);
    CHECK(send_all(in, (uint32_t)strlen(in)));
    CHECK(strcmp(out(), STATUS_OK LOCK_OK NI("GET") E105 E100 NI("UNLOCK") NI("STORE")
                        NI("LIST") NI("VERIFY") NI("VERIFY")) == 0);
    CHECK(strcmp(out(), reference(in, (uint32_t)strlen(in))) == 0);
    return 1;
}

static int test_crlf_split(void)
{
    setup(512);
    host_send("STATUS\r", 7); CHECK(poll_drain());
    CHECK(strcmp(out(), STATUS_OK) == 0);               /* CR already completed the line */
    host_send("\nSTATUS\r\n", 9); CHECK(poll_drain());
    CHECK(strcmp(out(), STATUS_OK STATUS_OK) == 0);     /* the lone LF was swallowed */
    return 1;
}

static int test_repeated_commands(void)
{
    static char in[3000];
    uint32_t n = 0;
    for (int i = 0; i < 300; i++) { memcpy(in + n, "STATUS\r\n", 8); n += 8; }
    setup(512);
    CHECK(send_all(in, n));
    CHECK(F.host_len == 300u * strlen(STATUS_OK));
    for (int i = 0; i < 300; i++) CHECK(memcmp(F.host + i * strlen(STATUS_OK), STATUS_OK, strlen(STATUS_OK)) == 0);
    CHECK(C.responses_dropped == 0 && C.rx_errors == 0 && C.tx_errors == 0);
    return 1;
}

static int test_disconnect_and_reconnect(void)
{
    setup(512);
    /* partial command is discarded on disconnect */
    host_send("STAT", 4); CHECK(poll_drain());
    CHECK(C.proto.len == 4);
    F.connected = 0; CHECK(poll_drain());
    CHECK(C.proto.len == 0 && F.tx_clear_calls >= 1);
    F.connected = 1; CHECK(poll_drain());
    host_send("US\n", 3); CHECK(poll_drain());
    CHECK(strcmp(out(), E105) == 0);                    /* "US", not a completed "STATUS" */
    CHECK(C.sessions == 2);
    /* bytes that arrive while disconnected never run */
    setup(512);
    F.connected = 0;
    host_send("STATUS\n", 7);
    CHECK(poll_drain());
    CHECK(F.rx_count == 0 && F.host_len == 0);
    F.connected = 1;
    CHECK(poll_drain());
    CHECK(F.host_len == 0);
    /* queued but unsent output is dropped, not delivered to the next session */
    setup(64);
    F.write_zero = 1;                                   /* host is not reading */
    host_send("HELP\n", 5);
    vosp_cdc_poll(&C);
    CHECK(C.tx_count > 0);
    F.connected = 0; vosp_cdc_poll(&C);
    CHECK(C.tx_count == 0 && F.tx_count == 0);
    F.connected = 1; F.write_zero = 0;
    CHECK(poll_drain());
    CHECK(F.host_len == 0);
    /* repeated cycles */
    setup(512);
    for (int i = 0; i < 6; i++) {
        F.connected = 1;
        host_send("STATUS\n", 7); CHECK(poll_drain());
        F.connected = 0; CHECK(poll_drain());
    }
    CHECK(F.host_len == 6u * strlen(STATUS_OK) && C.sessions == 6);
    return 1;
}

static int test_backpressure(void)
{
    static char in[200];
    uint32_t n = 0, polls = 0;
    const char *want;
    char expect[4096];
    for (int i = 0; i < 5; i++) { memcpy(in + n, "HELP\n", 5); n += 5; }
    want = reference(in, n);
    CHECK(strlen(want) < sizeof(expect));
    strcpy(expect, want);
    setup(64);                                          /* tiny CDC TX FIFO, host not draining */
    CHECK(host_send(in, n) == n);
    for (int i = 0; i < 40; i++) { vosp_cdc_poll(&C); CHECK(invariants_ok()); }
    CHECK(F.tx_count <= 64 && C.tx_count <= VOSP_CDC_TX_QUEUE && C.responses_dropped == 0);
    /* with the queue full the receiver stops: input stays in the CDC FIFO */
    CHECK(F.rx_count > 0 || C.tx_count + VOSP_MAX_RESPONSE > VOSP_CDC_TX_QUEUE || F.host_len == 0);
    /* now drain slowly; nothing may be lost or reordered */
    while ((F.rx_count || C.tx_count || F.tx_count || C.proto.len) && polls < 100000) {
        host_drain(11);
        vosp_cdc_poll(&C);
        CHECK(invariants_ok());
        polls++;
    }
    host_drain(0xFFFFFFFFu);
    CHECK(polls < 100000);
    CHECK(strcmp(out(), expect) == 0);
    CHECK(C.responses_dropped == 0);
    /* flood: far more input than the queue holds, never overflows or drops */
    {
        static char big[6000];
        uint32_t m = 0;
        for (int i = 0; i < 500 && m + 5 <= sizeof(big); i++) { memcpy(big + m, "HELP\n", 5); m += 5; }
        setup(64);
        for (uint32_t off = 0, step = 0; step < 200000 && (off < m || F.rx_count || C.tx_count || F.tx_count); step++) {
            off += host_send(big + off, m - off);
            vosp_cdc_poll(&C);
            CHECK(invariants_ok());
            host_drain(37);
        }
        host_drain(0xFFFFFFFFu);
        CHECK(C.responses_dropped == 0);
        CHECK(strcmp(out(), reference(big, m)) == 0);
    }
    return 1;
}

static int test_partial_transmit(void)
{
    static const char in[] = "HELP\nSTATUS\nGET 4\nFOO\nHELP\n";
    uint32_t polls = 0;
    for (uint32_t lim = 1; lim <= 7; lim += 3) {
        setup(512);
        F.write_limit = lim;
        host_send(in, (uint32_t)strlen(in));
        polls = 0;
        while ((F.rx_count || C.tx_count || F.tx_count) && polls++ < 100000) {
            vosp_cdc_poll(&C);
            CHECK(invariants_ok());
            host_drain(0xFFFFFFFFu);
        }
        CHECK(polls < 100000);
        CHECK(strcmp(out(), reference(in, (uint32_t)strlen(in))) == 0);   /* no loss, no duplication */
        CHECK(F.flush_calls > 0 && C.responses_dropped == 0 && C.tx_errors == 0);
    }
    return 1;
}

static int test_transport_errors(void)
{
    uint32_t calls;
    /* a stalled transmitter: bounded work per poll, no loss, recovers */
    setup(512);
    F.write_zero = 1;
    host_send("HELP\nSTATUS\n", 12);
    for (int i = 0; i < 20; i++) {
        calls = F.write_calls;
        vosp_cdc_poll(&C);
        CHECK(F.write_calls - calls <= 2 * 8);          /* at most two bounded passes */
        CHECK(invariants_ok());
    }
    CHECK(F.host_len == 0 && C.tx_count > 0);
    F.write_zero = 0;
    for (int i = 0; i < 5; i++) CHECK(poll_drain());
    CHECK(strcmp(out(), reference("HELP\nSTATUS\n", 12)) == 0);
    /* a transport that over-reports what it wrote is clamped and counted */
    setup(512);
    F.write_overreport = 1;
    host_send("STATUS\nSTATUS\n", 14);
    for (int i = 0; i < 4; i++) CHECK(poll_drain());
    CHECK(C.tx_errors > 0);
    CHECK(strcmp(out(), STATUS_OK STATUS_OK) == 0 && C.tx_count == 0);
    /* rx_available says yes but the read fails: counted, no spin */
    setup(512);
    F.read_char_fail = 1;
    host_send("STATUS\n", 7);
    calls = F.read_calls;
    vosp_cdc_poll(&C);
    CHECK(F.read_calls - calls == 1 && C.rx_errors == 1);
    F.read_char_fail = 0;
    CHECK(poll_drain());
    CHECK(strcmp(out(), STATUS_OK) == 0);
    /* TX FIFO reports no room */
    setup(0);
    host_send("STATUS\n", 7);
    for (int i = 0; i < 5; i++) CHECK(poll_drain());
    CHECK(F.host_len == 0 && C.tx_count == strlen(STATUS_OK) && F.write_calls == 0);
    return 1;
}

static int test_max_size_and_malformed(void)
{
    char line[300];
    static char junk[5001];
    /* 128 bytes accepted, 129 rejected, then recovery */
    memset(line, ' ', sizeof(line));
    memcpy(line, "GET 5", 5); line[128] = '\n';
    memcpy(line + 129, "STATUS\n", 7);
    setup(512);
    CHECK(send_all(line, 136));
    CHECK(strcmp(out(), NI("GET") STATUS_OK) == 0);
    memset(line, ' ', sizeof(line));
    memcpy(line + 123, "STATUS", 6); line[129] = '\n';
    memcpy(line + 130, "STATUS\n", 7);
    setup(512);
    CHECK(send_all(line, 137));
    CHECK(strcmp(out(), E101 STATUS_OK) == 0);
    /* 5000 junk bytes through the 512-byte FIFO, then a good command */
    memset(junk, 'A', 5000); junk[5000] = 0;
    setup(512);
    CHECK(send_all(junk, 5000));
    CHECK(send_all("\nSTATUS\n", 8));
    CHECK(strcmp(out(), E101 STATUS_OK) == 0);
    /* malformed input, each followed by recovery */
    setup(512);
    CHECK(send_all("STA\0TUS\nSTATUS\n", 15));
    CHECK(send_all("\x01\x02\nFOO\nGET -1\nA B C D E\nSTORE 1\n\t\n  \nSTATUS\n", 44));
    CHECK(strcmp(out(), E102 STATUS_OK E102 E105 E107 E103 E106 E102 E100 STATUS_OK) == 0);
    return 1;
}

static int test_no_echo(void)
{
    static const char *probes[] = {
        "UNLOCK SECRETMARKER123\n", "STORE 1 SECRETMARKER123\n", "FOO SECRETMARKER123\n",
        "SECRETMARKER123\n", "GET SECRETMARKER123\n", "secretmarker123\n", "LOCK SECRETMARKER123\n"};
    setup(512);
    for (size_t i = 0; i < sizeof(probes) / sizeof(probes[0]); i++)
        CHECK(send_all(probes[i], (uint32_t)strlen(probes[i])));
    CHECK(F.host_len > 0);
    CHECK(!strstr(out(), "SECRETMARKER") && !strstr(out(), "secretmarker"));
    /* a command that sits in a line buffer is not transmitted, and nothing
     * is sent until a complete line has been received */
    setup(512);
    host_send("UNLOCK", 6); CHECK(poll_drain());
    CHECK(F.host_len == 0);
    /* every response starts as "# ", "OK " or "ERR ": no stray echoed bytes */
    setup(512);
    CHECK(send_all("hello world\nfoo\n\n123\nSTATUS\nHELP\nGET 9\n", 41));
    {
        const char *p = out();
        while (*p) {
            CHECK((p[0] == '#' && p[1] == ' ') || strncmp(p, "OK ", 3) == 0 || strncmp(p, "ERR ", 4) == 0);
            p = strstr(p, "\r\n");
            CHECK(p != NULL);
            p += 2;
        }
    }
    return 1;
}

static int test_bounded_work_and_canaries(void)
{
    static char flood[4000];
    setup(512);
    memset(flood, 'x', sizeof(flood));
    for (int i = 0; i < 40; i++) {
        uint32_t before = F.read_calls;
        host_send(flood, (uint32_t)sizeof(flood));       /* fills the 512-byte FIFO */
        vosp_cdc_poll(&C);
        CHECK(F.read_calls - before <= VOSP_CDC_RX_BUDGET);   /* bounded per poll */
        CHECK(invariants_ok());
    }
    CHECK(F.write_offered_max <= VOSP_CDC_TX_QUEUE);
    /* init validation */
    {
        vosp_cdc_ops_t bad = OPS;
        vosp_cdc_t tmp;
        CHECK(vosp_cdc_init(NULL, &OPS) == -1);
        CHECK(vosp_cdc_init(&tmp, NULL) == -1);
        bad.connected = NULL;    CHECK(vosp_cdc_init(&tmp, &bad) == -1);
        bad = OPS; bad.rx_available = NULL; CHECK(vosp_cdc_init(&tmp, &bad) == -1);
        bad = OPS; bad.rx_read_char = NULL; CHECK(vosp_cdc_init(&tmp, &bad) == -1);
        bad = OPS; bad.tx_available = NULL; CHECK(vosp_cdc_init(&tmp, &bad) == -1);
        bad = OPS; bad.tx_write = NULL;     CHECK(vosp_cdc_init(&tmp, &bad) == -1);
        bad = OPS; bad.tx_flush = NULL;     CHECK(vosp_cdc_init(&tmp, &bad) == -1);
        bad = OPS; bad.rx_flush = NULL;     CHECK(vosp_cdc_init(&tmp, &bad) == -1);
        bad = OPS; bad.tx_clear = NULL;     CHECK(vosp_cdc_init(&tmp, &bad) == -1);
        vosp_cdc_poll(NULL);                              /* must not crash */
        memset(&tmp, 0, sizeof(tmp));
        vosp_cdc_poll(&tmp);                              /* uninitialised: ignored */
    }
    return 1;
}

static int test_no_backend_calls(void)
{
    static const char *all[] = {"HELP\n", "STATUS\n", "UNLOCK\n", "LOCK\n", "STORE 1 10\n", "GET 1\n",
                                "LIST\n", "VERIFY\n", "VERIFY 3\n", "FOO\n", "\n", "UNLOCK x\n"};
    unsigned before = backend_calls;
    setup(512);
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) CHECK(send_all(all[i], (uint32_t)strlen(all[i])));
    F.connected = 0; CHECK(poll_drain());
    F.connected = 1; CHECK(poll_drain());
    CHECK(backend_calls == before && backend_calls == 0);
    return 1;
}

static int run_test(const char *name, int (*t)(void))
{
    if (!t()) { fprintf(stderr, "FAIL: %s\n", name); return 0; }
    printf("PASS: %s\n", name);
    return 1;
}

/* ---------- Batch 1 additions: disconnect callback and protocol hook ---------- */
static unsigned disc_calls, hook_resets, hook_bytes;
static void *disc_ctx_seen;
static int (*hook_w)(void *, const uint8_t *, uint32_t);
static void *hook_wctx;
static void disc_cb(void *ctx) { disc_calls++; disc_ctx_seen = ctx; }
static int hook_feed(void *pctx, const uint8_t *d, uint32_t n)
{
    (void)pctx;
    for (uint32_t i = 0; i < n; i++) {
        hook_bytes++;
        if (d[i] == '\n') return hook_w(hook_wctx, (const uint8_t *)"OK HOOK\r\n", 9);
    }
    return 0;
}
static void hook_reset(void *pctx, int (*wr)(void *, const uint8_t *, uint32_t), void *wctx)
{
    (void)pctx;
    hook_resets++;
    hook_w = wr;
    hook_wctx = wctx;
}
static int test_b1_disconnect_callback(void)
{
    int tag = 7;
    setup(256);
    disc_calls = 0;
    CHECK(vosp_cdc_set_disconnect_cb(NULL, disc_cb, &tag) == -1);
    CHECK(vosp_cdc_set_disconnect_cb(&C, disc_cb, &tag) == 0);
    CHECK(send_all("STATUS\r\n", 8) && strcmp(out(), STATUS_OK) == 0);
    CHECK(disc_calls == 0);
    F.connected = 0;
    CHECK(poll_drain() && poll_drain() && poll_drain());
    CHECK(disc_calls == 1 && disc_ctx_seen == &tag);      /* once per link drop */
    F.connected = 1;
    CHECK(poll_drain());
    F.connected = 0;
    CHECK(poll_drain());
    CHECK(disc_calls == 2);
    CHECK(vosp_cdc_set_disconnect_cb(&C, NULL, &tag) == 0);
    F.connected = 1; CHECK(poll_drain());
    F.connected = 0; CHECK(poll_drain());
    CHECK(disc_calls == 2);
    return backend_calls == 0;
}
static int test_b1_protocol_hook(void)
{
    setup(256);
    hook_resets = hook_bytes = 0;
    CHECK(vosp_cdc_set_protocol(NULL, hook_feed, hook_reset, NULL) == -1);
    CHECK(vosp_cdc_set_protocol(&C, hook_feed, NULL, NULL) == -1);
    CHECK(vosp_cdc_set_protocol(&C, NULL, hook_reset, NULL) == -1);
    CHECK(vosp_cdc_set_protocol(&C, hook_feed, hook_reset, NULL) == 0);
    CHECK(hook_resets == 1 && hook_w != NULL && hook_wctx == &C);
    CHECK(send_all("STATUS\r\n", 8));
    CHECK(strcmp(out(), "OK HOOK\r\n") == 0 && hook_bytes == 8);   /* VOSP/1 did not run */
    F.connected = 0; CHECK(poll_drain());
    CHECK(hook_resets >= 3);              /* connect + disconnect resets go to the hook */
    F.connected = 1; CHECK(poll_drain());
    /* queue_write rejects bad args and is all-or-nothing */
    CHECK(vosp_cdc_queue_write(NULL, (const uint8_t *)"x", 1) == -1);
    CHECK(vosp_cdc_queue_write(&C, NULL, 1) == -1);
    {
        static uint8_t big[VOSP_CDC_TX_QUEUE + 1];
        uint32_t before = C.tx_count;
        CHECK(vosp_cdc_queue_write(&C, big, sizeof(big)) == -1 && C.tx_count == before);
    }
    /* back to VOSP/1 */
    CHECK(vosp_cdc_set_protocol(&C, NULL, NULL, NULL) == 0);
    F.host_len = 0;
    CHECK(send_all("STATUS\r\n", 8) && strcmp(out(), STATUS_OK) == 0);
    return backend_calls == 0 && invariants_ok();
}
static int test_b1_default_is_vosp1(void)
{
    setup(256);
    CHECK(C.hook_feed == NULL && C.hook_reset == NULL && C.on_disconnect == NULL);
    CHECK(send_all("LOCK\r\n", 6) && strcmp(out(), LOCK_OK) == 0);
    return backend_calls == 0;
}
/* ---------- Batch 1 correction A: TX queue plaintext clearing ---------- */
/* Every queue byte outside the pending region [head, head+count) is zero and
 * every pending byte is non-zero (responses never contain NUL). */
static int queue_clean(void)
{
    for (uint32_t i = 0; i < VOSP_CDC_TX_QUEUE; i++) {
        uint32_t rel = (i + VOSP_CDC_TX_QUEUE - C.tx_head) % VOSP_CDC_TX_QUEUE;
        int pending = rel < C.tx_count;
        if (pending && C.tx[i] == 0) return 0;
        if (!pending && C.tx[i] != 0) return 0;
    }
    return invariants_ok();
}
static void poll_nodrain(void) { vosp_cdc_poll(&C); }
static unsigned a_disc;
static void a_disc_cb(void *x) { (void)x; a_disc++; }
static int test_a_complete_transmission_clears(void)
{
    setup(256);
    CHECK(send_all("STATUS\r\n", 8) && strcmp(out(), STATUS_OK) == 0);
    CHECK(C.tx_count == 0 && C.tx_head == (uint32_t)strlen(STATUS_OK));
    CHECK(queue_clean());
    CHECK(send_all("LOCK\r\nSTATUS\r\n", 14) && queue_clean());
    return backend_calls == 0;
}
static int test_a_partial_transmission(void)
{
    uint32_t n = (uint32_t)strlen(STATUS_OK);
    setup(16);                                    /* device FIFO takes 16 bytes */
    host_send("STATUS\r\n", 8);
    poll_nodrain();
    CHECK(C.tx_head == 16 && C.tx_count == n - 16 && F.tx_count == 16);
    CHECK(memcmp(F.tx, STATUS_OK, 16) == 0);
    for (uint32_t i = 0; i < 16; i++) CHECK(C.tx[i] == 0);          /* sent: cleared */
    CHECK(memcmp(C.tx + 16, STATUS_OK + 16, n - 16) == 0);           /* unsent: intact */
    CHECK(queue_clean());
    /* write_limit: the transport accepts fewer bytes than offered */
    host_drain(0xFFFFFFFFu);
    F.write_limit = 5;
    poll_nodrain();
    CHECK(queue_clean());
    CHECK(memcmp(C.tx + C.tx_head, STATUS_OK + (n - C.tx_count), C.tx_count) == 0);
    F.write_limit = 0;
    for (int i = 0; i < 20 && C.tx_count; i++) { host_drain(0xFFFFFFFFu); poll_nodrain(); CHECK(queue_clean()); }
    host_drain(0xFFFFFFFFu);
    CHECK(C.tx_count == 0 && strcmp(out(), STATUS_OK) == 0 && queue_clean());
    /* over-reporting transport: only the offered chunk is cleared */
    setup(16);
    host_send("STATUS\r\n", 8);
    F.write_overreport = 1;
    poll_nodrain();
    CHECK(C.tx_errors > 0 && C.tx_head == 16 && C.tx_count == n - 16 && queue_clean());
    return backend_calls == 0;
}
static int test_a_zero_byte_transmission(void)
{
    uint32_t n = (uint32_t)strlen(STATUS_OK);
    setup(256);
    F.write_zero = 1;
    host_send("STATUS\r\n", 8);
    poll_nodrain();
    poll_nodrain();
    CHECK(C.tx_head == 0 && C.tx_count == n && memcmp(C.tx, STATUS_OK, n) == 0);
    CHECK(queue_clean());
    F.write_zero = 0;
    CHECK(poll_drain() && C.tx_count == 0 && strcmp(out(), STATUS_OK) == 0 && queue_clean());
    return backend_calls == 0;
}
static int test_a_disconnect_with_pending(void)
{
    setup(16);
    a_disc = 0;
    CHECK(vosp_cdc_set_disconnect_cb(&C, a_disc_cb, NULL) == 0);
    host_send("STATUS\r\nLOCK\r\n", 14);
    poll_nodrain();
    CHECK(C.tx_count > 0 && F.tx_count == 16);
    F.connected = 0;
    poll_nodrain();
    CHECK(C.tx_count == 0 && C.tx_head == 0 && F.tx_count == 0 && a_disc == 1);
    for (uint32_t i = 0; i < VOSP_CDC_TX_QUEUE; i++) CHECK(C.tx[i] == 0);
    CHECK(C.proto.len == 0 && queue_clean());
    /* reconnect after clearing: a clean session that works normally */
    F.connected = 1;
    F.tx_cap = 256;
    F.host_len = 0;
    CHECK(send_all("STATUS\r\n", 8) && strcmp(out(), STATUS_OK) == 0 && queue_clean());
    return backend_calls == 0;
}
static int test_a_explicit_discard(void)
{
    unsigned clears;
    setup(16);
    host_send("STATUS\r\nSTATUS\r\n", 16);
    poll_nodrain();
    CHECK(C.tx_count > 0);
    clears = F.tx_clear_calls;
    vosp_cdc_discard_tx(&C);                      /* LOCK / recovery path */
    CHECK(C.tx_count == 0 && C.tx_head == 0 && F.tx_count == 0 && F.tx_clear_calls == clears + 1);
    for (uint32_t i = 0; i < VOSP_CDC_TX_QUEUE; i++) CHECK(C.tx[i] == 0);
    vosp_cdc_discard_tx(&C);                      /* repeated: safe */
    vosp_cdc_discard_tx_cb(&C);
    vosp_cdc_discard_tx(NULL);
    vosp_cdc_discard_tx_cb(NULL);
    CHECK(queue_clean() && C.tx_count == 0);
    /* the session keeps working and the parser state is consistent */
    F.tx_cap = 256;
    F.host_len = 0;
    CHECK(send_all("LOCK\r\n", 6) && strcmp(out(), LOCK_OK) == 0 && queue_clean());
    return backend_calls == 0;
}
static int test_a_wraparound(void)
{
    uint32_t n = (uint32_t)strlen(STATUS_OK), k = 0, head;
    setup(256);
    /* advance the head close to the end of the ring */
    while (C.tx_head + n <= VOSP_CDC_TX_QUEUE - 1u) {
        CHECK(send_all("STATUS\r\n", 8) && queue_clean());
        k++;
    }
    head = C.tx_head;
    CHECK(head + n > VOSP_CDC_TX_QUEUE);          /* next response wraps */
    F.tx_cap = 16;
    host_send("STATUS\r\n", 8);
    poll_nodrain();
    CHECK(C.tx_count == n - 16 && C.tx_head == (head + 16) % VOSP_CDC_TX_QUEUE);
    CHECK(queue_clean());
    {   /* the unsent tail across the wrap still holds exactly the response */
        for (uint32_t i = 0; i < C.tx_count; i++)
            CHECK(C.tx[(C.tx_head + i) % VOSP_CDC_TX_QUEUE] == (uint8_t)STATUS_OK[16 + i]);
    }
    for (int i = 0; i < 40 && C.tx_count; i++) { host_drain(0xFFFFFFFFu); poll_nodrain(); CHECK(queue_clean()); }
    host_drain(0xFFFFFFFFu);
    CHECK(C.tx_count == 0 && C.tx_head < head && queue_clean());
    CHECK(F.host_len == (k + 1) * n);
    for (uint32_t r = 0; r <= k; r++) CHECK(memcmp(F.host + r * n, STATUS_OK, n) == 0);
    return backend_calls == 0;
}
/* ---------- Batch 3D Stage 4B: discard report, FIFO capacity, in_reset ---------- */
static int test_d_discard_report(void)
{
    uint32_t n = (uint32_t)strlen(STATUS_OK), clears;
    /* no capacity sample before the first reset: only the queue counts */
    setup(256);
    CHECK(C.tx_fifo_cap == 0 && C.in_reset == 0);
    F.tx_count = 5;                                   /* FIFO bytes not yet measurable */
    CHECK(vosp_cdc_discard_tx_report(&C) == 0 && F.tx_count == 0);
    CHECK(C.tx_fifo_cap == 256);                      /* sampled after its own tx_clear */
    /* connect reset samples it */
    setup(256);
    poll_nodrain();
    CHECK(C.tx_fifo_cap == 256 && C.was_connected == 1);
    /* nothing pending */
    CHECK(vosp_cdc_discard_tx_report(&C) == 0);
    /* FIFO only */
    host_send("STATUS\r\n", 8);
    poll_nodrain();
    CHECK(C.tx_count == 0 && F.tx_count == n);
    clears = F.tx_clear_calls;
    CHECK(vosp_cdc_discard_tx_report(&C) == 1 && F.tx_count == 0 && F.tx_clear_calls == clears + 1);
    CHECK(vosp_cdc_discard_tx_report(&C) == 0);       /* repeated: nothing left */
    /* queue only (fake refuses writes) */
    F.write_zero = 1;
    host_send("STATUS\r\n", 8);
    poll_nodrain();
    CHECK(C.tx_count == n && F.tx_count == 0);
    CHECK(vosp_cdc_discard_tx_report(&C) == 1 && C.tx_count == 0 && C.tx_head == 0 && queue_clean());
    for (uint32_t i = 0; i < VOSP_CDC_TX_QUEUE; i++) CHECK(C.tx[i] == 0);
    F.write_zero = 0;
    /* queue and FIFO */
    setup(16);
    host_send("STATUS\r\n", 8);
    poll_nodrain();
    CHECK(C.tx_count == n - 16 && F.tx_count == 16);
    CHECK(vosp_cdc_discard_tx_report(&C) == 1 && C.tx_count == 0 && F.tx_count == 0);
    CHECK(vosp_cdc_discard_tx_report(&C) == 0);
    /* NULL */
    CHECK(vosp_cdc_discard_tx_report(NULL) == 0 && vosp_cdc_in_reset(NULL) == 0);
    /* the session keeps working, VOSP/1 replies unchanged */
    F.tx_cap = 256; F.host_len = 0;
    CHECK(send_all("STATUS\r\n", 8) && strcmp(out(), STATUS_OK) == 0 && queue_clean());
    return backend_calls == 0;
}
static int d_seen_hook, d_seen_disc;
static int d_feed(void *p, const uint8_t *d, uint32_t len) { (void)p; (void)d; (void)len; return 0; }
static void d_reset(void *p, int (*w)(void *, const uint8_t *, uint32_t), void *wctx)
{
    (void)p; (void)w; (void)wctx;
    d_seen_hook = vosp_cdc_in_reset(&C);
}
static void d_disc(void *x) { (void)x; d_seen_disc = 10 + vosp_cdc_in_reset(&C); }
static int test_d_in_reset(void)
{
    setup(256);
    d_seen_hook = -1; d_seen_disc = -1;
    CHECK(vosp_cdc_set_protocol(&C, d_feed, d_reset, NULL) == 0);
    CHECK(d_seen_hook == 1 && vosp_cdc_in_reset(&C) == 0);           /* set inside the hook only */
    CHECK(vosp_cdc_set_disconnect_cb(&C, d_disc, NULL) == 0);
    d_seen_hook = -1;
    poll_nodrain();                                                    /* connect reset */
    CHECK(d_seen_hook == 1 && vosp_cdc_in_reset(&C) == 0);
    d_seen_hook = -1;
    F.connected = 0;
    poll_nodrain();                                                    /* disconnect reset */
    /* Stage 4C: in_reset now also covers on_disconnect (was 0 there in 4B) */
    CHECK(d_seen_hook == 1 && d_seen_disc == 11 && vosp_cdc_in_reset(&C) == 0);
    /* back to VOSP/1: unchanged behaviour */
    CHECK(vosp_cdc_set_protocol(&C, NULL, NULL, NULL) == 0 && vosp_cdc_in_reset(&C) == 0);
    F.connected = 1; F.host_len = 0;
    CHECK(send_all("STATUS\r\n", 8) && strcmp(out(), STATUS_OK) == 0 && queue_clean());
    return backend_calls == 0;
}
/* ---------- Batch 3D Stage 4C: R3-1 link-down latch, R3-1b FIFO clear ---------- */
static int e_setup_connected(uint32_t cap)
{
    setup(cap);
    a_disc = 0;
    if (vosp_cdc_set_disconnect_cb(&C, a_disc_cb, NULL) != 0) return 0;
    poll_nodrain();                                   /* connect */
    return C.was_connected == 1 && C.sessions == 1 && a_disc == 0;
}
static int test_e_drop_then_poll(void)
{
    unsigned clears;
    CHECK(e_setup_connected(16));
    host_send("STATUS\r\n", 8);
    poll_nodrain();
    CHECK(C.tx_count > 0 && F.tx_count == 16);
    host_send("STA", 3);                              /* partial line in RX */
    clears = F.tx_clear_calls;
    vosp_cdc_link_down(&C);                           /* DTR falling edge (callback) */
    /* R3-1b: FIFO indices cleared at once; nothing else touched until the poll */
    CHECK(F.tx_clear_calls == clears + 1 && F.tx_count == 0);
    CHECK(C.tx_count > 0 && a_disc == 0 && C.was_connected == 1 && F.rx_count == 3);
    F.connected = 0;
    poll_nodrain();
    CHECK(a_disc == 1 && C.was_connected == 0 && C.tx_count == 0 && C.tx_head == 0 && F.rx_count == 0);
    for (uint32_t i = 0; i < VOSP_CDC_TX_QUEUE; i++) CHECK(C.tx[i] == 0);
    CHECK(C.link_down_seen == C.link_down_events && queue_clean());
    poll_nodrain(); poll_nodrain();
    CHECK(a_disc == 1 && C.sessions == 1);            /* consumed exactly once */
    return backend_calls == 0;
}
static int test_e_drop_rise_before_poll(void)
{
    uint32_t n = (uint32_t)strlen(STATUS_OK);
    CHECK(e_setup_connected(16));
    host_send("STATUS\r\n", 8);
    poll_nodrain();
    CHECK(C.tx_count > 0);
    host_send("STA", 3);
    vosp_cdc_link_down(&C);                           /* drop ... */
    /* ... and rise again before the poll: F.connected stays 1 */
    poll_nodrain();
    CHECK(a_disc == 1 && C.was_connected == 1 && C.sessions == 2);   /* teardown, then fresh session */
    CHECK(C.tx_count == 0 && F.tx_count == 0 && F.rx_count == 0 && C.proto.len == 0 && queue_clean());
    /* the fresh session works and VOSP/1 bytes are unchanged; "STA" did not survive */
    F.tx_cap = 256; F.host_len = 0;
    CHECK(send_all("STATUS\r\n", 8) && F.host_len == n && strcmp(out(), STATUS_OK) == 0);
    CHECK(a_disc == 1);
    return backend_calls == 0;
}
static int test_e_repeated_drops_coalesce(void)
{
    CHECK(e_setup_connected(256));
    vosp_cdc_link_down(&C); vosp_cdc_link_down(&C); vosp_cdc_link_down(&C);
    CHECK(C.link_down_events - C.link_down_seen == 3u);
    poll_nodrain();                                   /* link already up again */
    CHECK(a_disc == 1 && C.sessions == 2 && C.link_down_seen == C.link_down_events);
    poll_nodrain(); poll_nodrain();
    CHECK(a_disc == 1 && C.sessions == 2);
    /* the same with the link down at poll time */
    vosp_cdc_link_down(&C); vosp_cdc_link_down(&C); vosp_cdc_link_down(&C);
    F.connected = 0;
    poll_nodrain(); poll_nodrain();
    CHECK(a_disc == 2 && C.was_connected == 0);
    F.connected = 1;
    poll_nodrain();
    CHECK(a_disc == 2 && C.sessions == 3);
    /* counter wrap is harmless */
    C.link_down_events = 0xFFFFFFFFu; C.link_down_seen = 0xFFFFFFFFu;
    vosp_cdc_link_down(&C);
    CHECK(C.link_down_events == 0u);
    poll_nodrain();
    CHECK(a_disc == 3 && C.sessions == 4);
    return backend_calls == 0;
}
static int test_e_never_connected_and_normal_connect(void)
{
    /* a stale event before any connection tears nothing down */
    setup(256);
    a_disc = 0;
    CHECK(vosp_cdc_set_disconnect_cb(&C, a_disc_cb, NULL) == 0);
    F.connected = 0;
    vosp_cdc_link_down(&C);
    poll_nodrain(); poll_nodrain();
    CHECK(a_disc == 0 && C.was_connected == 0 && C.sessions == 0);
    F.connected = 1;
    vosp_cdc_link_down(&C);                           /* drop event, then the first connect */
    poll_nodrain();
    CHECK(a_disc == 0 && C.was_connected == 1 && C.sessions == 1);
    /* normal connection, no event: unchanged behaviour and bytes */
    for (int i = 0; i < 3; i++) poll_nodrain();
    CHECK(a_disc == 0 && C.sessions == 1);
    F.host_len = 0;
    CHECK(send_all("STATUS\r\n", 8) && strcmp(out(), STATUS_OK) == 0 && queue_clean());
    F.host_len = 0;
    CHECK(send_all("LOCK\r\n", 6) && strcmp(out(), LOCK_OK) == 0);
    /* NULL and an uninitialised transport are safe */
    vosp_cdc_link_down(NULL);
    {
        static vosp_cdc_t z;
        vosp_cdc_link_down(&z);
        CHECK(z.link_down_events == 1u);
    }
    return backend_calls == 0;
}
static int test_e_vosp1_bytes_unchanged(void)
{
    /* the same VOSP/1 session with and without a consumed latch: identical bytes */
    static const char in[] = "STATUS\r\nHELLO\r\nLOCK\r\n\r\nSTATUS X\r\n";
    const char *ref = reference(in, (uint32_t)strlen(in));
    static char a[4096];
    uint32_t al;
    CHECK(e_setup_connected(256));
    CHECK(send_all(in, (uint32_t)strlen(in)) && strcmp(out(), ref) == 0);
    al = F.host_len; memcpy(a, F.host, al);
    vosp_cdc_link_down(&C);                           /* fast drop/rise */
    poll_nodrain();
    F.host_len = 0;
    CHECK(send_all(in, (uint32_t)strlen(in)) && F.host_len == al && memcmp(F.host, a, al) == 0);
    CHECK(a_disc == 1 && C.sessions == 2);
    return backend_calls == 0;
}
/* ---------- Batch 3D Stage 7B: stop-and-wait transmit gate ----------
 * In this fake the TX FIFO is drained by host_drain(); a "transfer
 * completion" is the test calling vosp_cdc_tx_complete(), as main.c's
 * tud_cdc_tx_complete_cb does. Real TinyUSB semantics: tests/vault_tinyusb_cdc_host. */
static int arm_once(uint32_t *written)
{
    uint32_t w0 = F.write_calls;
    vosp_cdc_poll(&C);
    *written = F.tx_count;
    return F.write_calls == w0 + 1u && C.tx_inflight == 1;
}
static int complete_xfer(void)          /* host took the transfer; completion hook */
{
    host_drain(0xFFFFFFFFu);
    vosp_cdc_tx_complete(&C);
    return C.tx_inflight == 0;
}
static int test_f_gate_api_and_null(void)
{
    vosp_cdc_t z;
    memset(&z, 0, sizeof(z));
    CHECK(vosp_cdc_set_tx_gate(NULL, 1) == -1);
    vosp_cdc_tx_complete(NULL); vosp_cdc_tx_reset(NULL);
    vosp_cdc_tx_complete(&z);                         /* before init: ops NULL, no-op */
    CHECK(z.tx_completions == 0 && z.tx_inflight == 0);
    setup(512);
    CHECK(C.tx_gate == 0 && C.tx_inflight == 0);      /* off by default */
    CHECK(vosp_cdc_set_tx_gate(&C, 7) == 0 && C.tx_gate == 1);
    C.tx_inflight = 1;
    CHECK(vosp_cdc_set_tx_gate(&C, 0) == 0 && C.tx_gate == 0 && C.tx_inflight == 0);
    C.tx_inflight = 1;
    vosp_cdc_tx_reset(&C);
    CHECK(C.tx_inflight == 0 && C.tx_resets == 1);
    return backend_calls == 0 && invariants_ok();
}
static int test_f_gate_stop_and_wait(void)
{
    uint8_t big[1500];
    uint32_t w, w0, f0, total = 0;
    setup(512);
    CHECK(vosp_cdc_set_tx_gate(&C, 1) == 0);
    vosp_cdc_poll(&C);                                /* connect */
    for (uint32_t i = 0; i < sizeof(big); i++) big[i] = (uint8_t)('a' + i % 26);
    CHECK(vosp_cdc_queue_write(&C, big, 500) == 0 && vosp_cdc_queue_write(&C, big + 500, 500) == 0 &&
          vosp_cdc_queue_write(&C, big + 1000, 500) == 0);
    CHECK(arm_once(&w) && w == VOSP_CDC_TX_CHUNK && C.tx_count == 1500u - w);
    total += w;
    /* FIFO still holds the bytes: nothing added, only the flush is retried */
    w0 = F.write_calls; f0 = F.flush_calls;
    vosp_cdc_poll(&C); vosp_cdc_poll(&C);
    /* the pump runs twice per poll (before and after RX): 4 flush retries */
    CHECK(F.write_calls == w0 && F.flush_calls == f0 + 4u && F.tx_count == w && C.tx_inflight == 1);
    /* FIFO empty but no completion yet: still waiting */
    host_drain(0xFFFFFFFFu);
    vosp_cdc_poll(&C);
    CHECK(F.write_calls == w0 && C.tx_inflight == 1);
    /* a completion with bytes still in the FIFO keeps the gate shut */
    C.tx_inflight = 1; F.tx_count = 3;
    vosp_cdc_tx_complete(&C);
    CHECK(C.tx_inflight == 1);
    F.tx_count = 0;
    vosp_cdc_tx_complete(&C);
    CHECK(C.tx_inflight == 0 && C.tx_completions == 2);
    while (C.tx_count > 0) {
        CHECK(arm_once(&w) && w <= VOSP_CDC_TX_CHUNK && (w % 64u) != 0);
        total += w;
        CHECK(complete_xfer());
    }
    CHECK(total == 1500u && F.host_len == 1500u && memcmp(F.host, big, 1500) == 0);   /* order kept */
    for (uint32_t i = 0; i < VOSP_CDC_TX_QUEUE; i++) CHECK(C.tx[i] == 0);
    return backend_calls == 0 && invariants_ok();
}
static int test_f_gate_chunk_rule_and_wrap(void)
{
    static const uint32_t sizes[] = {1, 63, 64, 65, 127, 128, 448, 510, 511, 512, 513, 640};
    uint8_t d[700], sent[3000];
    uint32_t w, sn;
    for (uint32_t i = 0; i < sizeof(d); i++) d[i] = (uint8_t)(i * 13u + 7u);
    for (uint32_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) {
        uint32_t n = sizes[k], expect = n < VOSP_CDC_TX_CHUNK ? n : VOSP_CDC_TX_CHUNK;
        if (expect >= 64u && (expect % 64u) == 0) expect--;
        setup(512); vosp_cdc_set_tx_gate(&C, 1); vosp_cdc_poll(&C);
        CHECK(vosp_cdc_queue_write(&C, d, n) == 0);
        CHECK(arm_once(&w) && w == expect);
        sn = w;
        CHECK(complete_xfer());
        while (C.tx_count > 0) { CHECK(arm_once(&w) && (w % 64u) != 0); sn += w; CHECK(complete_xfer()); }
        CHECK(sn == n && F.host_len == n && memcmp(F.host, d, n) == 0);
    }
    /* wraparound: a hand-over never crosses the end of the queue */
    setup(512); vosp_cdc_set_tx_gate(&C, 1); vosp_cdc_poll(&C);
    for (int r = 0; r < 4; r++) {
        CHECK(vosp_cdc_queue_write(&C, d, 500) == 0);
        while (C.tx_count > 0) { CHECK(arm_once(&w)); CHECK(complete_xfer()); }
    }
    CHECK(C.tx_head == 2000u);
    F.host_len = 0;
    CHECK(vosp_cdc_queue_write(&C, d, 100) == 0);
    CHECK(arm_once(&w) && w == VOSP_CDC_TX_QUEUE - 2000u);  /* 48 contiguous bytes */
    CHECK(complete_xfer() && arm_once(&w) && w == 52u && complete_xfer());
    memcpy(sent, F.host, F.host_len);
    CHECK(F.host_len == 100u && memcmp(sent, d, 100) == 0 && C.tx_head == 52u);
    return backend_calls == 0 && invariants_ok();
}
static int test_f_gate_disconnect_keeps_gate(void)
{
    uint8_t d[600];
    uint32_t w, d0;
    memset(d, 'q', sizeof(d));
    setup(512); vosp_cdc_set_tx_gate(&C, 1); vosp_cdc_poll(&C);
    CHECK(vosp_cdc_queue_write(&C, d, 600) == 0 && arm_once(&w));
    host_drain(0xFFFFFFFFu);                          /* "armed transfer" left the FIFO */
    vosp_cdc_link_down(&C);                           /* DTR drop: latch + clear */
    CHECK(C.tx_inflight == 1);                        /* NOT reopened by a link drop */
    vosp_cdc_poll(&C);                                /* full disconnect + fresh session */
    CHECK(C.tx_count == 0 && C.tx_inflight == 1 && C.sessions == 2);
    d0 = F.write_calls;
    CHECK(vosp_cdc_queue_write(&C, d, 10) == 0);
    vosp_cdc_poll(&C);
    CHECK(F.write_calls == d0);                       /* new bytes wait behind the old transfer */
    vosp_cdc_tx_complete(&C);                         /* the old transfer completes later */
    CHECK(arm_once(&w) && w == 10u);
    /* gate off again: the pre-7B multi-write pump is unchanged */
    CHECK(complete_xfer() && vosp_cdc_set_tx_gate(&C, 0) == 0);
    F.write_limit = 7;
    CHECK(vosp_cdc_queue_write(&C, d, 100) == 0);
    d0 = F.write_calls;
    vosp_cdc_poll(&C);
    CHECK(F.write_calls - d0 >= 2u);                  /* several writes in one poll */
    return backend_calls == 0 && invariants_ok();
}
int main(void)
{
    int p = 0, n = 0;
#define T(name, fn) do { n++; p += run_test(name, fn); } while (0)
    printf("HOST tests for the VOSP/1 CDC transport (fake CDC, backends are traps)\n");
    T("one complete command", test_one_command);
    T("command split across packets", test_split_packets);
    T("multiple commands in one packet", test_multiple_commands_in_one_packet);
    T("CRLF split between packets", test_crlf_split);
    T("repeated commands", test_repeated_commands);
    T("disconnect with partial command, reconnect", test_disconnect_and_reconnect);
    T("transmit backpressure", test_backpressure);
    T("partial transmit completion", test_partial_transmit);
    T("transport errors", test_transport_errors);
    T("maximum-size input and malformed input recovery", test_max_size_and_malformed);
    T("no command echo", test_no_echo);
    T("bounded work, canaries, init validation", test_bounded_work_and_canaries);
    T("no backend call", test_no_backend_calls);
    T("B1 disconnect callback", test_b1_disconnect_callback);
    T("B1 protocol hook and queue sink", test_b1_protocol_hook);
    T("B1 default protocol is VOSP/1", test_b1_default_is_vosp1);
    T("A complete transmission clears sent bytes", test_a_complete_transmission_clears);
    T("A partial transmission", test_a_partial_transmission);
    T("A zero-byte transmission", test_a_zero_byte_transmission);
    T("A disconnect with pending data, reconnect", test_a_disconnect_with_pending);
    T("A explicit discard (LOCK/recovery path)", test_a_explicit_discard);
    T("A queue wraparound", test_a_wraparound);
    T("3D discard report: queue-only, FIFO-only, both, none, capacity", test_d_discard_report);
    T("3D in_reset set only inside session resets", test_d_in_reset);
    T("4C link down: FIFO cleared at once, one disconnect at the poll", test_e_drop_then_poll);
    T("4C link down then up before the poll: teardown, then fresh session", test_e_drop_rise_before_poll);
    T("4C three drops before one poll coalesce into one teardown", test_e_repeated_drops_coalesce);
    T("4C never-connected event ignored; normal connect unchanged", test_e_never_connected_and_normal_connect);
    T("4C VOSP/1 bytes unchanged across a consumed latch", test_e_vosp1_bytes_unchanged);
    T("7B gate API, defaults and NULL handling", test_f_gate_api_and_null);
    T("7B gate: one hand-over at a time, waits for the completion", test_f_gate_stop_and_wait);
    T("7B gate: chunk rule (never a multiple of 64) and queue wrap", test_f_gate_chunk_rule_and_wrap);
    T("7B gate: link drop does not reopen it; gate off unchanged", test_f_gate_disconnect_keeps_gate);
    printf("%d/%d tests passed\n", p, n);
    return p == n ? 0 : 1;
}
