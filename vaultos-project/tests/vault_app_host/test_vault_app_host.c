/*
 * HOST tests for the Batch 3B firmware wiring (vault_app.c): the same code
 * main.c calls, driven through the real CDC transport, VOSP/2 parser and
 * session with a FAKE CDC device and the byte-array RRAM simulator. Built
 * with FIRMWARE presence rules (no simulator erased pattern). This does NOT
 * validate USB hardware, TinyUSB, the RRAM adapter or physical RRAM.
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

/* ---------- fake CDC device ---------- */
static struct {
    int connected;
    uint8_t rx[4096]; uint32_t rh, rc;
    uint8_t fifo[1024]; uint32_t fcap, fn;
    char host[65536]; uint32_t hn;
} FD;
static int fd_conn(void *c) { (void)c; return FD.connected; }
static uint32_t fd_rxa(void *c) { (void)c; return FD.rc; }
static int32_t fd_rxc(void *c) { (void)c; if (!FD.rc) return -1; FD.rc--; return FD.rx[FD.rh++ % sizeof(FD.rx)]; }
static uint32_t fd_txa(void *c) { (void)c; return FD.fcap - FD.fn; }
static uint32_t fd_txw(void *c, const uint8_t *d, uint32_t n) { (void)c; if (n > FD.fcap - FD.fn) n = FD.fcap - FD.fn; memcpy(FD.fifo + FD.fn, d, n); FD.fn += n; return n; }
static void fd_txf(void *c) { (void)c; }
static void fd_rxf(void *c) { (void)c; FD.rc = 0; }
static void fd_txc(void *c) { (void)c; FD.fn = 0; memset(FD.fifo, 0, sizeof(FD.fifo)); }
static const vosp_cdc_ops_t OPS = {NULL, fd_conn, fd_rxa, fd_rxc, fd_txa, fd_txw, fd_txf, fd_rxf, fd_txc};

/* app with guard bytes on both sides */
static struct { uint8_t lo[64]; vault_app_t a; uint8_t hi[64]; } G;
#define A (G.a)
static vault_backend_t be;
static uint32_t NOW;
static uint8_t g_seed;
static uint32_t nowf(void *c) { (void)c; return NOW; }
static int ent(void *c, uint8_t *o, uint32_t n) { (void)c; g_seed++; for (uint32_t i = 0; i < n; i++) o[i] = (uint8_t)(g_seed * 41u + i * 13u + 3u); return 0; }

/* SYNTHETIC values only */
static char MHEX[65], M2HEX[65], IDHEX[33], SALTHEX[65];
static void hexs(char *o, const uint8_t *b, int n) { for (int i = 0; i < n; i++) sprintf(o + 2 * i, "%02x", b[i]); }
static void synth(void)
{
    uint8_t m[32], m2[32], id[16], s[32];
    for (int i = 0; i < 32; i++) { m[i] = (uint8_t)(0x31 + i); m2[i] = (uint8_t)(0xB1 + i); s[i] = (uint8_t)(0xD0 - i); }
    for (int i = 0; i < 16; i++) id[i] = (uint8_t)(0x50 + i);
    hexs(MHEX, m, 32); hexs(M2HEX, m2, 32); hexs(IDHEX, id, 16); hexs(SALTHEX, s, 32);
}
static int guards_ok(void)
{
    for (int i = 0; i < 64; i++) if (G.lo[i] != 0xA5 || G.hi[i] != 0xA5) return 0;
    return 1;
}
static void reset_world(void)
{
    synth();
    vault_keys_lock();
    hkdf_host_hmac_reset(); aes_host_reset(); trng_host_reset();
    sim_rram_reset(); sim_rram_make_backend(&be);
    memset(&FD, 0, sizeof(FD)); FD.connected = 1; FD.fcap = sizeof(FD.fifo);
    memset(G.lo, 0xA5, 64); memset(G.hi, 0xA5, 64);
    NOW = 1000; g_seed = 1;
}
static int boot(void)      /* the firmware's init path */
{
    int rc = vault_app_init(&A, &OPS, &be, ent, NULL, nowf, NULL, 0);
    return rc;
}
static void drain(void) { memcpy(FD.host + FD.hn, FD.fifo, FD.fn); FD.hn += FD.fn; FD.fn = 0; FD.host[FD.hn] = 0; }
static void polls(int n) { for (int i = 0; i < n; i++) { vault_app_poll(&A); drain(); } }
static void send(const char *s) { while (*s) { FD.rx[(FD.rh + FD.rc) % sizeof(FD.rx)] = (uint8_t)*s++; FD.rc++; } }
static const char *cmd(const char *line)
{
    FD.hn = 0; FD.host[0] = 0;
    send(line); send("\r\n");
    polls(8);
    return FD.host;
}
static int last_is(const char *prefix)
{
    char *end = FD.host + FD.hn, *ln;
    if (FD.hn < 2 || end[-1] != '\n' || end[-2] != '\r') return 0;
    ln = end - 2;
    while (ln > FD.host && ln[-1] != '\n') ln--;
    return strncmp(ln, prefix, strlen(prefix)) == 0;
}
static int no_secret(void)
{
    return strstr(FD.host, MHEX) == NULL && strstr(FD.host, M2HEX) == NULL &&
           strstr(FD.host, SALTHEX) == NULL;
}
static int code_of(char *c9)
{
    char *p = strstr(FD.host, "# confirm=");
    if (!p) return 0;
    memcpy(c9, p + 10, 8); c9[8] = 0;
    return 1;
}
static int engine_format(uint32_t max_steps)
{
    vault_format_t vf;
    int r = 0;
    if (vf_begin(&vf, &be, ent, NULL, NOW, 1) != 0) return 0;
    for (uint32_t i = 0; i < max_steps && r == 0; i++) r = vf_step(&vf, 64);
    return max_steps < 10 ? 1 : r == 1;
}
static int provision_and_unlock(void)
{
    char l[200];
    snprintf(l, sizeof(l), "PROV BEGIN %s %s", IDHEX, SALTHEX); cmd(l); if (!last_is("OK PROV BEGIN")) return 0;
    snprintf(l, sizeof(l), "PROV SECRET %s", MHEX); cmd(l); if (!last_is("OK PROV DONE state=LOCKED")) return 0;
    snprintf(l, sizeof(l), "UNLOCK %s", MHEX); cmd(l); return last_is("OK UNLOCK");
}

/* ================= startup (Stage 4) ================= */
static int test_startup_no_vault(void)
{
    reset_world();
    CHECK(boot() == 0 && guards_ok());
    CHECK(A.sess.state == VSESS_RECOVERY_REQUIRED && !vault_keys_is_unlocked());
    polls(2);
    cmd("STATUS"); CHECK(last_is("OK STATUS proto=VOSP/2") && strstr(FD.host, "state=RECOVERY_REQUIRED layout=UNFORMATTED"));
    /* uncharacterised erased RRAM: first-install FORMAT refused under firmware rules */
    cmd("FORMAT REQUEST"); CHECK(last_is("ERR 311 AREA_UNKNOWN") && !strstr(FD.host, "confirm="));
    { char l[200]; snprintf(l, sizeof(l), "PROV BEGIN %s %s", IDHEX, SALTHEX); cmd(l); }
    CHECK(last_is("ERR 306 RECOVERY_REQUIRED"));
    CHECK(sim_rram_write_calls() == 0);                    /* startup and refusals never write */
    return 1;
}
static int test_startup_provisioned_and_reboot(void)
{
    char l[200];
    reset_world();
    CHECK(engine_format(100));
    CHECK(boot() == 0 && A.sess.state == VSESS_LOCKED);
    polls(2);
    CHECK(provision_and_unlock());
    cmd("STORE 4 0102AABB"); CHECK(last_is("OK STORE gen=1"));
    cmd("GET 4"); CHECK(strstr(FD.host, "# data=0102AABB\r\n") && last_is("OK GET len=4"));
    /* simulated reboot: same storage, fresh RAM */
    CHECK(boot() == 0 && A.sess.state == VSESS_LOCKED && !vault_keys_is_unlocked());
    polls(2);
    cmd("GET 4"); CHECK(last_is("ERR 303 WRONG_STATE") && !strstr(FD.host, "data="));
    snprintf(l, sizeof(l), "UNLOCK %s", MHEX); cmd(l); CHECK(last_is("OK UNLOCK") && no_secret());
    cmd("GET 4"); CHECK(strstr(FD.host, "# data=0102AABB\r\n"));
    return 1;
}
static int test_startup_incomplete_and_bad_metadata(void)
{
    char c[9];
    /* interrupted FORMAT */
    reset_world();
    CHECK(engine_format(2));
    CHECK(boot() == 0 && A.sess.state == VSESS_RECOVERY_REQUIRED);
    polls(2);
    cmd("STATUS"); CHECK(strstr(FD.host, "layout=FORMAT_INCOMPLETE"));
    cmd("FORMAT REQUEST"); CHECK(last_is("ERR 303 WRONG_STATE"));
    cmd("FORMAT RESUME"); CHECK(last_is("OK FORMAT RESUME") && code_of(c));     /* D3 continuation */
    /* invalid metadata */
    reset_world();
    CHECK(engine_format(100));
    memset(sim_rram_raw(VL_SB_A + VM_META_OFFSET), 0, VM_META_SIZE);
    memset(sim_rram_raw(VL_SB_B + VM_META_OFFSET), 0, VM_META_SIZE);
    CHECK(boot() == 0 && A.sess.state == VSESS_RECOVERY_REQUIRED);
    polls(2);
    cmd("STATUS"); CHECK(strstr(FD.host, "layout=META_INVALID"));
    { char l[200]; snprintf(l, sizeof(l), "UNLOCK %s", MHEX); cmd(l); }
    CHECK(last_is("ERR 306 RECOVERY_REQUIRED") && !vault_keys_is_unlocked());
    /* conflicting descriptors */
    reset_world();
    CHECK(engine_format(100));
    {
        vm_scan_t sc; vm_desc_t d;
        CHECK(vm_scan(&be, &sc) == 0);
        d = sc.desc; d.format_id[0] ^= 1;
        CHECK(vm_desc_write(&be, 1 - sc.desc_copy, &d) == 0);
    }
    CHECK(boot() == 0 && A.sess.state == VSESS_RECOVERY_REQUIRED);
    polls(2);
    cmd("STATUS"); CHECK(strstr(FD.host, "layout=FMT_CONFLICT"));
    return 1;
}
static int test_startup_backend_failure(void)
{
    reset_world();
    CHECK(engine_format(100));
    sim_rram_fail_read_call(1, -3);
    CHECK(boot() == VL_E_BACKEND && A.sess.state == VSESS_RECOVERY_REQUIRED && !vault_keys_is_unlocked());
    polls(2);
    cmd("STATUS"); CHECK(last_is("OK STATUS") && strstr(FD.host, "state=LOCKED layout=UNPROVISIONED"));
    /* backend errors never become successful responses */
    sim_rram_fail_read_call(1, -3);
    cmd("STATUS"); CHECK(last_is("ERR 410 BACKEND") && !strstr(FD.host, "OK"));
    sim_rram_fail_read_call(1, -3);
    { char l[200]; snprintf(l, sizeof(l), "PROV BEGIN %s %s", IDHEX, SALTHEX); cmd(l); }
    CHECK(last_is("ERR 410 BACKEND") && A.sess.state != VSESS_PROVISIONING_PENDING);
    /* init argument errors are fatal (firmware halts) */
    CHECK(vault_app_init(&A, NULL, &be, ent, NULL, nowf, NULL, 0) == VSESS_ERR_ARG);
    CHECK(vault_app_init(&A, &OPS, &be, NULL, NULL, nowf, NULL, 0) == VSESS_ERR_ARG);
    CHECK(vault_app_init(&A, &OPS, &be, ent, NULL, NULL, NULL, 0) == VSESS_ERR_ARG);
    return 1;
}

/* ================= dispatch and transport (Stage 5) ================= */
static int test_dispatch_and_malformed(void)
{
    char big[400];
    reset_world();
    CHECK(engine_format(100) && boot() == 0);
    polls(2);
    cmd("STATUS"); CHECK(last_is("OK STATUS proto=VOSP/2"));                 /* reaches VOSP/2 */
    cmd("HE\tLP"); CHECK(last_is("ERR 102 BAD_CHAR"));
    cmd("NOPE"); CHECK(last_is("ERR 105 UNKNOWN_COMMAND"));
    cmd("STORE 1 4"); CHECK(last_is("ERR 303 WRONG_STATE") || last_is("ERR 107 BAD_ARGUMENT"));  /* VOSP/1 grammar is not VOSP/1 here */
    memset(big, 'A', 300); big[300] = 0;
    cmd(big); CHECK(last_is("ERR 101 LINE_TOO_LONG") && guards_ok());           /* no overflow */
    CHECK(A.p2.len == 0 && A.cdc.tx_count <= VOSP_CDC_TX_QUEUE);
    {   /* bytes >= 0x80 */
        FD.hn = 0; send("ST\xC3\xA9TUS\r\n"); polls(8);
        CHECK(last_is("ERR 102 BAD_CHAR"));
    }
    cmd("HELP"); CHECK(last_is("OK HELP") && FD.hn <= VOSP2_MAX_RESPONSE);
    return 1;
}
static int test_bounded_queue_and_partial_tx(void)
{
    static char ref[2048];
    uint32_t reflen;
    reset_world();
    CHECK(engine_format(100) && boot() == 0);
    polls(2);
    cmd("HELP"); memcpy(ref, FD.host, FD.hn); reflen = FD.hn;
    /* many requests at once through a slow 7-byte FIFO: nothing dropped, order kept */
    FD.hn = 0; FD.fcap = 7;
    for (int i = 0; i < 12; i++) send("HELP\r\n");
    for (int i = 0; i < 4000 && (FD.rc || A.cdc.tx_count || FD.fn); i++) { vault_app_poll(&A); drain(); CHECK(A.cdc.tx_count <= VOSP_CDC_TX_QUEUE && guards_ok()); }
    CHECK(FD.hn == 12u * reflen && A.cdc.responses_dropped == 0);
    for (int i = 0; i < 12; i++) CHECK(memcmp(FD.host + (uint32_t)i * reflen, ref, reflen) == 0);
    return 1;
}
static int test_disconnect_lock_and_reconnect(void)
{
    reset_world();
    CHECK(engine_format(100) && boot() == 0);
    polls(2);
    CHECK(provision_and_unlock());
    cmd("STORE 9 C0FFEE11"); CHECK(last_is("OK STORE"));
    /* GET response pending behind a tiny FIFO */
    FD.hn = 0; FD.fcap = 4;
    send("GET 9\r\n"); vault_app_poll(&A);
    CHECK(A.cdc.tx_count > 0);
    FD.connected = 0;
    vault_app_poll(&A);
    CHECK(!vault_keys_is_unlocked() && A.sess.state == VSESS_LOCKED);   /* disconnect locks */
    CHECK(A.cdc.tx_count == 0 && FD.fn == 0);                          /* TX cleared */
    for (uint32_t i = 0; i < VOSP_CDC_TX_QUEUE; i++) CHECK(A.cdc.tx[i] == 0);
    FD.connected = 1; FD.fcap = sizeof(FD.fifo);
    polls(2);
    CHECK(strstr(FD.host, "C0FFEE11") == NULL);
    cmd("GET 9"); CHECK(last_is("ERR 303 WRONG_STATE"));                 /* reconnect starts locked */
    /* LOCK clears pending plaintext too */
    { char l[200]; snprintf(l, sizeof(l), "UNLOCK %s", MHEX); cmd(l); CHECK(last_is("OK UNLOCK")); }
    FD.hn = 0; FD.fcap = 4;
    send("GET 9\r\nLOCK\r\n"); vault_app_poll(&A);
    FD.fcap = sizeof(FD.fifo); polls(6);
    CHECK(strstr(FD.host, "C0FFEE11") == NULL && strstr(FD.host, "OK LOCK\r\n") && !vault_keys_is_unlocked());
    return 1;
}
static int test_destructive_authorization(void)
{
    char l[200];
    reset_world();
    CHECK(engine_format(100) && boot() == 0);
    polls(2);
    CHECK(provision_and_unlock());
    cmd("STORE 2 AB"); cmd("LOCK");
    cmd("WIPE REQUEST VAULT"); CHECK(last_is("ERR 303 WRONG_STATE"));
    cmd("WIPE REQUEST SLOT 2"); CHECK(last_is("ERR 303 WRONG_STATE"));
    cmd("RECOVER REQUEST DISCARD 2"); CHECK(last_is("ERR 303 WRONG_STATE"));
    cmd("FORMAT REQUEST"); CHECK(last_is("ERR 303 WRONG_STATE"));                /* healthy */
    cmd("FORMAT CONFIRM 00000000"); CHECK(last_is("ERR 304 CONFIRM"));
    memset(sim_rram_raw(VL_SB_A + VM_META_OFFSET), 0, VM_META_SIZE);
    memset(sim_rram_raw(VL_SB_B + VM_META_OFFSET), 0, VM_META_SIZE);
    cmd("FORMAT REQUEST"); CHECK(last_is("ERR 309 AUTH_REQUIRED") && !strstr(FD.host, "confirm="));
    snprintf(l, sizeof(l), "META REPAIR BEGIN %s %s", IDHEX, SALTHEX); cmd(l); CHECK(last_is("OK META REPAIR BEGIN"));
    snprintf(l, sizeof(l), "META REPAIR SECRET %s", M2HEX); cmd(l); CHECK(last_is("ERR 307 PROOF_FAILED") && no_secret());
    return 1;
}
static int test_no_secret_echo_and_clock_default(void)
{
    char l[200];
    reset_world();
    CHECK(engine_format(100) && boot() == 0);
    polls(2);
    snprintf(l, sizeof(l), "PROV BEGIN %s %s", IDHEX, SALTHEX); cmd(l); CHECK(no_secret());
    snprintf(l, sizeof(l), "PROV SECRET %s", MHEX); cmd(l); CHECK(no_secret());
    snprintf(l, sizeof(l), "UNLOCK %s", M2HEX); cmd(l); CHECK(last_is("ERR 301 UNLOCK_FAILED") && no_secret());
    /* firmware default: clock not declared reliable, so no back-off and no idle lock */
    snprintf(l, sizeof(l), "UNLOCK %s", MHEX); cmd(l); CHECK(last_is("OK UNLOCK") && no_secret());
    NOW += 10u * VSESS_IDLE_TIMEOUT_MS; polls(2);
    cmd("STATUS"); CHECK(strstr(FD.host, "state=UNLOCKED") && strstr(FD.host, "backoff=0"));
    snprintf(l, sizeof(l), "UNLOCK %s0", MHEX); cmd(l); CHECK(last_is("ERR 107 BAD_ARGUMENT") && no_secret());
    for (uint32_t i = 0; i < sizeof(A.p2.line); i++) CHECK(A.p2.line[i] == 0);
    for (uint32_t i = 0; i < sizeof(A.p2.resp); i++) CHECK(A.p2.resp[i] == 0);
    return 1;
}

/* ================= Batch 3D Option B: ERR 308 OUTPUT_DISCARDED ================= */
#define NOTICE VOSP2_DISCARD_NOTICE
static int test_discard_notice(void)
{
    char l[200];
    const char *want;
    reset_world();
    CHECK(engine_format(100) && boot() == 0);
    polls(2);
    CHECK(provision_and_unlock());
    cmd("STORE 9 C0FFEE11"); CHECK(last_is("OK STORE"));
    /* ordinary one-at-a-time LOCK from UNLOCKED: no notice */
    cmd("LOCK"); CHECK(strcmp(FD.host, "OK LOCK\r\n") == 0 && A.discard_notices == 0);
    /* repeated LOCK: no notice */
    cmd("LOCK"); CHECK(strcmp(FD.host, "OK LOCK\r\n") == 0);
    cmd("LOCK"); CHECK(strcmp(FD.host, "OK LOCK\r\n") == 0 && A.discard_notices == 0);
    /* pipelined GET + LOCK from UNLOCKED: GET discarded, notice before OK LOCK */
    snprintf(l, sizeof(l), "UNLOCK %s", MHEX); cmd(l); CHECK(last_is("OK UNLOCK"));
    FD.hn = 0; FD.host[0] = 0; FD.fcap = 4;
    send("GET 9\r\nLOCK\r\n"); vault_app_poll(&A);
    FD.fcap = sizeof(FD.fifo); polls(6);
    CHECK(strcmp(FD.host, NOTICE "OK LOCK\r\n") == 0 && A.discard_notices == 1);
    CHECK(!strstr(FD.host, "C0FFEE11") && !vault_keys_is_unlocked());
    /* WIPE VAULT confirmed from UNLOCKED while the REQUEST reply is still pending */
    snprintf(l, sizeof(l), "UNLOCK %s", MHEX); cmd(l); CHECK(last_is("OK UNLOCK"));
    FD.hn = 0; FD.host[0] = 0; FD.fcap = 4;
    send("WIPE REQUEST VAULT\r\n"); vault_app_poll(&A);                 /* reply queued, not drained */
    CHECK(A.sess.pend_op == VSESS_OP_WIPE_VAULT && A.cdc.tx_count > 0);
    snprintf(l, sizeof(l), "WIPE CONFIRM %08X\r\n", (unsigned)A.sess.pend_code);
    send(l); vault_app_poll(&A);
    FD.fcap = sizeof(FD.fifo); polls(6);
    want = NOTICE "OK WIPE VAULT STARTED\r\n";
    CHECK(strcmp(FD.host, want) == 0 && A.discard_notices == 2 && !strstr(FD.host, "confirm="));
    polls(200);
    CHECK(A.sess.formatting == 0 && A.discard_notices == 2);
    cmd("STATUS"); CHECK(strstr(FD.host, "state=LOCKED layout=UNPROVISIONED") && A.discard_notices == 2);
    return guards_ok();
}
static int test_discard_notice_not_on_disconnect(void)
{
    char l[200];
    reset_world();
    CHECK(engine_format(100) && boot() == 0);
    polls(2);
    CHECK(provision_and_unlock());
    cmd("STORE 9 C0FFEE11"); CHECK(last_is("OK STORE"));
    FD.hn = 0; FD.fcap = 4;
    send("GET 9\r\n"); vault_app_poll(&A);
    CHECK(A.cdc.tx_count > 0 && FD.fn > 0);                            /* queue and FIFO pending */
    FD.connected = 0;
    vault_app_poll(&A);                                                 /* disconnect reset */
    CHECK(!vault_keys_is_unlocked() && A.cdc.tx_count == 0 && FD.fn == 0 && A.discard_notices == 0);
    FD.connected = 1; FD.fcap = sizeof(FD.fifo); FD.hn = 0;
    polls(4);                                                           /* connect reset */
    CHECK(FD.hn == 0 && A.discard_notices == 0);
    cmd("STATUS"); CHECK(last_is("OK STATUS") && !strstr(FD.host, "ERR 308"));
    snprintf(l, sizeof(l), "UNLOCK %s", MHEX); cmd(l); CHECK(last_is("OK UNLOCK"));
    cmd("LOCK"); CHECK(strcmp(FD.host, "OK LOCK\r\n") == 0 && A.discard_notices == 0);
    return guards_ok();
}

/* ================= Batch 3D Stage 4C: R3-1 link-down latch ================= */
static int unlocked_with_pending_get(void)
{
    reset_world();
    if (engine_format(100) == 0 || boot() != 0) return 0;
    polls(2);
    if (!provision_and_unlock()) return 0;
    cmd("STORE 9 C0FFEE11"); if (!last_is("OK STORE")) return 0;
    FD.hn = 0; FD.host[0] = 0; FD.fcap = 4;
    send("GET 9\r\n"); vault_app_poll(&A);             /* queue and FIFO pending */
    return A.cdc.tx_count > 0 && FD.fn > 0 && A.sess.state == VSESS_UNLOCKED;
}
static int test_link_down_fast_toggle_unlocked(void)
{
    char l[200];
    uint32_t s0;
    CHECK(unlocked_with_pending_get());
    s0 = A.cdc.sessions;
    send("STA");                                        /* partial line in RX */
    vault_app_link_down(&A);                            /* DTR drop (callback) */
    /* the callback clears only the FIFO; no teardown, no protocol work */
    CHECK(FD.fn == 0 && A.cdc.tx_count > 0 && A.sess.state == VSESS_UNLOCKED && vault_keys_is_unlocked());
    /* DTR is already up again when the main loop polls (FD.connected stays 1) */
    FD.fcap = sizeof(FD.fifo);
    vault_app_poll(&A);
    CHECK(!vault_keys_is_unlocked() && A.sess.state == VSESS_LOCKED);
    CHECK(A.cdc.sessions == s0 + 1 && A.cdc.was_connected == 1 && A.discard_notices == 0);
    CHECK(A.cdc.tx_count == 0 && FD.rc == 0 && A.p2.len == 0);
    for (uint32_t i = 0; i < VOSP_CDC_TX_QUEUE; i++) CHECK(A.cdc.tx[i] == 0);
    polls(4);
    CHECK(FD.hn == 0 && !strstr(FD.host, "C0FFEE11") && !strstr(FD.host, "ERR 308"));
    /* the fresh session is locked until UNLOCK */
    cmd("GET 9"); CHECK(last_is("ERR 303 WRONG_STATE") && !strstr(FD.host, "data="));
    cmd("STATUS"); CHECK(strstr(FD.host, "state=LOCKED") && !strstr(FD.host, "ERR 308"));
    snprintf(l, sizeof(l), "UNLOCK %s", MHEX); cmd(l); CHECK(last_is("OK UNLOCK"));
    cmd("GET 9"); CHECK(strstr(FD.host, "# data=C0FFEE11\r\n") && last_is("OK GET len=4"));
    CHECK(A.discard_notices == 0);
    return guards_ok();
}
static int test_link_down_then_poll_and_repeats(void)
{
    uint32_t s0;
    /* drop, link down at poll time */
    CHECK(unlocked_with_pending_get());
    s0 = A.cdc.sessions;
    vault_app_link_down(&A);
    CHECK(FD.fn == 0 && vault_keys_is_unlocked());
    FD.connected = 0;
    vault_app_poll(&A); vault_app_poll(&A);
    CHECK(!vault_keys_is_unlocked() && A.sess.state == VSESS_LOCKED && A.cdc.was_connected == 0);
    CHECK(A.cdc.tx_count == 0 && A.discard_notices == 0);
    FD.connected = 1; FD.fcap = sizeof(FD.fifo); FD.hn = 0;
    polls(4);
    CHECK(A.cdc.sessions == s0 + 1 && FD.hn == 0);
    cmd("GET 9"); CHECK(last_is("ERR 303 WRONG_STATE"));
    /* three drops (and rises) before one poll: one teardown, one new session */
    {
        char l[200];
        snprintf(l, sizeof(l), "UNLOCK %s", MHEX); cmd(l); CHECK(last_is("OK UNLOCK"));
    }
    s0 = A.cdc.sessions;
    vault_app_link_down(&A); vault_app_link_down(&A); vault_app_link_down(&A);
    vault_app_poll(&A);
    CHECK(!vault_keys_is_unlocked() && A.cdc.sessions == s0 + 1);
    polls(4);
    CHECK(A.cdc.sessions == s0 + 1 && A.discard_notices == 0);
    cmd("GET 9"); CHECK(last_is("ERR 303 WRONG_STATE"));
    /* safe on a zeroed, uninitialised app */
    {
        static vault_app_t z;
        vault_app_link_down(&z);
        vault_app_link_down(NULL);
        CHECK(z.cdc.link_down_events == 1u);
    }
    return guards_ok();
}

/* Batch 3D Stage 7B: transmit-gate wrappers (behaviour: vault_cdc_host,
 * vault_txpath_host, vault_tinyusb_cdc_host) */
static int test_tx_gate_wrappers(void)
{
    static vault_app_t z;
    CHECK(vault_app_set_tx_gate(NULL, 1) == -1);
    vault_app_tx_complete(NULL); vault_app_tx_reset(NULL);
    vault_app_tx_complete(&z);                          /* zeroed app: no-op */
    CHECK(z.cdc.tx_completions == 0 && z.cdc.tx_inflight == 0);
    vault_app_tx_reset(&z);
    CHECK(z.cdc.tx_resets == 1u);
    CHECK(engine_format(100) && boot() == 0);
    CHECK(A.cdc.tx_gate == 0);                          /* vault_app_init leaves it off */
    CHECK(vault_app_set_tx_gate(&A, 1) == 0 && A.cdc.tx_gate == 1 && A.cdc.tx_inflight == 0);
    A.cdc.tx_inflight = 1;
    vault_app_tx_reset(&A);
    CHECK(A.cdc.tx_inflight == 0);
    A.cdc.tx_inflight = 1;
    vault_app_tx_complete(&A);                          /* FIFO empty: gate opens */
    CHECK(A.cdc.tx_inflight == 0 && A.cdc.tx_completions == 1u);
    return guards_ok();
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
#define T_(name, fn) do { n++; p += runt(name, fn); } while (0)
    printf("HOST integration tests of the firmware wiring (fake CDC, simulated RRAM, firmware presence rules)\n");
    T_("startup: no vault, first install refused, no writes", test_startup_no_vault);
    T_("startup: provisioned vault, reboot starts locked", test_startup_provisioned_and_reboot);
    T_("startup: incomplete FORMAT, invalid metadata, conflicting descriptors", test_startup_incomplete_and_bad_metadata);
    T_("startup: backend read failure, errors never succeed, init args", test_startup_backend_failure);
    T_("dispatch: VOSP/2 reached, malformed and oversized rejected", test_dispatch_and_malformed);
    T_("transport: bounded queue, partial TX, no drops", test_bounded_queue_and_partial_tx);
    T_("disconnect locks, clears TX; reconnect locked; LOCK clears TX", test_disconnect_lock_and_reconnect);
    T_("destructive commands keep their authorization", test_destructive_authorization);
    T_("no secret echo; clock-unreliable default", test_no_secret_echo_and_clock_default);
    T_("ERR 308: LOCK and WIPE VAULT from UNLOCKED, none for plain or repeated LOCK", test_discard_notice);
    T_("ERR 308: never on disconnect or connect", test_discard_notice_not_on_disconnect);
    T_("R3-1: DTR drop+rise before poll while UNLOCKED -> locked fresh session, no ERR 308", test_link_down_fast_toggle_unlocked);
    T_("R3-1: drop then poll; repeated drops coalesce; GET needs UNLOCK", test_link_down_then_poll_and_repeats);
    T_("7B: transmit-gate wrappers, NULL and zeroed app", test_tx_gate_wrappers);
    printf("%d/%d tests passed\n", p, n);
    return p == n ? 0 : 1;
}
