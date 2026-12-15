/*
 * HOST SIMULATION tests for VOSP/2 (Batch 1 R5), end to end through the
 * session, storage and the byte-array RRAM simulation. Not hardware.
 */
#include "vault_proto2.h"
#include "vault_cdc_transport.h"
#include "vault_keys.h"
#include "aes_reference.h"
#include "trng_reference.h"
#include "hmac_sha256_reference.h"
#include "sim_rram.h"
#include <stdio.h>
#include <string.h>
#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "    failure at line %d: %s\n", __LINE__, #c); return 0; } } while (0)

static char OUT[8192];
static uint32_t OUTN, WRITES, MAXW;
static int FAILW;
static uint32_t NOW = 5000;
static vault_backend_t be;
static vault_store_t ST;
static vsess_t S;
static vosp2_t P;
static uint8_t ent_seed;

static int w(void *ctx, const uint8_t *d, uint32_t n)
{
    (void)ctx;
    WRITES++;
    if (n > MAXW) MAXW = n;
    if (FAILW) return -1;
    if (OUTN + n < sizeof(OUT)) { memcpy(OUT + OUTN, d, n); OUTN += n; OUT[OUTN] = 0; }
    return 0;
}
static uint32_t nowf(void *c) { (void)c; return NOW; }
static int ent(void *c, uint8_t *o, uint32_t n) { (void)c; ent_seed++; for (uint32_t i = 0; i < n; i++) o[i] = (uint8_t)(ent_seed + i * 13u); return 0; }
static void clr(void) { OUTN = 0; OUT[0] = 0; }
static const char *cmd(const char *line)
{
    clr();
    vosp2_feed(&P, (const uint8_t *)line, (uint32_t)strlen(line));
    vosp2_feed(&P, (const uint8_t *)"\r\n", 2);
    return OUT;
}
static int final_is(const char *prefix)
{
    /* last line of OUT starts with prefix */
    char *end = OUT + OUTN;
    char *ln;
    if (OUTN < 2 || end[-2] != '\r' || end[-1] != '\n') return 0;
    ln = end - 2;
    while (ln > OUT && ln[-1] != '\n') ln--;
    return strncmp(ln, prefix, strlen(prefix)) == 0;
}
static int lines_well_formed(void)
{
    /* every line ends with CRLF, all but the last start with "# " */
    uint32_t i = 0, nlines = 0;
    while (i < OUTN) {
        uint32_t s = i;
        while (i < OUTN && OUT[i] != '\r') i++;
        if (i + 1 >= OUTN + 1 || OUT[i] != '\r' || OUT[i + 1] != '\n') return 0;
        i += 2;
        nlines++;
        if (i < OUTN && !(OUT[s] == '#' && OUT[s + 1] == ' ')) return 0;
        for (uint32_t k = s; k < i - 2; k++) if (OUT[k] < 0x20 || OUT[k] > 0x7E) return 0;
    }
    return nlines >= 1 && OUTN <= 512;
}
static int code_from(char *code9)
{
    char *c = strstr(OUT, "# confirm=");
    if (c == NULL) return 0;
    memcpy(code9, c + 10, 8);
    code9[8] = 0;
    return 1;
}
static void hexs(char *o, const uint8_t *b, int n) { for (int i = 0; i < n; i++) sprintf(o + 2 * i, "%02x", b[i]); }
static char MHEX[65], M2HEX[65], IDHEX[33], SALTHEX[65];
static void boot(void)
{
    uint8_t m[32], m2[32], id[16], salt[32];
    for (int i = 0; i < 32; i++) { m[i] = (uint8_t)(0x40 + i); m2[i] = (uint8_t)(0x90 + i); salt[i] = (uint8_t)(0xE0 - i); }
    for (int i = 0; i < 16; i++) id[i] = (uint8_t)(0xA0 + i);
    hexs(MHEX, m, 32); hexs(M2HEX, m2, 32); hexs(IDHEX, id, 16); hexs(SALTHEX, salt, 32);
    vault_keys_lock();
    hkdf_host_hmac_reset(); aes_host_reset(); trng_host_reset();
    sim_rram_reset(); sim_rram_make_backend(&be);
    NOW = 5000; FAILW = 0; WRITES = 0; MAXW = 0;
    vsess_init(&S, &ST, &be, ent, NULL, 1, NOW);
    vosp2_init(&P, &S, w, NULL, nowf, NULL);
}
static int pump(void) { for (int i = 0; i < 200 && S.formatting; i++) vosp2_tick(&P); return !S.formatting; }
static int fmt(void)
{
    char c[9], line[40];
    cmd("FORMAT REQUEST");
    if (!final_is("OK FORMAT REQUEST") || !code_from(c)) return 0;
    snprintf(line, sizeof(line), "FORMAT CONFIRM %s", c);
    cmd(line);
    if (!final_is("OK FORMAT STARTED")) return 0;
    return pump();
}
static int prov_unlock(void)
{
    char line[160];
    snprintf(line, sizeof(line), "PROV BEGIN %s %s", IDHEX, SALTHEX);
    cmd(line); if (!final_is("OK PROV BEGIN")) return 0;
    snprintf(line, sizeof(line), "PROV SECRET %s", MHEX);
    cmd(line); if (!final_is("OK PROV DONE state=LOCKED")) return 0;
    snprintf(line, sizeof(line), "UNLOCK %s", MHEX);
    cmd(line); return final_is("OK UNLOCK");
}

static int test_framing(void)
{
    char big[200];
    boot();
    cmd(""); CHECK(final_is("ERR 100 EMPTY") && lines_well_formed());
    cmd("   "); CHECK(final_is("ERR 100 EMPTY"));
    memset(big, 'A', 129); big[129] = 0;
    cmd(big); CHECK(final_is("ERR 101 LINE_TOO_LONG"));
    memset(big, 'A', 128); big[128] = 0;
    cmd(big); CHECK(final_is("ERR 104 TOKEN_TOO_LONG"));
    cmd("HE\tLP"); CHECK(final_is("ERR 102 BAD_CHAR"));
    { const uint8_t bad[] = {'H', 0x00, 'P', '\n'}; clr(); vosp2_feed(&P, bad, 4); CHECK(final_is("ERR 102 BAD_CHAR")); }
    { const uint8_t bad[] = {'H', 0x7F, '\n'}; clr(); vosp2_feed(&P, bad, 3); CHECK(final_is("ERR 102 BAD_CHAR")); }
    { const uint8_t bad[] = {'H', 0xC3, 0xA9, '\n'}; clr(); vosp2_feed(&P, bad, 4); CHECK(final_is("ERR 102 BAD_CHAR")); }
    cmd("A B C D E F"); CHECK(final_is("ERR 103 TOO_MANY_TOKENS"));
    cmd("NOPE"); CHECK(final_is("ERR 105 UNKNOWN_COMMAND"));
    cmd("help"); CHECK(final_is("OK HELP") && lines_well_formed());
    cmd("HeLp extra"); CHECK(final_is("ERR 106 BAD_ARG_COUNT"));
    /* CR, LF, CRLF each end exactly one line; split feeds */
    clr(); vosp2_feed(&P, (const uint8_t *)"STATUS\r", 7); vosp2_feed(&P, (const uint8_t *)"\nSTATUS\nSTATUS\r\n", 16);
    { int k = 0; for (char *q = OUT; (q = strstr(q, "OK STATUS")) != NULL; q++) k++; CHECK(k == 3); }
    cmd("STATUS"); CHECK(final_is("OK STATUS proto=VOSP/2") && strstr(OUT, "state=RECOVERY_REQUIRED layout=UNFORMATTED"));
    CHECK(vosp2_feed(NULL, (const uint8_t *)"x", 1) == -1);
    FAILW = 1; CHECK(vosp2_feed(&P, (const uint8_t *)"HELP\n", 5) == -1); FAILW = 0;
    return 1;
}
static int test_no_echo_and_secret_handling(void)
{
    char line[160];
    boot();
    CHECK(fmt());
    snprintf(line, sizeof(line), "PROV BEGIN %s %s", IDHEX, SALTHEX);
    cmd(line);
    CHECK(strstr(OUT, IDHEX) == NULL && strstr(OUT, SALTHEX) == NULL);
    snprintf(line, sizeof(line), "PROV SECRET %s", MHEX);
    cmd(line);
    CHECK(final_is("OK PROV DONE") && strstr(OUT, MHEX) == NULL);
    /* wrong secret, generic failure, nothing echoed */
    snprintf(line, sizeof(line), "UNLOCK %s", M2HEX);
    cmd(line);
    CHECK(final_is("ERR 301 UNLOCK_FAILED") && strstr(OUT, M2HEX) == NULL);
    /* malformed secrets are argument errors, nothing echoed */
    cmd("UNLOCK 00"); CHECK(final_is("ERR 107 BAD_ARGUMENT"));
    snprintf(line, sizeof(line), "UNLOCK %.63sZ", MHEX); cmd(line); CHECK(final_is("ERR 107 BAD_ARGUMENT"));
    snprintf(line, sizeof(line), "UNLOCK %s0", MHEX); cmd(line); CHECK(final_is("ERR 107 BAD_ARGUMENT"));
    CHECK(!vault_keys_is_unlocked());
    /* Batch 3A back-off: the failed UNLOCK above started a 1 s back-off (the
     * clock is declared reliable in this suite), so an immediate retry is
     * refused without being tested; after 1 s it is accepted. */
    snprintf(line, sizeof(line), "UNLOCK %s", MHEX);
    cmd(line);
    CHECK(final_is("ERR 310 RETRY_LATER") && strstr(OUT, MHEX) == NULL && !vault_keys_is_unlocked());
    NOW += 1000;
    /* line buffer cleared after the line */
    cmd(line);
    CHECK(final_is("OK UNLOCK"));
    { int z = 1; for (uint32_t i = 0; i < sizeof(P.line); i++) if (P.line[i]) z = 0; CHECK(z && P.len == 0); }
    { int z = 1; for (uint32_t i = 0; i < sizeof(P.resp); i++) if (P.resp[i]) z = 0; CHECK(z); }
    return 1;
}
static int test_store_get_list_verify(void)
{
    char line[200], hex[113];
    uint8_t d[56];
    boot();
    CHECK(fmt() && prov_unlock());
    for (int i = 0; i < 56; i++) d[i] = (uint8_t)(i * 3 + 1);
    hexs(hex, d, 56);
    snprintf(line, sizeof(line), "STORE 7 %s", hex);
    cmd(line); CHECK(final_is("OK STORE gen=1") && strstr(OUT, hex) == NULL);
    cmd("GET 7");
    CHECK(final_is("OK GET len=56") && lines_well_formed());
    {   /* returned data equals the stored data (upper-case hex) */
        char up[113];
        for (int i = 0; i < 112; i++) up[i] = (char)((hex[i] >= 'a' && hex[i] <= 'f') ? hex[i] - 32 : hex[i]);
        up[112] = 0;
        CHECK(strstr(OUT, up) != NULL && strstr(OUT, "flags=none"));
    }
    cmd("STORE 7 AB"); CHECK(final_is("OK STORE gen=2"));
    cmd("GET 7"); CHECK(strstr(OUT, "# data=AB\r\n") && strstr(OUT, "gen=2"));
    snprintf(line, sizeof(line), "STORE 7 %sAB", hex);         /* 57 bytes = 114 chars */
    cmd(line); CHECK(final_is("ERR 104 TOKEN_TOO_LONG"));
    cmd("STORE 7 ABC"); CHECK(final_is("ERR 107 BAD_ARGUMENT"));
    cmd("STORE 7 XY"); CHECK(final_is("ERR 107 BAD_ARGUMENT"));
    cmd("STORE 07 AB"); CHECK(final_is("ERR 107 BAD_ARGUMENT"));
    cmd("STORE -1 AB"); CHECK(final_is("ERR 107 BAD_ARGUMENT"));
    cmd("STORE 127 AB"); CHECK(final_is("ERR 412 SLOT_RANGE"));
    cmd("GET 127"); CHECK(final_is("ERR 412 SLOT_RANGE"));
    cmd("GET 9"); CHECK(final_is("ERR 401 NOT_FOUND"));
    cmd("GET"); CHECK(final_is("ERR 106 BAD_ARG_COUNT"));
    cmd("LIST 0"); CHECK(final_is("OK LIST page=0") && lines_well_formed() && strstr(OUT, "# slot=7 state=REDUNDANT gen=2"));
    cmd("LIST 15"); CHECK(final_is("OK LIST page=15") && strstr(OUT, "slot=126") && !strstr(OUT, "slot=127"));
    cmd("LIST 16"); CHECK(final_is("ERR 107 BAD_ARGUMENT"));
    cmd("LIST"); CHECK(final_is("ERR 106 BAD_ARG_COUNT"));
    cmd("VERIFY 7"); CHECK(final_is("OK VERIFY") && strstr(OUT, "state=REDUNDANT cell0=V cell1=V gen=2"));
    cmd("VERIFY"); CHECK(final_is("OK VERIFY") && strstr(OUT, "checked=127 ok=127 problems=0"));
    memset(sim_rram_raw(vl_rec_cell_addr(7 * 2)), 0xFF, 4096);
    cmd("VERIFY 7"); CHECK(strstr(OUT, "state=DEGRADED"));
    cmd("GET 7"); CHECK(final_is("OK GET") && strstr(OUT, "flags=degraded"));
    cmd("STORE 7 AB"); CHECK(final_is("ERR 405 DEGRADED"));
    cmd("VERIFY"); CHECK(strstr(OUT, "problems=1 first=7 first_state=DEGRADED"));
    cmd("LOCK"); CHECK(final_is("OK LOCK"));
    cmd("GET 7"); CHECK(final_is("ERR 303 WRONG_STATE") && !strstr(OUT, "data="));
    return 1;
}
static int test_confirm_rules(void)
{
    char c[9], c2[9], line[40];
    boot();
    cmd("FORMAT CONFIRM 00000000"); CHECK(final_is("ERR 304 CONFIRM"));
    cmd("FORMAT REQUEST"); CHECK(code_from(c));
    cmd("HELP");                                   /* any command invalidates */
    snprintf(line, sizeof(line), "FORMAT CONFIRM %s", c);
    cmd(line); CHECK(final_is("ERR 304 CONFIRM"));
    cmd("FORMAT REQUEST"); CHECK(code_from(c));
    cmd("BOGUS");                                  /* even an invalid one */
    cmd(line); CHECK(final_is("ERR 304 CONFIRM"));
    cmd("FORMAT REQUEST"); CHECK(code_from(c));
    snprintf(line, sizeof(line), "WIPE CONFIRM %s", c);   /* other op kind */
    cmd(line); CHECK(final_is("ERR 304 CONFIRM"));
    cmd("FORMAT REQUEST"); CHECK(code_from(c));
    cmd("FORMAT CONFIRM 12345"); CHECK(final_is("ERR 107 BAD_ARGUMENT"));
    snprintf(line, sizeof(line), "FORMAT CONFIRM %s", c);
    cmd(line); CHECK(final_is("ERR 304 CONFIRM"));
    cmd("FORMAT REQUEST"); CHECK(code_from(c));
    NOW += VSESS_CONFIRM_TTL_MS + 1u;
    snprintf(line, sizeof(line), "FORMAT CONFIRM %s", c);
    cmd(line); CHECK(final_is("ERR 304 CONFIRM"));
    /* disconnect (transport reset) invalidates */
    cmd("FORMAT REQUEST"); CHECK(code_from(c));
    vosp2_cdc_reset(&P, w, NULL);
    snprintf(line, sizeof(line), "FORMAT CONFIRM %s", c);
    cmd(line); CHECK(final_is("ERR 304 CONFIRM"));
    /* lower-case code accepted; consecutive codes differ */
    cmd("FORMAT REQUEST"); CHECK(code_from(c));
    cmd("FORMAT REQUEST"); CHECK(code_from(c2) && strcmp(c, c2) != 0);
    for (int i = 0; i < 8; i++) if (c2[i] >= 'A' && c2[i] <= 'F') c2[i] = (char)(c2[i] + 32);
    snprintf(line, sizeof(line), "format confirm %s", c2);
    cmd(line); CHECK(final_is("OK FORMAT STARTED"));
    cmd("STATUS"); CHECK(strstr(OUT, "formatting=1"));
    cmd("UNLOCK 00"); CHECK(final_is("ERR 107 BAD_ARGUMENT"));
    { char l2[80]; snprintf(l2, sizeof(l2), "UNLOCK %s", MHEX); cmd(l2); CHECK(final_is("ERR 305 BUSY")); }
    CHECK(pump());
    cmd("STATUS"); CHECK(strstr(OUT, "state=LOCKED layout=UNPROVISIONED"));
    cmd("FORMAT REQUEST"); CHECK(final_is("ERR 303 WRONG_STATE") && !strstr(OUT, "confirm="));
    return 1;
}
static int test_wipe_recover_resume_via_protocol(void)
{
    char c[9], line[80];
    boot();
    CHECK(fmt() && prov_unlock());
    cmd("STORE 3 0102"); CHECK(final_is("OK STORE"));
    cmd("WIPE REQUEST SLOT 3"); CHECK(final_is("OK WIPE REQUEST SLOT") && code_from(c));
    snprintf(line, sizeof(line), "RECOVER CONFIRM %s", c); cmd(line); CHECK(final_is("ERR 304 CONFIRM"));
    cmd("WIPE REQUEST SLOT 3"); CHECK(code_from(c));
    snprintf(line, sizeof(line), "WIPE CONFIRM %s", c); cmd(line); CHECK(final_is("OK WIPE SLOT"));
    cmd("GET 3"); CHECK(final_is("ERR 401 NOT_FOUND"));
    cmd("WIPE REQUEST SLOT 127"); CHECK(final_is("ERR 412 SLOT_RANGE"));
    cmd("WIPE REQUEST"); CHECK(final_is("ERR 106 BAD_ARG_COUNT"));
    cmd("WIPE REQUEST ALL"); CHECK(final_is("ERR 105 UNKNOWN_COMMAND"));
    /* recover */
    cmd("STORE 4 0102"); cmd("STORE 4 0304");
    cmd("RECOVER REQUEST DISCARD 4"); CHECK(final_is("ERR 303 WRONG_STATE"));
    memset(sim_rram_raw(vl_rec_cell_addr(4 * 2)), 0x00, 4096);
    cmd("RECOVER REQUEST KEEP0 4"); CHECK(final_is("ERR 303 WRONG_STATE"));
    cmd("RECOVER REQUEST FIX 4"); CHECK(final_is("ERR 105 UNKNOWN_COMMAND"));
    cmd("RECOVER REQUEST DISCARD 4"); CHECK(final_is("OK RECOVER REQUEST") && code_from(c));
    snprintf(line, sizeof(line), "RECOVER CONFIRM %s", c); cmd(line); CHECK(final_is("OK RECOVER"));
    cmd("VERIFY 4"); CHECK(strstr(OUT, "state=SINGLE cell0=M cell1=V"));
    /* wipe vault -> new format, locked, unprovisioned */
    cmd("WIPE REQUEST VAULT"); CHECK(code_from(c));
    snprintf(line, sizeof(line), "WIPE CONFIRM %s", c); cmd(line); CHECK(final_is("OK WIPE VAULT STARTED"));
    CHECK(!vault_keys_is_unlocked());
    /* interrupt it by a disconnect, then resume */
    vosp2_tick(&P); vosp2_tick(&P);
    vosp2_cdc_reset(&P, w, NULL);
    cmd("STATUS"); CHECK(strstr(OUT, "state=RECOVERY_REQUIRED layout=FORMAT_INCOMPLETE formatting=0"));
    cmd("FORMAT REQUEST"); CHECK(final_is("ERR 303 WRONG_STATE"));
    { char l2[80]; snprintf(l2, sizeof(l2), "UNLOCK %s", MHEX); cmd(l2); CHECK(final_is("ERR 306 RECOVERY_REQUIRED")); }
    cmd("FORMAT RESUME"); CHECK(final_is("OK FORMAT RESUME") && code_from(c));
    snprintf(line, sizeof(line), "FORMAT CONFIRM %s", c); cmd(line); CHECK(final_is("OK FORMAT STARTED"));
    CHECK(pump());
    cmd("STATUS"); CHECK(strstr(OUT, "state=LOCKED layout=UNPROVISIONED"));
    { char l2[80]; snprintf(l2, sizeof(l2), "UNLOCK %s", MHEX); cmd(l2); CHECK(final_is("ERR 302 NOT_PROVISIONED")); }
    cmd("PROV CANCEL"); CHECK(final_is("ERR 303 WRONG_STATE"));
    cmd("PROV"); CHECK(final_is("ERR 106 BAD_ARG_COUNT"));
    cmd("PROV BEGIN 00"); CHECK(final_is("ERR 106 BAD_ARG_COUNT"));
    { char l2[160]; snprintf(l2, sizeof(l2), "PROV BEGIN %s %.62s", IDHEX, SALTHEX); cmd(l2); CHECK(final_is("ERR 107 BAD_ARGUMENT")); }
    return 1;
}
static int test_response_bounds(void)
{
    boot();
    CHECK(fmt() && prov_unlock());
    for (int i = 0; i < 16; i++) {
        char line[16];
        snprintf(line, sizeof(line), "LIST %d", i);
        cmd(line);
        CHECK(final_is("OK LIST") && lines_well_formed());
    }
    cmd("HELP"); CHECK(lines_well_formed());
    cmd("VERIFY"); CHECK(lines_well_formed());
    cmd("STATUS"); CHECK(lines_well_formed());
    CHECK(MAXW <= 512);
    return 1;
}
/* ---------- Batch 1 corrections A+B end to end: VOSP/2 over the real CDC
 * transport with a fake CDC device (no USB). ---------- */
static struct { int connected; uint8_t rx[512]; uint32_t rh, rc; uint8_t fifo[64]; uint32_t fcap, fn;
                uint8_t host[4096]; uint32_t hn; } FD;
static vosp_cdc_t CDC;
static int fd_conn(void *c) { (void)c; return FD.connected; }
static uint32_t fd_rxa(void *c) { (void)c; return FD.rc; }
static int32_t fd_rxc(void *c) { (void)c; if (!FD.rc) return -1; FD.rc--; return FD.rx[FD.rh++ % 512]; }
static uint32_t fd_txa(void *c) { (void)c; return FD.fcap - FD.fn; }
static uint32_t fd_txw(void *c, const uint8_t *d, uint32_t n) { (void)c; if (n > FD.fcap - FD.fn) n = FD.fcap - FD.fn; memcpy(FD.fifo + FD.fn, d, n); FD.fn += n; return n; }
static void fd_txf(void *c) { (void)c; }
static void fd_rxf(void *c) { (void)c; FD.rc = 0; }
static void fd_txc(void *c) { (void)c; FD.fn = 0; memset(FD.fifo, 0, sizeof(FD.fifo)); }
static const vosp_cdc_ops_t FDOPS = {NULL, fd_conn, fd_rxa, fd_rxc, fd_txa, fd_txw, fd_txf, fd_rxf, fd_txc};
static void fd_send(const char *s) { while (*s) { FD.rx[(FD.rh + FD.rc) % 512] = (uint8_t)*s++; FD.rc++; } }
static void fd_drain(void) { memcpy(FD.host + FD.hn, FD.fifo, FD.fn); FD.hn += FD.fn; FD.fn = 0; FD.host[FD.hn] = 0; }
static void fd_poll_drain(int n) { for (int i = 0; i < n; i++) { vosp_cdc_poll(&CDC); fd_drain(); } }
static int queue_zero(void) { for (uint32_t i = 0; i < VOSP_CDC_TX_QUEUE; i++) if (CDC.tx[i]) return 0; return 1; }
static int queue_has(const char *needle)
{
    size_t n = strlen(needle);
    for (uint32_t i = 0; i + n <= VOSP_CDC_TX_QUEUE; i++) if (memcmp(CDC.tx + i, needle, n) == 0) return 1;
    return 0;
}
static char DHEX[113];
/* formatted, provisioned and unlocked THROUGH the transport; slot 7 holds data */
static int cdc_ready(void)
{
    char line[160];
    uint8_t d[56];
    boot();
    if (!fmt()) return 0;
    snprintf(line, sizeof(line), "PROV BEGIN %s %s", IDHEX, SALTHEX); cmd(line);
    snprintf(line, sizeof(line), "PROV SECRET %s", MHEX); cmd(line);
    if (!final_is("OK PROV DONE")) return 0;
    memset(&FD, 0, sizeof(FD));
    FD.connected = 1; FD.fcap = 64;
    if (vosp_cdc_init(&CDC, &FDOPS) != 0) return 0;
    if (vosp_cdc_set_protocol(&CDC, vosp2_cdc_feed, vosp2_cdc_reset, &P) != 0) return 0;
    if (vosp_cdc_set_disconnect_cb(&CDC, (void (*)(void *))vsess_disconnect, &S) != 0) return 0;
    if (vsess_set_clear_cb(&S, vosp_cdc_discard_tx_cb, &CDC) != 0) return 0;
    fd_poll_drain(1);                                   /* connect */
    snprintf(line, sizeof(line), "UNLOCK %s\r\n", MHEX); fd_send(line); fd_poll_drain(4);
    if (!strstr((char *)FD.host, "OK UNLOCK")) return 0;
    for (int i = 0; i < 56; i++) d[i] = (uint8_t)(0xA0 + (i % 16));   /* no 0x00 */
    hexs(DHEX, d, 56);
    for (int i = 0; i < 112; i++) if (DHEX[i] >= 'a') DHEX[i] = (char)(DHEX[i] - 32);
    snprintf(line, sizeof(line), "STORE 7 %s\r\n", DHEX); fd_send(line); fd_poll_drain(4);
    if (!strstr((char *)FD.host, "OK STORE gen=1")) return 0;
    FD.hn = 0; FD.host[0] = 0;
    return queue_zero();                                 /* everything sent was cleared */
}
static int test_ab_lock_clears_pending_plaintext(void)
{
    CHECK(cdc_ready());
    FD.fcap = 8;                                         /* slow host: output stays queued */
    fd_send("GET 7\r\n");
    vosp_cdc_poll(&CDC);
    CHECK(CDC.tx_count > 100 && queue_has(DHEX + 8));        /* plaintext pending in the queue */
    fd_send("LOCK\r\n");
    vosp_cdc_poll(&CDC);
    CHECK(!queue_has(DHEX + 8) && !vault_keys_is_unlocked() && S.state == VSESS_LOCKED);
    FD.fcap = 64;
    fd_poll_drain(10);
    CHECK(strstr((char *)FD.host, DHEX + 8) == NULL);   /* only what reached the FIFO first may be gone */
    CHECK(strstr((char *)FD.host, "OK LOCK\r\n") != NULL);
    CHECK(CDC.tx_count == 0 && queue_zero());
    return 1;
}
static int test_ab_recovery_clears_pending_plaintext(void)
{
    CHECK(cdc_ready());
    FD.fcap = 8;
    fd_send("GET 7\r\n");
    vosp_cdc_poll(&CDC);
    CHECK(queue_has(DHEX + 8));
    memset(sim_rram_raw(VL_SB_A + 64), 0, 192);         /* metadata invalid */
    memset(sim_rram_raw(VL_SB_B + 64), 0, 192);
    fd_send("LIST 0\r\n");
    vosp_cdc_poll(&CDC);
    CHECK(!queue_has(DHEX + 8) && !vault_keys_is_unlocked() && S.state == VSESS_RECOVERY_REQUIRED);
    FD.fcap = 64;
    fd_poll_drain(10);
    CHECK(strstr((char *)FD.host, DHEX) == NULL && strstr((char *)FD.host, "# data=") == NULL);
    CHECK(strstr((char *)FD.host, "ERR 306 RECOVERY_REQUIRED\r\n") != NULL);
    CHECK(queue_zero());
    return 1;
}
static int test_ab_disconnect_clears_pending_plaintext(void)
{
    CHECK(cdc_ready());
    FD.fcap = 8;
    fd_send("GET 7\r\n");
    vosp_cdc_poll(&CDC);
    CHECK(queue_has(DHEX + 8));
    FD.connected = 0;
    vosp_cdc_poll(&CDC);
    CHECK(queue_zero() && CDC.tx_count == 0 && FD.fn == 0);
    CHECK(!vault_keys_is_unlocked() && S.state == VSESS_LOCKED);
    FD.connected = 1; FD.fcap = 64;
    fd_poll_drain(2);
    CHECK(strstr((char *)FD.host, DHEX + 8) == NULL);   /* only what reached the FIFO first may be gone */
    fd_send("GET 7\r\n"); fd_poll_drain(4);
    CHECK(strstr((char *)FD.host, "ERR 303 WRONG_STATE"));    /* reconnect starts locked */
    return queue_zero();
}
/* ---------- Batch 3A: META REPAIR / FORMAT AUTH over VOSP/2 ---------- */
static int b3_forge(void)
{
    vm_scan_t sc; vm_meta_t f;
    if (vm_scan(&be, &sc) != 0 || sc.state != VM_L_PROVISIONED) return 0;
    f = sc.meta; f.salt[0] ^= 0x5A; f.verifier[1] ^= 0x33;
    return vm_meta_write(&be, 0, &f) == 0 && vm_meta_write(&be, 1, &f) == 0;
}
static int resp_and_line_clear(void)
{
    for (uint32_t i = 0; i < sizeof(P.line); i++) if (P.line[i]) return 0;
    for (uint32_t i = 0; i < sizeof(P.resp); i++) if (P.resp[i]) return 0;
    return P.len == 0;
}
static int test_b3_meta_repair_protocol(void)
{
    char line[160], c[9];
    boot();
    CHECK(fmt() && prov_unlock());
    cmd("STORE 7 A1B2C3D4"); CHECK(final_is("OK STORE"));
    cmd("LOCK"); CHECK(final_is("OK LOCK"));
    CHECK(b3_forge());
    snprintf(line, sizeof(line), "UNLOCK %s", MHEX); cmd(line); CHECK(final_is("ERR 301 UNLOCK_FAILED"));
    NOW += 1000;                                                    /* back-off from the failure */
    /* grammar: 5 tokens max, exact hex lengths, never echoed */
    snprintf(line, sizeof(line), "META REPAIR BEGIN %s %s X", IDHEX, SALTHEX); cmd(line);
    CHECK(final_is("ERR 103 TOO_MANY_TOKENS"));
    snprintf(line, sizeof(line), "META REPAIR BEGIN %s %.62s", IDHEX, SALTHEX); cmd(line);
    CHECK(final_is("ERR 107 BAD_ARGUMENT"));
    cmd("META FIX BEGIN"); CHECK(final_is("ERR 105 UNKNOWN_COMMAND"));
    snprintf(line, sizeof(line), "META REPAIR BEGIN %s %s", IDHEX, SALTHEX);
    CHECK(strlen(line) <= 128);
    cmd(line); CHECK(final_is("OK META REPAIR BEGIN") && !strstr(OUT, SALTHEX) && !strstr(OUT, IDHEX));
    snprintf(line, sizeof(line), "META REPAIR SECRET %s", MHEX); cmd(line);
    CHECK(final_is("OK META REPAIR SECRET") && strstr(OUT, "# proof=ok") && code_from(c));
    CHECK(!strstr(OUT, MHEX) && !strstr(OUT, "slot") && lines_well_formed() && resp_and_line_clear());
    snprintf(line, sizeof(line), "META REPAIR CONFIRM %s", c); cmd(line);
    CHECK(final_is("OK META REPAIR DONE state=LOCKED") && !vault_keys_is_unlocked());
    snprintf(line, sizeof(line), "UNLOCK %s", MHEX); cmd(line); CHECK(final_is("OK UNLOCK"));
    cmd("GET 7"); CHECK(strstr(OUT, "# data=A1B2C3D4\r\n") != NULL);
    /* wrong secret: generic error, back-off, STATUS/LOCK/HELP still served */
    cmd("LOCK");
    CHECK(b3_forge());
    snprintf(line, sizeof(line), "META REPAIR BEGIN %s %s", IDHEX, SALTHEX); cmd(line);
    snprintf(line, sizeof(line), "META REPAIR SECRET %s", M2HEX); cmd(line);
    CHECK(final_is("ERR 307 PROOF_FAILED") && !strstr(OUT, M2HEX));
    snprintf(line, sizeof(line), "META REPAIR BEGIN %s %s", IDHEX, SALTHEX); cmd(line);
    snprintf(line, sizeof(line), "META REPAIR SECRET %s", MHEX); cmd(line);
    CHECK(final_is("ERR 310 RETRY_LATER"));
    cmd("STATUS"); CHECK(final_is("OK STATUS") && strstr(OUT, "backoff=1"));
    cmd("HELP"); CHECK(final_is("OK HELP") && strstr(OUT, "META REPAIR") && lines_well_formed());
    cmd("LOCK"); CHECK(final_is("OK LOCK"));
    /* an intervening command ends the flow */
    NOW += 2000;
    snprintf(line, sizeof(line), "META REPAIR BEGIN %s %s", IDHEX, SALTHEX); cmd(line);
    cmd("HELP");
    snprintf(line, sizeof(line), "META REPAIR SECRET %s", MHEX); cmd(line);
    CHECK(final_is("ERR 303 WRONG_STATE"));
    cmd("META REPAIR CANCEL"); CHECK(final_is("ERR 303 WRONG_STATE"));
    return 1;
}
static int test_b3_format_auth_protocol(void)
{
    char line[160], c[9];
    vm_scan_t sc; vm_meta_t u;
    boot();
    CHECK(fmt() && prov_unlock());
    cmd("STORE 3 0A0B"); cmd("LOCK");
    /* healthy layout: plain FORMAT refused, FORMAT AUTH proves the only ID */
    cmd("FORMAT REQUEST"); CHECK(final_is("ERR 303 WRONG_STATE"));
    snprintf(line, sizeof(line), "FORMAT AUTH BEGIN %s", SALTHEX); cmd(line);
    CHECK(final_is("OK FORMAT AUTH BEGIN") && !strstr(OUT, SALTHEX));
    snprintf(line, sizeof(line), "FORMAT AUTH SECRET %s", MHEX); cmd(line);
    CHECK(final_is("OK FORMAT AUTH SECRET") && strstr(OUT, "# proven=1 remaining=0") && code_from(c));
    CHECK(!strstr(OUT, MHEX) && !strstr(OUT, "slot") && lines_well_formed() && resp_and_line_clear());
    snprintf(line, sizeof(line), "FORMAT CONFIRM %s", c); cmd(line); CHECK(final_is("OK FORMAT STARTED"));
    CHECK(pump());
    cmd("STATUS"); CHECK(strstr(OUT, "layout=UNPROVISIONED"));
    /* data present in a broken layout: unauthenticated FORMAT refused with a hint */
    boot();
    CHECK(fmt() && prov_unlock());
    cmd("STORE 3 0A0B"); cmd("LOCK");
    memset(sim_rram_raw(VL_SB_A + VM_META_OFFSET), 0, VM_META_SIZE);
    memset(sim_rram_raw(VL_SB_B + VM_META_OFFSET), 0, VM_META_SIZE);
    cmd("FORMAT REQUEST");
    CHECK(final_is("ERR 309 AUTH_REQUIRED") && strstr(OUT, "# hint=") && lines_well_formed() && !strstr(OUT, "confirm="));
    /* PROV with data present in an UNPROVISIONED layout */
    CHECK(vm_scan(&be, &sc) == 0);
    boot();
    CHECK(fmt() && prov_unlock());
    cmd("STORE 3 0A0B"); cmd("LOCK");
    CHECK(vm_scan(&be, &sc) == 0);
    memset(&u, 0, sizeof(u)); u.kdf_ver = 1; u.store_ver = 2; u.seq = 1;
    memcpy(u.format_id, sc.desc.format_id, 8); u.begin_seq = sc.desc.begin_seq;
    CHECK(vm_meta_write(&be, 0, &u) == 0 && vm_meta_write(&be, 1, &u) == 0);
    snprintf(line, sizeof(line), "PROV BEGIN %s %s", IDHEX, SALTHEX); cmd(line);
    CHECK(final_is("ERR 312 DATA_PRESENT") && strstr(OUT, "META REPAIR") && lines_well_formed());
    cmd("FORMAT AUTH CANCEL"); CHECK(final_is("ERR 303 WRONG_STATE"));
    cmd("FORMAT AUTH SECRET"); CHECK(final_is("ERR 106 BAD_ARG_COUNT"));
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
    printf("HOST SIMULATION tests (not hardware validation)\n");
    T_("framing and byte rules", test_framing);
    T_("no echo, secret handling, generic unlock failure", test_no_echo_and_secret_handling);
    T_("STORE/GET/LIST/VERIFY", test_store_get_list_verify);
    T_("confirmation rules", test_confirm_rules);
    T_("wipe, recover, resume via protocol", test_wipe_recover_resume_via_protocol);
    T_("response bounds", test_response_bounds);
    T_("A+B LOCK clears pending plaintext (real transport)", test_ab_lock_clears_pending_plaintext);
    T_("A+B recovery clears pending plaintext (real transport)", test_ab_recovery_clears_pending_plaintext);
    T_("A+B disconnect clears pending plaintext (real transport)", test_ab_disconnect_clears_pending_plaintext);
    T_("B3 META REPAIR over VOSP/2", test_b3_meta_repair_protocol);
    T_("B3 FORMAT AUTH, AUTH_REQUIRED, DATA_PRESENT over VOSP/2", test_b3_format_auth_protocol);
    printf("%d/%d tests passed\n", p, n);
    vault_keys_lock();
    return p == n ? 0 : 1;
}
