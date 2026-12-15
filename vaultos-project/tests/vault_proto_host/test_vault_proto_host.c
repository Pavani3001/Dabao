/*
 * HOST tests for the VOSP/1 command protocol (Milestone 4C).
 * Fake transport only: no USB, no board, no hardware, no vault.
 *
 * The functions below that look like vault or RRAM entry points are TRAPS.
 * The protocol module must never reference them; if it did, the call
 * counters would be non-zero (and build_and_run.ps1 additionally rejects any
 * such undefined symbol in vault_proto.o).
 */
#include "vault_proto.h"
#include <stdio.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "    failure at line %d: %s\n", __LINE__, #c); return 0; } } while (0)

/* ---------- trap doubles for every backend the protocol must not touch ---------- */
static unsigned backend_calls;
int vault_store_put() { backend_calls++; return -1; }
int vault_store_get() { backend_calls++; return -1; }
int vault_store_init() { backend_calls++; return -1; }
int vault_store_cell_address() { backend_calls++; return -1; }
int vault_keys_unlock() { backend_calls++; return -1; }
void vault_keys_lock() { backend_calls++; }
int vault_keys_is_unlocked() { backend_calls++; return 0; }
int vault_keys_get_encryption_key() { backend_calls++; return -1; }
int vault_keys_get_authentication_key() { backend_calls++; return -1; }
int vault_keys_create_verifier() { backend_calls++; return -1; }
int vault_record_encrypt() { backend_calls++; return -1; }
int vault_record_decrypt() { backend_calls++; return -1; }
int vault_rram_adapter_read() { backend_calls++; return -1; }
int vault_rram_adapter_write_page() { backend_calls++; return -1; }
void rram_read() { backend_calls++; }
int rram_write() { backend_calls++; return -1; }
int rram_write_page() { backend_calls++; return -1; }
int rram_erase_page() { backend_calls++; return -1; }
int aes_set_key() { backend_calls++; return -1; }
int aes_encrypt_mode() { backend_calls++; return -1; }
int hmac_sha256() { backend_calls++; return -1; }
int hkdf_sha256_extract() { backend_calls++; return -1; }
int trng_generate() { backend_calls++; return -1; }

/* ---------- fake transport with guard bytes ---------- */
#define SINK_CAP 65536u
typedef struct {
    uint8_t guard_lo[32];
    uint8_t out[SINK_CAP];
    uint8_t guard_hi[32];
    uint32_t len, writes, max_write;
    int overflow, fail_next;
} sink_t;

static sink_t sink;

static void sink_reset(void)
{
    memset(&sink, 0, sizeof(sink));
    memset(sink.guard_lo, 0xC5, sizeof(sink.guard_lo));
    memset(sink.guard_hi, 0xC5, sizeof(sink.guard_hi));
}
static int sink_guards_ok(void)
{
    for (size_t i = 0; i < sizeof(sink.guard_lo); i++)
        if (sink.guard_lo[i] != 0xC5 || sink.guard_hi[i] != 0xC5) return 0;
    return 1;
}
static int sink_write(void *ctx, const uint8_t *d, uint32_t n)
{
    (void)ctx;
    sink.writes++;
    if (n > sink.max_write) sink.max_write = n;
    if (sink.fail_next) { sink.fail_next = 0; return -1; }
    if (sink.len + n > SINK_CAP) { sink.overflow = 1; return -2; }
    memcpy(sink.out + sink.len, d, n);
    sink.len += n;
    return 0;
}

static vosp_t P;

static void start(void)
{
    sink_reset();
    backend_calls = backend_calls;       /* counter is checked cumulatively */
    vosp_init(&P, sink_write, NULL);
}
/* Feed bytes in one call; returns output as NUL-terminated string. */
static const char *run(const void *in, uint32_t n)
{
    static char text[SINK_CAP + 1];
    start();
    vosp_feed(&P, (const uint8_t *)in, n);
    memcpy(text, sink.out, sink.len);
    text[sink.len] = 0;
    return text;
}
static const char *runs(const char *s) { return run(s, (uint32_t)strlen(s)); }

#define EXPECT(input, expected) do { \
    const char *o_ = runs(input); \
    if (strcmp(o_, expected) != 0) { \
        fprintf(stderr, "    line %d: input \"%s\" gave \"%s\"\n", __LINE__, input, o_); \
        return 0; } \
    CHECK(sink_guards_ok() && !sink.overflow); \
    CHECK(P.len == 0 && P.error == 0); \
} while (0)

#define STATUS_OK "OK STATUS proto=VOSP/1 backend=disabled hardware=unverified vault=not_reported\r\n"
#define LOCK_OK   "OK LOCK protocol_only vault_state=unchanged\r\n"
#define NI(x)     "ERR 200 NOT_IMPLEMENTED " x "\r\n"
#define E100 "ERR 100 EMPTY\r\n"
#define E101 "ERR 101 LINE_TOO_LONG\r\n"
#define E102 "ERR 102 BAD_CHAR\r\n"
#define E103 "ERR 103 TOO_MANY_TOKENS\r\n"
#define E104 "ERR 104 TOKEN_TOO_LONG\r\n"
#define E105 "ERR 105 UNKNOWN_COMMAND\r\n"
#define E106 "ERR 106 BAD_ARG_COUNT\r\n"
#define E107 "ERR 107 BAD_ARGUMENT\r\n"

static int line_is_zero(const vosp_t *p)
{
    for (size_t i = 0; i < sizeof(p->line); i++) if (p->line[i]) return 0;
    return 1;
}

/* ================= tests ================= */

static int test_every_command(void)
{
    const char *h;
    EXPECT("STATUS\n", STATUS_OK);
    EXPECT("LOCK\n", LOCK_OK);
    EXPECT("UNLOCK\n", NI("UNLOCK"));
    EXPECT("STORE 5 100\n", NI("STORE"));
    EXPECT("STORE 0 0\n", NI("STORE"));
    EXPECT("STORE 127 4003\n", NI("STORE"));
    EXPECT("GET 5\n", NI("GET"));
    EXPECT("GET 0\n", NI("GET"));
    EXPECT("GET 127\n", NI("GET"));
    EXPECT("LIST\n", NI("LIST"));
    EXPECT("VERIFY\n", NI("VERIFY"));
    EXPECT("VERIFY 9\n", NI("VERIFY"));
    h = runs("HELP\n");
    CHECK(strncmp(h, "# VOSP/1", 8) == 0);
    CHECK(strlen(h) >= 8 && strcmp(h + strlen(h) - strlen("OK HELP\r\n"), "OK HELP\r\n") == 0);
    {   /* data lines start with "# ", exactly one final OK line, one write */
        int lines = 0, hashes = 0;
        for (const char *p = h; *p; p++) if (*p == '\n') lines++;
        for (const char *p = h; *p; p = strchr(p, '\n') + 1) if (p[0] == '#' && p[1] == ' ') hashes++;
        CHECK(lines == hashes + 1 && sink.writes == 1 && sink.len <= VOSP_MAX_RESPONSE);
    }
    /* STATUS must say backend disabled and hardware unverified */
    CHECK(strstr(runs("STATUS\n"), "backend=disabled") && strstr(sink.out ? (const char *)sink.out : "", "hardware=unverified"));
    /* LOCK makes no claim about the vault */
    CHECK(!strstr(runs("LOCK\n"), "locked") && !strstr((const char *)sink.out, "erased"));
    return 1;
}

static int test_unknown_and_arg_counts(void)
{
    EXPECT("FOO\n", E105);
    EXPECT("HELPX\n", E105);
    EXPECT("STAT\n", E105);
    EXPECT("STATUSS\n", E105);
    EXPECT("9\n", E105);
    EXPECT("-\n", E105);
    EXPECT("HELP x\n", E106);
    EXPECT("STATUS x\n", E106);
    EXPECT("LOCK x\n", E106);
    EXPECT("LIST x\n", E106);
    EXPECT("UNLOCK x\n", E106);              /* never accepts secret-like arguments */
    EXPECT("UNLOCK a b c\n", E106);
    EXPECT("STORE\n", E106);
    EXPECT("STORE 1\n", E106);
    EXPECT("STORE 1 2 3\n", E106);
    EXPECT("GET\n", E106);
    EXPECT("GET 1 2\n", E106);
    EXPECT("VERIFY 1 2\n", E106);
    return 1;
}

static int test_argument_values(void)
{
    vosp_request_t r;
    EXPECT("STORE 128 1\n", E107);
    EXPECT("STORE 1 4004\n", E107);
    EXPECT("STORE 1 99999\n", E107);
    EXPECT("STORE a 1\n", E107);
    EXPECT("GET -1\n", E107);
    EXPECT("GET +1\n", E107);
    EXPECT("GET 0x10\n", E107);
    EXPECT("GET 007\n", E107);
    EXPECT("GET 00\n", E107);
    EXPECT("GET 1.0\n", E107);
    EXPECT("GET 12345678901234567890\n", E107);
    EXPECT("VERIFY 128\n", E107);
    EXPECT("VERIFY x\n", E107);
    CHECK(vosp_parse((const uint8_t *)"STORE 127 4003", 14, &r) == VOSP_OK);
    CHECK(r.command == VOSP_CMD_STORE && r.has_slot && r.slot == 127 && r.has_length && r.length == 4003 && r.nargs == 2);
    CHECK(vosp_parse((const uint8_t *)"verify", 6, &r) == VOSP_OK && r.command == VOSP_CMD_VERIFY && !r.has_slot);
    CHECK(vosp_parse((const uint8_t *)"Verify 7", 8, &r) == VOSP_OK && r.has_slot && r.slot == 7);
    CHECK(vosp_parse((const uint8_t *)"GET 0", 5, &r) == VOSP_OK && r.slot == 0 && r.has_slot);
    CHECK(vosp_parse(NULL, 0, &r) == VOSP_ERR_EMPTY && r.command == VOSP_CMD_NONE);
    CHECK(vosp_parse((const uint8_t *)"GET 1", 5, NULL) == VOSP_ERR_INTERNAL);
    CHECK(vosp_parse(NULL, 3, &r) == VOSP_ERR_INTERNAL);
    return 1;
}

static int test_empty_and_whitespace(void)
{
    EXPECT("\n", E100);
    EXPECT("\r", E100);
    EXPECT("   \n", E100);
    EXPECT("  STATUS  \n", STATUS_OK);              /* leading/trailing spaces ignored */
    EXPECT("GET    5   \n", NI("GET"));              /* runs of spaces collapse */
    EXPECT("\tSTATUS\n", E102);                       /* TAB is a control character */
    EXPECT("STATUS\t\n", E102);
    EXPECT("GET\t5\n", E102);
    return 1;
}

static int test_line_length(void)
{
    char line[512];
    /* 128 bytes accepted */
    memset(line, ' ', sizeof(line));
    memcpy(line, "GET 5", 5);
    line[128] = '\n';
    CHECK(strcmp(run(line, 129), NI("GET")) == 0);
    memset(line, ' ', sizeof(line));
    memcpy(line + 122, "STATUS", 6);
    line[128] = '\n';
    CHECK(strcmp(run(line, 129), STATUS_OK) == 0);
    /* 129 bytes rejected, one response, no truncated execution */
    memset(line, ' ', sizeof(line));
    memcpy(line + 123, "STATUS", 6);                  /* ends at byte 129 */
    line[129] = '\n';
    CHECK(strcmp(run(line, 130), E101) == 0);
    CHECK(P.len == 0 && P.error == 0 && line_is_zero(&P));
    /* 128 characters of one token is a token error, not a line error */
    memset(line, 'A', 128); line[128] = '\n';
    CHECK(strcmp(run(line, 129), E104) == 0);
    /* 129 characters is a line error */
    memset(line, 'A', 129); line[129] = '\n';
    CHECK(strcmp(run(line, 130), E101) == 0);
    /* very long input is bounded and recovers */
    memset(line, 'A', 500); line[500] = '\n';
    memcpy(line + 501, "STATUS\n", 7);
    CHECK(strcmp(run(line, 508), E101 STATUS_OK) == 0);
    /* byte-level error precedence: first by position, line-level before token-level */
    memset(line, 'A', 200); line[200] = '\n';
    line[5] = 0x01;
    CHECK(strcmp(run(line, 201), E102) == 0);          /* control char comes first */
    memset(line, 'A', 200); line[200] = '\n'; line[150] = 0x01;
    CHECK(strcmp(run(line, 201), E101) == 0);          /* length exceeded first */
    memcpy(line, "A B C D E F G ", 14);
    memset(line + 14, 'A', 200); line[214] = '\n';
    CHECK(strcmp(run(line, 215), E101) == 0);          /* overlong beats too-many-tokens */
    return 1;
}

static int test_line_endings(void)
{
    EXPECT("STATUS\r\nSTATUS\n", STATUS_OK STATUS_OK);
    EXPECT("STATUS\rSTATUS\r", STATUS_OK STATUS_OK);
    EXPECT("STATUS\nSTATUS\n", STATUS_OK STATUS_OK);
    EXPECT("STATUS\r\n", STATUS_OK);
    EXPECT("\r\n", E100);                              /* CRLF is one line */
    EXPECT("\n\n", E100 E100);
    EXPECT("\r\r\n", E100 E100);                       /* CR, CR+LF */
    EXPECT("\n\r", E100 E100);
    EXPECT("\r\n\r\n", E100 E100);
    /* CR and its LF arrive in different feed calls */
    start();
    CHECK(vosp_feed(&P, (const uint8_t *)"STATUS\r", 7) == 0);
    CHECK(sink.len == strlen(STATUS_OK));
    CHECK(vosp_feed(&P, (const uint8_t *)"\nSTATUS\n", 8) == 0);
    sink.out[sink.len] = 0;
    CHECK(strcmp((const char *)sink.out, STATUS_OK STATUS_OK) == 0);
    /* byte-by-byte equals bulk */
    {
        static const char in[] = "STATUS\r\nGET 5\nHELP\rLOCK\r\n  \n";
        static char bulk[SINK_CAP];
        uint32_t n = (uint32_t)strlen(in), bl;
        start();
        vosp_feed(&P, (const uint8_t *)in, n);
        bl = sink.len; memcpy(bulk, sink.out, bl);
        start();
        for (uint32_t i = 0; i < n; i++) vosp_feed(&P, (const uint8_t *)in + i, 1);
        CHECK(sink.len == bl && memcmp(bulk, sink.out, bl) == 0 && sink_guards_ok());
    }
    return 1;
}

static int test_control_and_nul(void)
{
    uint8_t in[16];
    /* embedded NUL */
    memcpy(in, "STA\0TUS\n", 8);
    CHECK(strcmp(run(in, 8), E102) == 0);
    memcpy(in, "\0\n", 2);
    CHECK(strcmp(run(in, 2), E102) == 0);
    /* every other control, DEL and every byte >= 0x80, one response, then recovery */
    for (int c = 1; c < 256; c++) {
        int ok = (c >= 0x20 && c < 0x7F) ;
        if (c == '\n' || c == '\r' || ok) continue;
        in[0] = 'S'; in[1] = (uint8_t)c; in[2] = 'X'; in[3] = '\n';
        memcpy(in + 4, "STATUS\n", 7);
        CHECK(strcmp(run(in, 11), E102 STATUS_OK) == 0);
        CHECK(sink_guards_ok() && P.len == 0 && P.error == 0 && line_is_zero(&P));
    }
    /* the rest of a bad line is skipped even if it holds valid commands */
    EXPECT("\x01STATUS\n", E102);
    EXPECT("STATUS\x01 LOCK\n", E102);
    return 1;
}

static int test_token_limits(void)
{
    char big[200];
    EXPECT("A B C D E\n", E103);
    EXPECT("STATUS a b c d\n", E103);
    EXPECT("GET 1 2 3 4\n", E103);
    EXPECT("STORE 1 2 3\n", E106);                  /* 4 tokens is legal, wrong count */
    EXPECT("A B C D\n", E105);                      /* 4 unknown tokens: command check */
    memset(big, 'A', 32); big[32] = '\n'; big[33] = 0;
    CHECK(strcmp(runs(big), E105) == 0);            /* 32 bytes: ok as a token */
    memset(big, 'A', 33); big[33] = '\n'; big[34] = 0;
    CHECK(strcmp(runs(big), E104) == 0);            /* 33 bytes: too long */
    memcpy(big, "GET ", 4); memset(big + 4, '1', 33); big[37] = '\n'; big[38] = 0;
    CHECK(strcmp(runs(big), E104) == 0);            /* overlong argument */
    memcpy(big, "GET ", 4); memset(big + 4, '1', 32); big[36] = '\n'; big[37] = 0;
    CHECK(strcmp(runs(big), E107) == 0);            /* 32-byte argument: not a number */
    return 1;
}

static int test_case_handling(void)
{
    EXPECT("status\n", STATUS_OK);
    EXPECT("StAtUs\n", STATUS_OK);
    EXPECT("sTATUS\n", STATUS_OK);
    EXPECT("lock\n", LOCK_OK);
    EXPECT("Unlock\n", NI("UNLOCK"));
    EXPECT("sToRe 1 2\n", NI("STORE"));
    EXPECT("gEt 4\n", NI("GET"));
    EXPECT("liST\n", NI("LIST"));
    EXPECT("verify 3\n", NI("VERIFY"));
    EXPECT("hElP\n", runs("HELP\n"));
    return 1;
}

static int test_repeated_commands(void)
{
    static char in[20000], bulk[SINK_CAP];
    uint32_t n = 0, bl;
    for (int i = 0; i < 500; i++) { memcpy(in + n, "STATUS\r\n", 8); n += 8; }
    start();
    CHECK(vosp_feed(&P, (const uint8_t *)in, n) == 0);
    CHECK(sink.len == 500u * strlen(STATUS_OK) && sink.writes == 500 && sink_guards_ok());
    for (int i = 0; i < 500; i++) CHECK(memcmp(sink.out + i * strlen(STATUS_OK), STATUS_OK, strlen(STATUS_OK)) == 0);
    bl = sink.len; memcpy(bulk, sink.out, bl);
    start();
    for (uint32_t i = 0; i < n; i++) CHECK(vosp_feed(&P, (const uint8_t *)in + i, 1) == 0);
    CHECK(sink.len == bl && memcmp(bulk, sink.out, bl) == 0);
    /* alternating good and bad lines keep state clean */
    {
        const char *mix = "STATUS\nFOO\nGET 1\n\nGET 999\nLOCK\n";
        EXPECT("STATUS\nFOO\nGET 1\n\nGET 999\nLOCK\n",
               STATUS_OK E105 NI("GET") E100 E107 LOCK_OK);
        (void)mix;
    }
    return 1;
}

static int test_input_canaries(void)
{
    /* data between two canary regions that would each produce a response if read */
    struct { uint8_t lo[16]; uint8_t data[32]; uint8_t hi[16]; } buf;
    uint8_t copy[sizeof(buf)];
    memcpy(buf.lo, "XXXXXXSTATUS\n  ", 16);
    memcpy(buf.hi, "\nSTATUS\nSTATUS\n\n", 16);
    memset(buf.data, 0, sizeof(buf.data));
    memcpy(buf.data, "GET 5\nLOCK", 10);
    memcpy(copy, &buf, sizeof(buf));
    start();
    CHECK(vosp_feed(&P, buf.data, 10) == 0);       /* "GET 5\n" + incomplete "LOCK" */
    sink.out[sink.len] = 0;
    CHECK(strcmp((const char *)sink.out, NI("GET")) == 0);
    CHECK(P.len == 4);                              /* LOCK pending, nothing read past 10 */
    CHECK(memcmp(&buf, copy, sizeof(buf)) == 0);    /* the parser never writes the input */
    /* retained request bytes are cleared after the line completes */
    CHECK(vosp_feed(&P, (const uint8_t *)"\n", 1) == 0);
    CHECK(P.len == 0 && line_is_zero(&P));
    return 1;
}

static int test_output_canaries_and_write_failure(void)
{
    static const char *inputs[] = {"HELP\n", "STATUS\n", "LOCK\n", "STORE 1 2\n", "FOO\n", "\n",
                                   "GET 9999999999\n", "A B C D E F\n"};
    for (size_t i = 0; i < sizeof(inputs) / sizeof(inputs[0]); i++) {
        runs(inputs[i]);
        CHECK(sink_guards_ok() && sink.writes == 1 && sink.max_write <= VOSP_MAX_RESPONSE && !sink.overflow);
        CHECK(sink.len >= 3);
    }
    /* a failing transport is reported, the parser stays usable and clean */
    start();
    sink.fail_next = 1;
    CHECK(vosp_feed(&P, (const uint8_t *)"STATUS\n", 7) == -1);
    CHECK(P.len == 0 && P.error == 0 && line_is_zero(&P));
    CHECK(vosp_feed(&P, (const uint8_t *)"STATUS\n", 7) == 0);
    sink.out[sink.len] = 0;
    CHECK(strcmp((const char *)sink.out, STATUS_OK) == 0 && sink_guards_ok());
    /* a failed write does not leak or replay anything on the next line */
    start();
    sink.fail_next = 1;
    CHECK(vosp_feed(&P, (const uint8_t *)"GET 1\nLOCK\n", 11) == -1);
    sink.out[sink.len] = 0;
    CHECK(strcmp((const char *)sink.out, LOCK_OK) == 0);
    return 1;
}

static int test_no_secret_echo_or_retention(void)
{
    static const char *probes[] = {
        "UNLOCK SECRETMARKER123\n", "STORE 1 SECRETMARKER123\n", "FOO SECRETMARKER123\n",
        "SECRETMARKER123\n", "GET SECRETMARKER123\n", "VERIFY SECRETMARKER123 1\n",
        "secretmarker123\n", "UNLOCK SECRETMARKER123 SECRETMARKER123 SECRETMARKER123 SECRETMARKER123\n",
        "LOCK SECRETMARKER123\n", "STATUS SECRETMARKER123\n", "HELP SECRETMARKER123\n"};
    char big[300];
    for (size_t i = 0; i < sizeof(probes) / sizeof(probes[0]); i++) {
        const char *o = runs(probes[i]);
        CHECK(!strstr(o, "SECRETMARKER") && !strstr(o, "secretmarker"));
        CHECK(strncmp(o, "ERR ", 4) == 0);
        CHECK(P.len == 0 && line_is_zero(&P));
    }
    memset(big, 'A', 140); memcpy(big + 100, "SECRETMARKER123", 15); big[140] = '\n'; big[141] = 0;
    CHECK(!strstr(runs(big), "SECRETMARKER") && line_is_zero(&P));
    /* even mid-line, before the terminator, nothing sits in the parser after an error */
    start();
    vosp_feed(&P, (const uint8_t *)"UNLOCK SECRETMARKER123\x01", 24);
    CHECK(line_is_zero(&P) && P.len == 0);
    return 1;
}

static int test_robustness(void)
{
    vosp_t blank;
    CHECK(vosp_init(NULL, sink_write, NULL) == -1);
    CHECK(vosp_init(&P, NULL, NULL) == -1);
    start();
    CHECK(vosp_feed(&P, NULL, 0) == 0);
    CHECK(vosp_feed(&P, NULL, 5) == -1);
    CHECK(vosp_feed(NULL, (const uint8_t *)"X", 1) == -1);
    memset(&blank, 0, sizeof(blank));
    CHECK(vosp_feed(&blank, (const uint8_t *)"STATUS\n", 7) == -1);   /* never initialised */
    CHECK(sink.writes == 0);
    return 1;
}

static int test_no_backend_invoked(void)
{
    static const char *all[] = {
        "HELP\n", "STATUS\n", "UNLOCK\n", "LOCK\n", "STORE 1 10\n", "GET 1\n", "LIST\n",
        "VERIFY\n", "VERIFY 3\n", "FOO\n", "\n", "UNLOCK x\n", "STORE 999 1\n"};
    unsigned before = backend_calls;
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) runs(all[i]);
    for (int c = 0; c < 256; c++) {                 /* every byte value as a lone line */
        uint8_t in[2] = {(uint8_t)c, '\n'};
        run(in, 2);
    }
    CHECK(backend_calls == before && backend_calls == 0);
    return 1;
}

static int run_test(const char *name, int (*t)(void))
{
    if (!t()) { fprintf(stderr, "FAIL: %s\n", name); return 0; }
    printf("PASS: %s\n", name);
    return 1;
}

int main(void)
{
    int p = 0, n = 0;
#define T(name, fn) do { n++; p += run_test(name, fn); } while (0)
    printf("HOST tests for VOSP/1 (fake transport, backends are traps)\n");
    T("every supported command", test_every_command);
    T("unknown command and argument counts", test_unknown_and_arg_counts);
    T("argument values", test_argument_values);
    T("empty line and whitespace policy", test_empty_and_whitespace);
    T("line length limit (128 / 129)", test_line_length);
    T("CR, LF, CRLF handling", test_line_endings);
    T("NUL and control characters", test_control_and_nul);
    T("token count and length limits", test_token_limits);
    T("mixed command case", test_case_handling);
    T("repeated commands", test_repeated_commands);
    T("input canaries", test_input_canaries);
    T("output canaries and write failure", test_output_canaries_and_write_failure);
    T("no secret echo or retention", test_no_secret_echo_or_retention);
    T("argument robustness", test_robustness);
    T("no backend operation invoked", test_no_backend_invoked);
    printf("%d/%d tests passed\n", p, n);
    return p == n ? 0 : 1;
}
