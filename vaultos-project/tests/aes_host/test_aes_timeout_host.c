/*
 * HOST tests for the AES driver's timeout and error propagation (4F).
 *
 * The driver (src/bao1x/hardware_aes/aes.c) is compiled UNMODIFIED against a
 * register-level SIMULATION (aes_sim.c): plain variables stand in for the SCE
 * registers and the simulated engine shows "done" on a chosen poll. This
 * checks the driver's CONTROL FLOW only (poll bound, return codes, what is
 * copied or zeroed). It does not and cannot validate the real peripheral or
 * AES itself. No hardware is touched. Test data is fixed filler, not secrets.
 *
 * -DDIGEST_ONLY builds a mode that runs only the success-path scenario and
 * prints a digest; the script runs it against the ORIGINAL (HEAD) driver and
 * the new one and requires identical digests.
 */
#include "hardware/aes.h"
#include "hardware/regs/sce.h"      /* the HOST STUB: simulated register variables */
#include "aes_sim.h"
#include <stdio.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "    failure at line %d: %s\n", __LINE__, #c); return 0; } } while (0)

#define T SIM_AES_POLL_TIMEOUT

static uint8_t KEY[32], IV[16], PT[1024], OUT[2048];

static void init_data(void)
{
    for (int i = 0; i < 32; i++) KEY[i] = (uint8_t)(0x10 + i);
    for (int i = 0; i < 16; i++) IV[i] = (uint8_t)(0x80 + i);
    for (int i = 0; i < 1024; i++) PT[i] = (uint8_t)(i * 5 + 1);
}
static void begin(void)
{
    sim_reset();
    init_data();
    memset(OUT, 0xEE, sizeof(OUT));
}
static int all(const uint8_t *p, uint8_t v, size_t n)
{
    for (size_t i = 0; i < n; i++) if (p[i] != v) return 0;
    return 1;
}
static int has_stale(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i + 3 < n; i++)
        if (p[i] == 0xDE && p[i + 1] == 0xAD && p[i + 2] == 0xBE && p[i + 3] == 0xEF) return 1;
    return 0;
}
/* expected output of the simulated engine for one chunk set (big-endian words) */
static void expect(uint32_t func, uint32_t opt1, const uint8_t *in, uint8_t *out, uint32_t len)
{
    for (uint32_t i = 0; i < len / 4; i++) {
        uint32_t w = ((uint32_t)in[4*i] << 24) | ((uint32_t)in[4*i+1] << 16) |
                     ((uint32_t)in[4*i+2] << 8) | in[4*i+3];
        w = sim_expected_word(func, opt1, w);
        out[4*i] = (uint8_t)(w >> 24); out[4*i+1] = (uint8_t)(w >> 16);
        out[4*i+2] = (uint8_t)(w >> 8); out[4*i+3] = (uint8_t)w;
    }
}
static void plan1(uint32_t a) { sim_plan(&a, 1); }
static void plan2(uint32_t a, uint32_t b) { uint32_t p[2] = {a, b}; sim_plan(p, 2); }

/* success-path scenario; folds every return value, output and register state */
static uint64_t fold(uint64_t h, uint64_t v) { h ^= v; return h * 1099511628211ull; }
static uint64_t scenario_success(void)
{
    uint64_t h = 1469598103934665603ull;
    static const uint32_t lens[] = {16, 48, 256, 320, 512};
    int rc;
    begin();
    rc = aes_set_key(KEY, AES_KEY_128); h = fold(h, (uint64_t)(unsigned)rc); h = fold(h, sim_digest());
    rc = aes_set_key(KEY, AES_KEY_192); h = fold(h, (uint64_t)(unsigned)rc); h = fold(h, sim_digest());
    rc = aes_set_key(KEY, AES_KEY_256); h = fold(h, (uint64_t)(unsigned)rc); h = fold(h, sim_digest());
    rc = aes_set_key(KEY, 15);          h = fold(h, (uint64_t)(unsigned)rc); h = fold(h, sim_digest());
    rc = aes_set_iv(IV);                h = fold(h, (uint64_t)(unsigned)rc); h = fold(h, sim_digest());
    for (uint32_t mode = AES_MODE_ECB; mode <= AES_MODE_CFB; mode++) {
        for (size_t k = 0; k < sizeof(lens) / sizeof(lens[0]); k++) {
            memset(OUT, 0xEE, sizeof(OUT));
            aes_set_iv(IV);
            rc = aes_encrypt_mode(mode, PT, OUT, lens[k]);
            h = fold(h, (uint64_t)(unsigned)rc);
            for (uint32_t i = 0; i < lens[k]; i++) h = fold(h, OUT[i]);
            h = fold(h, sim_digest());
            memset(OUT, 0xEE, sizeof(OUT));
            aes_set_iv(IV);
            rc = aes_decrypt_mode(mode, PT, OUT, lens[k]);
            h = fold(h, (uint64_t)(unsigned)rc);
            for (uint32_t i = 0; i < lens[k]; i++) h = fold(h, OUT[i]);
            h = fold(h, sim_digest());
        }
    }
    rc = aes_encrypt(PT, OUT, 64); h = fold(h, (uint64_t)(unsigned)rc); h = fold(h, sim_digest());
    rc = aes_decrypt(PT, OUT, 64); h = fold(h, (uint64_t)(unsigned)rc); h = fold(h, sim_digest());
    rc = aes_encrypt_mode(5, PT, OUT, 16);  h = fold(h, (uint64_t)(unsigned)rc);
    rc = aes_encrypt_mode(AES_MODE_CTR, PT, OUT, 15); h = fold(h, (uint64_t)(unsigned)rc);
    rc = aes_encrypt_mode(AES_MODE_CTR, PT, OUT, 0);  h = fold(h, (uint64_t)(unsigned)rc);
    h = fold(h, sim_digest());
    return h;
}

#ifdef DIGEST_ONLY
int main(void)
{
    printf("DIGEST %016llx\n", (unsigned long long)scenario_success());
    return 0;
}
#else

static int test_success_paths(void)
{
    uint8_t want[512];
    begin();
    CHECK(aes_set_key(KEY, AES_KEY_128) == 0 && sim_opt1 == 0x00);
    CHECK(aes_set_key(KEY, AES_KEY_192) == 0 && sim_opt1 == 0x01);
    CHECK(aes_set_key(KEY, AES_KEY_256) == 0 && sim_opt1 == 0x02);
    CHECK(sim_polls_last() == 1);                      /* done seen on the first poll */
    CHECK(aes_set_iv(IV) == 0);
    sim_fill_stale_out();
    CHECK(aes_encrypt(PT, OUT, 32) == 0);
    expect(AES_FUNC_ENC, 0x02, PT, want, 32);
    CHECK(memcmp(OUT, want, 32) == 0 && OUT[32] == 0xEE);
    CHECK(aes_decrypt_mode(AES_MODE_CTR, PT, OUT, 512) == 0);       /* two 256-byte pieces */
    expect(AES_FUNC_DEC, 0x22, PT, want, 256);
    CHECK(memcmp(OUT, want, 256) == 0);
    expect(AES_FUNC_DEC, 0x22, PT + 256, want, 256);
    CHECK(memcmp(OUT + 256, want, 256) == 0);          /* second piece is its own result */
    CHECK(sim_triggers() == 3 + 1 + 2);                /* 3 key schedules, 1 ecb, 2 ctr pieces */
    return 1;
}

static int test_completion_within_timeout_and_boundary(void)
{
    uint8_t want[16];
    /* completion well inside the bound */
    begin(); plan1(T / 2);
    CHECK(aes_set_key(KEY, AES_KEY_256) == 0 && sim_polls_last() == T / 2);
    /* done on the very last allowed poll: success */
    begin(); plan1(T);
    CHECK(aes_set_key(KEY, AES_KEY_256) == 0);
    begin(); plan2(1, T);
    CHECK(aes_set_key(KEY, AES_KEY_256) == 0);
    CHECK(aes_encrypt(PT, OUT, 16) == 0);
    expect(AES_FUNC_ENC, 0x02, PT, want, 16);
    CHECK(memcmp(OUT, want, 16) == 0);
    /* done one poll too late: timeout, and no more than T reads */
    begin(); plan1(T + 1);
    CHECK(aes_set_key(KEY, AES_KEY_256) == AES_ERR_TIMEOUT);
    CHECK(sim_polls_last() == T);
    sim_abandon();
    begin(); plan2(1, T + 1);
    CHECK(aes_set_key(KEY, AES_KEY_256) == 0);
    CHECK(aes_encrypt(PT, OUT, 16) == AES_ERR_TIMEOUT);
    CHECK(sim_polls_last() == T);
    sim_abandon();
    return 1;
}

static int test_key_schedule_timeout(void)
{
    begin(); plan1(0);
    CHECK(aes_set_key(KEY, AES_KEY_256) == AES_ERR_TIMEOUT);
    CHECK(sim_polls_last() == T);                       /* bounded, never done */
    /* exactly T accesses after the trigger: no acknowledge write after a timeout */
    CHECK(aes_encrypt(PT, OUT, 16) == AES_ERR_STATE);   /* no usable key */
    CHECK(all(OUT, 0xEE, 16));                          /* out untouched on STATE */
    CHECK(sim_triggers() == 1);                         /* nothing was started */
    CHECK(aes_decrypt_mode(AES_MODE_CTR, PT, OUT, 16) == AES_ERR_STATE);
    /* recovery: a fresh key schedule works and operations resume */
    sim_abandon();
    CHECK(aes_set_key(KEY, AES_KEY_256) == 0);
    CHECK(aes_encrypt(PT, OUT, 16) == 0);
    return 1;
}

static int test_crypt_timeout_no_output(void)
{
    /* first piece times out: nothing from AES_OUT_BUF may reach the caller */
    begin();
    CHECK(aes_set_key(KEY, AES_KEY_256) == 0);
    sim_fill_stale_out();
    plan1(0);
    CHECK(aes_encrypt(PT, OUT, 64) == AES_ERR_TIMEOUT);
    CHECK(all(OUT, 0x00, 64) && all(OUT + 64, 0xEE, 64));   /* zeroed range, canary intact */
    CHECK(!has_stale(OUT, sizeof(OUT)));
    CHECK(sim_polls_last() == T);
    /* any later operation is refused until a new key schedule */
    memset(OUT, 0xEE, sizeof(OUT));
    CHECK(aes_encrypt(PT, OUT, 16) == AES_ERR_STATE && all(OUT, 0xEE, 16));
    CHECK(aes_decrypt(PT, OUT, 16) == AES_ERR_STATE);
    CHECK(aes_set_iv(IV) == 0);                         /* does not revive the engine */
    CHECK(aes_encrypt_mode(AES_MODE_CTR, PT, OUT, 16) == AES_ERR_STATE);
    /* an invalid request is still reported as such, not as a state error */
    CHECK(aes_encrypt_mode(5, PT, OUT, 16) == -1);
    CHECK(aes_encrypt(PT, OUT, 15) == -1);
    CHECK(aes_encrypt(PT, OUT, 0) == -1);
    /* recovery */
    sim_abandon();
    CHECK(aes_set_key(KEY, AES_KEY_256) == 0);
    memset(OUT, 0xEE, sizeof(OUT));
    CHECK(aes_encrypt(PT, OUT, 16) == 0);
    {
        uint8_t want[16];
        expect(AES_FUNC_ENC, 0x02, PT, want, 16);
        CHECK(memcmp(OUT, want, 16) == 0);
    }
    return 1;
}

static int test_multi_piece_timeout_clears_everything(void)
{
    /* 768 bytes = 256 + 256 + 256. Piece 1 and 2 finish, piece 3 times out. */
    uint32_t p[3] = {1, 1, 0};
    uint8_t want[256];
    begin();
    CHECK(aes_set_key(KEY, AES_KEY_256) == 0);
    sim_plan(p, 3);
    CHECK(aes_encrypt_mode(AES_MODE_CBC, PT, OUT, 768) == AES_ERR_TIMEOUT);
    CHECK(all(OUT, 0x00, 768));                         /* finished pieces are not left behind */
    CHECK(all(OUT + 768, 0xEE, 64));
    CHECK(sim_triggers() == 1 + 3);
    /* second piece times out */
    sim_abandon();
    begin();
    CHECK(aes_set_key(KEY, AES_KEY_256) == 0);
    plan2(1, 0);
    CHECK(aes_encrypt_mode(AES_MODE_CTR, PT, OUT, 512) == AES_ERR_TIMEOUT);
    CHECK(all(OUT, 0x00, 512));
    /* and a complete 768-byte run is intact when every piece finishes */
    sim_abandon();
    begin();
    CHECK(aes_set_key(KEY, AES_KEY_256) == 0);
    CHECK(aes_encrypt_mode(AES_MODE_CTR, PT, OUT, 768) == 0);
    expect(AES_FUNC_ENC, 0x22, PT, want, 256);
    CHECK(memcmp(OUT, want, 256) == 0);
    return 1;
}

static int test_error_does_not_leak_between_calls(void)
{
    /* a failure in one call must not make the next successful call return stale data */
    uint8_t want[32];
    begin();
    CHECK(aes_set_key(KEY, AES_KEY_256) == 0);
    sim_fill_stale_out();
    plan1(0);
    CHECK(aes_encrypt(PT, OUT, 32) == AES_ERR_TIMEOUT);
    sim_abandon();
    CHECK(aes_set_key(KEY, AES_KEY_256) == 0);
    memset(OUT, 0xEE, sizeof(OUT));
    sim_fill_stale_out();
    CHECK(aes_encrypt(PT, OUT, 32) == 0);
    expect(AES_FUNC_ENC, 0x02, PT, want, 32);
    CHECK(memcmp(OUT, want, 32) == 0 && !has_stale(OUT, 32));
    /* invalid key length keeps a good key usable */
    CHECK(aes_set_key(KEY, 15) == -1);
    CHECK(aes_encrypt(PT, OUT, 16) == 0);
    return 1;
}

static int test_never_keyed(void)
{
    begin();
    CHECK(aes_encrypt(PT, OUT, 16) == AES_ERR_STATE);
    CHECK(sim_triggers() == 0 && all(OUT, 0xEE, 16));
    return 1;
}

static int test_success_scenario_is_stable(void)
{
    uint64_t a = scenario_success(), b = scenario_success();
    CHECK(a == b);
    printf("    success-path digest %016llx\n", (unsigned long long)a);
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
#define TEST(name, fn) do { n++; p += run_test(name, fn); } while (0)
    printf("HOST SIMULATION tests of the AES driver (register stub, not hardware)\n");
    TEST("operation before any key (must be first)", test_never_keyed);
    TEST("successful operations", test_success_paths);
    TEST("completion within timeout and at the boundary", test_completion_within_timeout_and_boundary);
    TEST("key schedule timeout and recovery", test_key_schedule_timeout);
    TEST("crypt timeout: no output, state refused, recovery", test_crypt_timeout_no_output);
    TEST("multi-piece timeout clears all output", test_multi_piece_timeout_clears_everything);
    TEST("failure does not leak into a later call", test_error_does_not_leak_between_calls);
    TEST("success scenario is deterministic", test_success_scenario_is_stable);
    printf("%d/%d tests passed\n", p, n);
    return p == n ? 0 : 1;
}
#endif
