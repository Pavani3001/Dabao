/*
 * HOST test: how the vault_record caller reacts when the REAL AES driver
 * (unmodified src/bao1x/hardware_aes/aes.c) reports a timeout.
 *
 * The driver runs against the register simulation in aes_sim.c; HMAC, TRNG
 * and keys use the existing host references. Not hardware. The simulated
 * engine is not AES, only a reversible XOR, so this proves failure
 * propagation and clean-up, never cipher correctness. Keys are fixed filler.
 */
#include "vault_record.h"
#include "vault_keys.h"
#include "hardware/aes.h"
#include "aes_sim.h"
#include "trng_reference.h"
#include "hmac_sha256_reference.h"
#include <stdio.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "    failure at line %d: %s\n", __LINE__, #c); return 0; } } while (0)

static uint8_t master[32], salt[32], verifier[32];

static int setup(void)
{
    for (int i = 0; i < 32; i++) { master[i] = (uint8_t)(0x31 + i); salt[i] = (uint8_t)(0xA7 - i); }
    vault_keys_lock();
    hkdf_host_hmac_reset();
    trng_host_reset();
    sim_reset();
    if (vault_keys_create_verifier(master, 32, salt, 32, verifier, 32) != 0) return 0;
    return vault_keys_unlock(master, 32, salt, 32, verifier, 32) == 0;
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
static void plan(uint32_t a, uint32_t b, uint32_t c, uint32_t d)
{
    uint32_t p[4] = {a, b, c, d};
    sim_plan(p, 4);
}

static uint8_t pt[33], rec[33 + VAULT_RECORD_OVERHEAD + 8], back[64];

static int test_roundtrip_with_working_engine(void)
{
    uint32_t rlen = 0, olen = 0;
    CHECK(setup());
    for (int i = 0; i < 33; i++) pt[i] = (uint8_t)(i * 3 + 7);
    CHECK(vault_record_encrypt(pt, 33, rec, sizeof(rec), &rlen) == VAULT_RECORD_OK);
    CHECK(vault_record_decrypt(rec, rlen, back, sizeof(back), &olen) == VAULT_RECORD_OK);
    CHECK(olen == 33 && memcmp(back, pt, 33) == 0);
    return 1;
}

static int test_encrypt_crypt_timeout(void)
{
    uint32_t rlen = 99;
    CHECK(setup());
    for (int i = 0; i < 33; i++) pt[i] = (uint8_t)(i * 3 + 7);
    memset(rec, 0xEE, sizeof(rec));
    sim_fill_stale_out();
    /* triggers: key schedule ok, first block run times out, clean-up key schedule ok */
    plan(1, 0, 1, 1);
    CHECK(vault_record_encrypt(pt, 33, rec, sizeof(rec), &rlen) == VAULT_RECORD_ERR_CRYPTO);
    CHECK(rlen == 0);
    CHECK(all(rec, 0x00, 33 + VAULT_RECORD_OVERHEAD));        /* no ciphertext of any kind */
    CHECK(!has_stale(rec, sizeof(rec)));                      /* stale engine data never copied */
    sim_abandon();
    /* the module's own clean-up key schedule leaves the engine usable again */
    CHECK(vault_record_encrypt(pt, 33, rec, sizeof(rec), &rlen) == VAULT_RECORD_OK);
    return 1;
}

static int test_encrypt_key_schedule_timeout(void)
{
    uint32_t rlen = 99;
    CHECK(setup());
    for (int i = 0; i < 33; i++) pt[i] = (uint8_t)(i * 3 + 7);
    memset(rec, 0xEE, sizeof(rec));
    plan(0, 1, 1, 1);                                          /* key schedule never finishes */
    CHECK(vault_record_encrypt(pt, 33, rec, sizeof(rec), &rlen) == VAULT_RECORD_ERR_CRYPTO);
    CHECK(rlen == 0 && all(rec, 0x00, 33 + VAULT_RECORD_OVERHEAD));
    sim_abandon();
    return 1;
}

static int test_decrypt_crypt_timeout_releases_nothing(void)
{
    uint32_t rlen = 0, olen = 77;
    CHECK(setup());
    for (int i = 0; i < 33; i++) pt[i] = (uint8_t)(i * 3 + 7);
    CHECK(vault_record_encrypt(pt, 33, rec, sizeof(rec), &rlen) == VAULT_RECORD_OK);
    memset(back, 0xCC, sizeof(back));
    sim_fill_stale_out();
    plan(1, 0, 1, 1);
    CHECK(vault_record_decrypt(rec, rlen, back, sizeof(back), &olen) == VAULT_RECORD_ERR_CRYPTO);
    CHECK(olen == 0 && all(back, 0x00, sizeof(back)));         /* authenticated, still nothing released */
    CHECK(!has_stale(back, sizeof(back)));
    sim_abandon();
    CHECK(vault_record_decrypt(rec, rlen, back, sizeof(back), &olen) == VAULT_RECORD_OK && olen == 33);
    CHECK(memcmp(back, pt, 33) == 0);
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
    printf("HOST SIMULATION: vault_record over the real AES driver + register stub\n");
    TEST("round trip with a working engine", test_roundtrip_with_working_engine);
    TEST("encrypt: engine timeout -> CRYPTO, record zeroed", test_encrypt_crypt_timeout);
    TEST("encrypt: key schedule timeout -> CRYPTO, record zeroed", test_encrypt_key_schedule_timeout);
    TEST("decrypt: engine timeout -> CRYPTO, plaintext zeroed", test_decrypt_crypt_timeout_releases_nothing);
    printf("%d/%d tests passed\n", p, n);
    vault_keys_lock();
    return p == n ? 0 : 1;
}
