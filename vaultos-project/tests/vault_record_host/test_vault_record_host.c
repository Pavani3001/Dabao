/*
 * Host simulation tests for vault_record. These use software stand-ins for
 * the AES, HMAC and TRNG drivers; they prove the record logic, NOT the SCE
 * hardware behaviour. Hardware validation is a separate step.
 */
#include "vault_record.h"
#include "vault_keys.h"
#include "hardware/aes.h"
#include "aes_reference.h"
#include "trng_reference.h"
#include "hmac_sha256_reference.h"
#include <stdio.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "    failure at line %d: %s\n", __LINE__, #c); return 0; } } while (0)

static uint8_t master[32], salt[32], verifier[32];
static uint8_t master2[32];

static int is_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) if (p[i]) return 0;
    return 1;
}

static int setup(void)
{
    for (int i = 0; i < 32; i++) {
        master[i] = (uint8_t)(0x31 + i);
        master2[i] = (uint8_t)(0x91 + i);
        salt[i] = (uint8_t)(0xA7 - i);
    }
    vault_keys_lock();
    hkdf_host_hmac_reset();
    aes_host_reset();
    trng_host_reset();
    if (vault_keys_create_verifier(master, 32, salt, 32, verifier, 32) != 0) return 0;
    if (vault_keys_unlock(master, 32, salt, 32, verifier, 32) != 0) return 0;
    return 1;
}

static void fill_pt(uint8_t *p, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) p[i] = (uint8_t)(i * 7 + 3);
}

static uint8_t rec[VAULT_RECORD_MAX_RECORD + 64];
static uint8_t pt_in[VAULT_RECORD_MAX_PLAINTEXT + 64];
static uint8_t pt_out[VAULT_RECORD_MAX_PLAINTEXT + 64];

static int enc(uint32_t n, uint32_t *rlen)
{
    fill_pt(pt_in, n);
    return vault_record_encrypt(pt_in, n, rec, sizeof(rec), rlen);
}

static int test_known_answer(void)
{
    /* Independent computation of the format from the spec. */
    const uint8_t *ek, *ak; uint32_t l;
    uint32_t words[3] = {0x01020304u, 0x05060708u, 0x090a0b0cu};
    uint32_t n = 33, rlen = 0;
    uint8_t expect[VAULT_RECORD_OVERHEAD + 33], ctr[16], ks[16], mac[32];
    CHECK(setup());
    trng_host_set_fixed(words);
    CHECK(enc(n, &rlen) == VAULT_RECORD_OK && rlen == sizeof(expect));
    CHECK(vault_keys_get_encryption_key(&ek, &l) == 0);
    CHECK(vault_keys_get_authentication_key(&ak, &l) == 0);
    memset(expect, 0, sizeof(expect));
    expect[0] = 1;
    for (int i = 0; i < 12; i++) expect[1 + i] = (uint8_t)(i + 1);
    expect[16] = 33; expect[20] = 33;
    memcpy(ctr, expect + 1, 12);
    for (uint32_t b = 0; b < 3; b++) {
        ctr[12] = ctr[13] = ctr[14] = 0; ctr[15] = (uint8_t)b;
        aes_host_ecb_block(ek, ctr, ks);
        for (uint32_t i = 0; i < 16 && b * 16 + i < n; i++)
            expect[21 + b * 16 + i] = pt_in[b * 16 + i] ^ ks[i];
    }
    CHECK(hmac_sha256(ak, 32, expect, 21 + n, mac) == 0);
    memcpy(expect + 21 + n, mac, 32);
    CHECK(memcmp(expect, rec, rlen) == 0);
    return 1;
}

static int test_aes_reference_vectors(void)
{
    /* FIPS-197 C.3 AES-256 and SP 800-38A F.5.5 first block (via model). */
    uint8_t key[32], in[16], out[16];
    static const uint8_t fips[16] = {0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,
                                     0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89};
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;
    for (int i = 0; i < 16; i++) in[i] = (uint8_t)(i * 0x11);
    aes_host_ecb_block(key, in, out);
    CHECK(memcmp(out, fips, 16) == 0);

    static const uint8_t k2[32] = {
        0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,
        0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4};
    static const uint8_t ctr[16] = {0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,
                                    0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff};
    static const uint8_t p[16] = {0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
                                  0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a};
    static const uint8_t c[16] = {0x60,0x1e,0xc3,0x13,0x77,0x57,0x89,0xa5,
                                  0xb7,0xa7,0xf5,0x04,0xbb,0xf3,0xd2,0x28};
    aes_host_reset();
    CHECK(aes_set_key(k2, 32) == 0);
    CHECK(aes_set_iv(ctr) == 0);
    CHECK(aes_encrypt_mode(AES_MODE_CTR, p, out, 16) == 0);
    CHECK(memcmp(out, c, 16) == 0);
    /* Counter wraps in the last word without carrying into byte 11. */
    {
        uint8_t w[16] = {0}; uint8_t z[32] = {0}, o[32];
        w[11] = 0x55; w[12] = w[13] = w[14] = w[15] = 0xff;
        CHECK(aes_set_iv(w) == 0);
        CHECK(aes_encrypt_mode(AES_MODE_CTR, z, o, 32) == 0);
        CHECK(aes_host_counter_wrapped());
        uint8_t w2[16] = {0}, ks[16];
        w2[11] = 0x55;
        aes_host_ecb_block(k2, w2, ks);
        CHECK(memcmp(o + 16, ks, 16) == 0);
    }
    return 1;
}

static int test_round_trips(void)
{
    static const uint32_t lens[] = {1, 15, 16, 17, 31, 32, 33, 255, 256, 257, 1000};
    CHECK(setup());
    for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
        uint32_t n = lens[i], rlen = 0, olen = 99, need = 0;
        CHECK(enc(n, &rlen) == VAULT_RECORD_OK);
        CHECK(vault_record_size(n, &need) == 0 && rlen == need);
        CHECK(rlen == n + VAULT_RECORD_OVERHEAD);
        if (n >= 16) CHECK(memcmp(rec + 21, pt_in, n) != 0);
        memset(pt_out, 0xCC, sizeof(pt_out));
        CHECK(vault_record_decrypt(rec, rlen, pt_out, n, &olen) == VAULT_RECORD_OK);
        CHECK(olen == n && memcmp(pt_out, pt_in, n) == 0);
        CHECK(pt_out[n] == 0xCC); /* nothing written past the length */
    }
    CHECK(!aes_host_counter_wrapped());
    return 1;
}

static int test_empty_and_max(void)
{
    uint32_t rlen = 0, olen = 5;
    CHECK(setup());
    CHECK(vault_record_encrypt(NULL, 0, rec, sizeof(rec), &rlen) == 0);
    CHECK(rlen == VAULT_RECORD_OVERHEAD);
    CHECK(aes_host_calls(AES_HOST_CRYPT) == 0);
    CHECK(vault_record_decrypt(rec, rlen, NULL, 0, &olen) == 0 && olen == 0);
    /* tampering an empty record's header is still caught */
    rec[1] ^= 1;
    CHECK(vault_record_decrypt(rec, rlen, NULL, 0, &olen) == VAULT_RECORD_ERR_AUTH);
    /* maximum size round trip, counter never wraps */
    CHECK(enc(VAULT_RECORD_MAX_PLAINTEXT, &rlen) == 0);
    CHECK(vault_record_decrypt(rec, rlen, pt_out, VAULT_RECORD_MAX_PLAINTEXT, &olen) == 0);
    CHECK(olen == VAULT_RECORD_MAX_PLAINTEXT && memcmp(pt_out, pt_in, olen) == 0);
    CHECK(!aes_host_counter_wrapped());
    CHECK(enc(VAULT_RECORD_MAX_PLAINTEXT + 1, &rlen) == VAULT_RECORD_ERR_ARG);
    CHECK(rlen == 0);
    CHECK(vault_record_size(VAULT_RECORD_MAX_PLAINTEXT + 1, &rlen) == VAULT_RECORD_ERR_ARG);
    return 1;
}

static int test_unique_nonces(void)
{
    static uint8_t nonces[64][12], cts[64][16];
    uint32_t rlen;
    CHECK(setup());
    for (int i = 0; i < 64; i++) {
        CHECK(enc(16, &rlen) == 0);
        memcpy(nonces[i], rec + 1, 12);
        memcpy(cts[i], rec + 21, 16);
        for (int j = 0; j < i; j++) {
            CHECK(memcmp(nonces[i], nonces[j], 12) != 0);
            CHECK(memcmp(cts[i], cts[j], 16) != 0);
        }
    }
    CHECK(trng_host_calls() == 64);
    return 1;
}

static int test_locked_and_wrong_key(void)
{
    uint32_t rlen, olen = 7;
    uint8_t saved[VAULT_RECORD_MAX_RECORD];
    CHECK(setup());
    CHECK(enc(20, &rlen) == 0);
    memcpy(saved, rec, rlen);
    vault_keys_lock();
    memset(pt_out, 0xCC, 64);
    CHECK(vault_record_decrypt(saved, rlen, pt_out, 64, &olen) == VAULT_RECORD_ERR_LOCKED);
    CHECK(olen == 0 && is_zero(pt_out, 64));
    memset(rec, 0xEE, 100);
    uint32_t calls_t = trng_host_calls(), calls_a = aes_host_calls(AES_HOST_SET_KEY);
    CHECK(vault_record_encrypt(pt_in, 20, rec, 100, &rlen) == VAULT_RECORD_ERR_LOCKED);
    CHECK(rlen == 0);
    CHECK(trng_host_calls() == calls_t && aes_host_calls(AES_HOST_SET_KEY) == calls_a);
    /* a different master secret derives different keys */
    CHECK(vault_keys_create_verifier(master2, 32, salt, 32, verifier, 32) == 0);
    CHECK(vault_keys_unlock(master2, 32, salt, 32, verifier, 32) == 0);
    memset(pt_out, 0xCC, 64);
    CHECK(vault_record_decrypt(saved, 20 + VAULT_RECORD_OVERHEAD, pt_out, 64, &olen)
          == VAULT_RECORD_ERR_AUTH);
    CHECK(olen == 0 && is_zero(pt_out, 64));
    return 1;
}

static int test_every_byte_tamper(void)
{
    static const uint32_t lens[] = {1, 17, 33};
    CHECK(setup());
    for (size_t k = 0; k < 3; k++) {
        uint32_t n = lens[k], rlen, olen = 5;
        uint8_t good[VAULT_RECORD_OVERHEAD + 33];
        CHECK(enc(n, &rlen) == 0);
        memcpy(good, rec, rlen);
        for (uint32_t pos = 0; pos < rlen; pos++) {
            for (int bit = 0; bit < 8; bit += 7) {
                uint8_t bad[sizeof(good)];
                int rc;
                memcpy(bad, good, rlen);
                bad[pos] ^= (uint8_t)(1u << bit);
                memset(pt_out, 0xCC, 64);
                rc = vault_record_decrypt(bad, rlen, pt_out, 64, &olen);
                CHECK(rc != VAULT_RECORD_OK);
                if (pos == 0) CHECK(rc == VAULT_RECORD_ERR_VERSION);
                else if (pos >= 13 && pos < 21) CHECK(rc == VAULT_RECORD_ERR_FORMAT);
                else CHECK(rc == VAULT_RECORD_ERR_AUTH); /* nonce, ciphertext, tag */
                CHECK(olen == 0 && is_zero(pt_out, 64));
            }
        }
    }
    return 1;
}

static int test_named_tamper_and_structure(void)
{
    uint32_t rlen, olen;
    uint8_t good[VAULT_RECORD_OVERHEAD + 40], bad[VAULT_RECORD_OVERHEAD + 41];
    CHECK(setup());
    CHECK(enc(40, &rlen) == 0);
    memcpy(good, rec, rlen);
    /* unknown versions */
    for (int v = 0; v < 256; v++) {
        if (v == 1) continue;
        memcpy(bad, good, rlen); bad[0] = (uint8_t)v;
        CHECK(vault_record_decrypt(bad, rlen, pt_out, 64, &olen) == VAULT_RECORD_ERR_VERSION);
    }
    /* both lengths changed consistently: total size no longer matches */
    memcpy(bad, good, rlen); bad[20] = 41; bad[16] = 41;
    CHECK(vault_record_decrypt(bad, rlen, pt_out, 64, &olen) == VAULT_RECORD_ERR_FORMAT);
    /* truncation at every length */
    for (uint32_t t = 0; t < rlen; t++) {
        memset(pt_out, 0xCC, 64);
        int rc = vault_record_decrypt(good, t, pt_out, 64, &olen);
        CHECK(rc == VAULT_RECORD_ERR_FORMAT || rc == VAULT_RECORD_ERR_ARG);
        CHECK(is_zero(pt_out, 64));
    }
    /* trailing byte */
    memcpy(bad, good, rlen); bad[rlen] = 0;
    CHECK(vault_record_decrypt(bad, rlen + 1, pt_out, 64, &olen) == VAULT_RECORD_ERR_FORMAT);
    /* oversized claimed length / record */
    memcpy(rec, good, rlen);
    rec[13] = rec[17] = 0x7f;
    CHECK(vault_record_decrypt(rec, rlen, pt_out, 64, &olen) == VAULT_RECORD_ERR_FORMAT);
    CHECK(vault_record_decrypt(rec, VAULT_RECORD_MAX_RECORD + 1, pt_out, 64, &olen)
          == VAULT_RECORD_ERR_FORMAT);
    /* validate() */
    CHECK(vault_record_validate(good, rlen, &olen) == 0 && olen == 40);
    CHECK(vault_record_validate(good, rlen - 1, &olen) == VAULT_RECORD_ERR_FORMAT && olen == 0);
    CHECK(vault_record_validate(NULL, rlen, &olen) == VAULT_RECORD_ERR_ARG);
    CHECK(vault_record_validate(good, rlen, NULL) == VAULT_RECORD_ERR_ARG);
    return 1;
}

static int test_buffer_and_args(void)
{
    uint32_t rlen = 5, olen = 5;
    uint8_t canary_rec[200];
    CHECK(setup());
    fill_pt(pt_in, 40);
    memset(canary_rec, 0x5A, sizeof(canary_rec));
    CHECK(vault_record_encrypt(pt_in, 40, canary_rec, 40 + VAULT_RECORD_OVERHEAD - 1, &rlen)
          == VAULT_RECORD_ERR_BUFFER);
    CHECK(rlen == 0);
    for (size_t i = 0; i < sizeof(canary_rec); i++) CHECK(canary_rec[i] == 0x5A);
    CHECK(trng_host_calls() == 0);
    /* exact-size output leaves guard bytes intact */
    CHECK(vault_record_encrypt(pt_in, 40, canary_rec, 40 + VAULT_RECORD_OVERHEAD, &rlen) == 0);
    for (size_t i = rlen; i < sizeof(canary_rec); i++) CHECK(canary_rec[i] == 0x5A);
    /* decrypt with small buffer */
    memset(pt_out, 0xCC, 64);
    CHECK(vault_record_decrypt(canary_rec, rlen, pt_out, 39, &olen) == VAULT_RECORD_ERR_BUFFER);
    CHECK(is_zero(pt_out, 39) && pt_out[39] == 0xCC && olen == 0);
    /* args */
    CHECK(vault_record_encrypt(pt_in, 40, NULL, 100, &rlen) == VAULT_RECORD_ERR_ARG);
    CHECK(vault_record_encrypt(NULL, 1, canary_rec, 100, &rlen) == VAULT_RECORD_ERR_ARG);
    CHECK(vault_record_encrypt(pt_in, 1, canary_rec, 100, NULL) == VAULT_RECORD_ERR_ARG);
    CHECK(vault_record_decrypt(NULL, 60, pt_out, 40, &olen) == VAULT_RECORD_ERR_ARG);
    CHECK(vault_record_decrypt(canary_rec, rlen, NULL, 5, &olen) == VAULT_RECORD_ERR_ARG);
    CHECK(vault_record_decrypt(canary_rec, rlen, pt_out, 40, NULL) == VAULT_RECORD_ERR_ARG);
    CHECK(vault_record_size(1, NULL) == VAULT_RECORD_ERR_ARG);
    /* overlap */
    rlen = 40 + VAULT_RECORD_OVERHEAD;
    memcpy(rec, canary_rec, rlen);
    CHECK(vault_record_decrypt(rec, rlen, rec + 21, 40, &olen) == VAULT_RECORD_ERR_ARG);
    CHECK(vault_record_encrypt(rec + 3, 10, rec, 100, &rlen) == VAULT_RECORD_ERR_ARG);
    return 1;
}

static int test_trng_failure(void)
{
    int codes[2] = {-1, -2};
    for (int i = 0; i < 2; i++) {
        uint32_t rlen = 9;
        CHECK(setup());
        memset(rec, 0xEE, 100);
        fill_pt(pt_in, 33);
        trng_host_fail_next(codes[i]);
        CHECK(vault_record_encrypt(pt_in, 33, rec, 100, &rlen) == VAULT_RECORD_ERR_RANDOM);
        CHECK(rlen == 0 && is_zero(rec, 33 + VAULT_RECORD_OVERHEAD));
        CHECK(rec[33 + VAULT_RECORD_OVERHEAD] == 0xEE);
        CHECK(aes_host_calls(AES_HOST_SET_KEY) == 0 && aes_host_calls(AES_HOST_CRYPT) == 0);
        /* junk the failing TRNG wrote must not appear in the output */
        CHECK(is_zero(rec, VAULT_RECORD_OVERHEAD + 33));
    }
    return 1;
}

static int test_encrypt_error_propagation(void)
{
    struct { enum aes_host_op op; uint32_t skip; } aes_cases[] = {
        {AES_HOST_SET_KEY, 0}, {AES_HOST_SET_IV, 0}, {AES_HOST_CRYPT, 0}, {AES_HOST_CRYPT, 1}};
    for (size_t i = 0; i < 4; i++) {
        uint32_t rlen = 9;
        CHECK(setup());
        memset(rec, 0xEE, 120);
        fill_pt(pt_in, 33);
        aes_host_fail_after(aes_cases[i].op, aes_cases[i].skip, -7);
        CHECK(vault_record_encrypt(pt_in, 33, rec, 120, &rlen) == VAULT_RECORD_ERR_CRYPTO);
        CHECK(rlen == 0 && is_zero(rec, 33 + VAULT_RECORD_OVERHEAD));
        CHECK(aes_host_key_is_zero()); /* engine key cleared best effort */
    }
    enum hkdf_host_hmac_operation ops[] = {HKDF_HOST_HMAC_INIT, HKDF_HOST_HMAC_UPDATE,
                                           HKDF_HOST_HMAC_FINAL};
    for (int i = 0; i < 4; i++) {
        uint32_t rlen = 9;
        CHECK(setup());
        memset(rec, 0xEE, 120);
        fill_pt(pt_in, 33);
        if (i < 2) hkdf_host_hmac_fail_next(ops[i], SHA_ERR_TIMEOUT);
        else if (i == 2) hkdf_host_hmac_reset(), hkdf_host_hmac_fail_on(HKDF_HOST_HMAC_UPDATE, 2, SHA_ERR_ARG);
        else hkdf_host_hmac_fail_next(HKDF_HOST_HMAC_FINAL, SHA_ERR_TIMEOUT);
        { int rc = vault_record_encrypt(pt_in, 33, rec, 120, &rlen); if (rc != VAULT_RECORD_ERR_CRYPTO) fprintf(stderr, "case %d rc %d\n", i, rc); CHECK(rc == VAULT_RECORD_ERR_CRYPTO); }
        CHECK(rlen == 0 && is_zero(rec, 33 + VAULT_RECORD_OVERHEAD));
    }
    return 1;
}

static int test_decrypt_error_propagation(void)
{
    uint32_t rlen, olen = 3;
    uint8_t good[VAULT_RECORD_OVERHEAD + 33];
    CHECK(setup());
    CHECK(enc(33, &rlen) == 0);
    memcpy(good, rec, rlen);
    /* HMAC failures (before any decryption) */
    for (int i = 0; i < 4; i++) {
        CHECK(setup());
        if (i == 0) hkdf_host_hmac_fail_next(HKDF_HOST_HMAC_INIT, SHA_ERR_TIMEOUT);
        if (i == 1) hkdf_host_hmac_fail_next(HKDF_HOST_HMAC_UPDATE, SHA_ERR_TIMEOUT);
        if (i == 2) hkdf_host_hmac_reset(), hkdf_host_hmac_fail_on(HKDF_HOST_HMAC_UPDATE, 2, SHA_ERR_TIMEOUT);
        if (i == 3) hkdf_host_hmac_fail_next(HKDF_HOST_HMAC_FINAL, SHA_ERR_TIMEOUT);
        /* record was made under the identical key, so only the fault can fail it */
        memset(pt_out, 0xCC, 64);
        CHECK(vault_record_decrypt(good, rlen, pt_out, 64, &olen) == VAULT_RECORD_ERR_CRYPTO);
        CHECK(olen == 0 && is_zero(pt_out, 64));
        CHECK(aes_host_calls(AES_HOST_CRYPT) == 0);
    }
    /* AES failures after authentication succeeded: nothing may leak */
    struct { enum aes_host_op op; uint32_t skip; } cases[] = {
        {AES_HOST_SET_KEY, 0}, {AES_HOST_SET_IV, 0}, {AES_HOST_CRYPT, 0}, {AES_HOST_CRYPT, 1}};
    for (size_t i = 0; i < 4; i++) {
        CHECK(setup());
        aes_host_fail_after(cases[i].op, cases[i].skip, -9);
        memset(pt_out, 0xCC, 64);
        CHECK(vault_record_decrypt(good, rlen, pt_out, 64, &olen) == VAULT_RECORD_ERR_CRYPTO);
        CHECK(olen == 0 && is_zero(pt_out, 64));
    }
    return 1;
}

static int test_no_plaintext_before_auth(void)
{
    /* On tag failure the AES engine must never have been invoked. */
    uint32_t rlen, olen;
    CHECK(setup());
    CHECK(enc(48, &rlen) == 0);
    rec[rlen - 1] ^= 0x80;
    aes_host_reset();
    memset(pt_out, 0xCC, 64);
    CHECK(vault_record_decrypt(rec, rlen, pt_out, 64, &olen) == VAULT_RECORD_ERR_AUTH);
    CHECK(aes_host_calls(AES_HOST_SET_KEY) == 0 && aes_host_calls(AES_HOST_CRYPT) == 0);
    CHECK(is_zero(pt_out, 64) && olen == 0);
    return 1;
}

static int test_relock_between_operations(void)
{
    uint32_t rlen, olen;
    CHECK(setup());
    CHECK(enc(20, &rlen) == 0);
    vault_keys_lock();
    CHECK(vault_record_decrypt(rec, rlen, pt_out, 64, &olen) == VAULT_RECORD_ERR_LOCKED);
    CHECK(vault_keys_unlock(master, 32, salt, 32, verifier, 32) == 0);
    CHECK(vault_record_decrypt(rec, rlen, pt_out, 64, &olen) == 0 && olen == 20);
    return 1;
}

static int run(const char *name, int (*t)(void))
{
    if (!t()) { fprintf(stderr, "FAIL: %s\n", name); return 0; }
    printf("PASS: %s\n", name);
    return 1;
}

int main(void)
{
    int p = 0, n = 0;
#define T(name, fn) do { n++; p += run(name, fn); } while (0)
    T("AES model known-answer vectors", test_aes_reference_vectors);
    T("independent record format known-answer", test_known_answer);
    T("round trips 1/15/16/17/31/32/33 and more", test_round_trips);
    T("empty plaintext and maximum size", test_empty_and_max);
    T("unique nonces", test_unique_nonces);
    T("locked vault and wrong key", test_locked_and_wrong_key);
    T("every-byte tamper rejection", test_every_byte_tamper);
    T("version, length, truncation, oversize", test_named_tamper_and_structure);
    T("buffer sizes, canaries, arguments, overlap", test_buffer_and_args);
    T("TRNG failure", test_trng_failure);
    T("encrypt AES/HMAC error propagation", test_encrypt_error_propagation);
    T("decrypt AES/HMAC error propagation", test_decrypt_error_propagation);
    T("no decryption before authentication", test_no_plaintext_before_auth);
    T("relock between operations", test_relock_between_operations);
    printf("%d/%d tests passed\n", p, n);
    vault_keys_lock();
    return p == n ? 0 : 1;
}
