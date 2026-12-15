#include "hardware/hkdf.h"
#include "hmac_sha256_reference.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            fprintf(stderr, "    failure at line %d: %s\n",                \
                    __LINE__, #condition);                                 \
            return 0;                                                       \
        }                                                                   \
    } while (0)

static int decode_hex(const char *hex, uint8_t *output, size_t capacity,
                      size_t *output_len)
{
    size_t len = strlen(hex);

    if ((len & 1u) != 0 || len / 2u > capacity) {
        return 0;
    }

    for (size_t i = 0; i < len / 2u; i++) {
        unsigned value;
        if (sscanf(hex + i * 2u, "%2x", &value) != 1) {
            return 0;
        }
        output[i] = (uint8_t)value;
    }
    *output_len = len / 2u;
    return 1;
}

static int is_zero(const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (data[i] != 0) {
            return 0;
        }
    }
    return 1;
}

static int test_reference_hmac_rfc4231_case1(void)
{
    static const char expected_hex[] =
        "b0344c61d8db38535ca8afceaf0bf12b"
        "881dc200c9833da726e9376c2e32cff7";
    static const uint8_t message[] = "Hi There";
    uint8_t key[20];
    uint8_t expected[32];
    uint8_t mac[32];
    size_t expected_len;

    memset(key, 0x0b, sizeof(key));
    CHECK(decode_hex(expected_hex, expected, sizeof(expected), &expected_len));
    CHECK(expected_len == sizeof(expected));
    CHECK(hmac_sha256(key, sizeof(key), message, sizeof(message) - 1, mac) ==
          SHA_OK);
    CHECK(memcmp(mac, expected, sizeof(mac)) == 0);
    return 1;
}

static int test_rfc5869_case1(void)
{
    static const char salt_hex[] = "000102030405060708090a0b0c";
    static const char info_hex[] = "f0f1f2f3f4f5f6f7f8f9";
    static const char prk_hex[] =
        "077709362c2e32df0ddc3f0dc47bba63"
        "90b6c73bb50f9c3122ec844ad7c2b3e5";
    static const char okm_hex[] =
        "3cb25f25faacd57a90434f64d0362f2a"
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865";
    uint8_t ikm[22];
    uint8_t salt[13];
    uint8_t info[10];
    uint8_t prk[32];
    uint8_t expected_prk[32];
    uint8_t okm[42];
    uint8_t expected_okm[42];
    size_t expected_len;

    memset(ikm, 0x0b, sizeof(ikm));
    CHECK(decode_hex(salt_hex, salt, sizeof(salt), &expected_len));
    CHECK(expected_len == sizeof(salt));
    CHECK(decode_hex(info_hex, info, sizeof(info), &expected_len));
    CHECK(expected_len == sizeof(info));
    CHECK(decode_hex(prk_hex, expected_prk, sizeof(expected_prk),
                     &expected_len));
    CHECK(expected_len == sizeof(expected_prk));
    CHECK(decode_hex(okm_hex, expected_okm, sizeof(expected_okm),
                     &expected_len));
    CHECK(expected_len == sizeof(expected_okm));

    CHECK(hkdf_sha256_extract(salt, sizeof(salt), ikm, sizeof(ikm), prk) ==
          SHA_OK);
    CHECK(memcmp(prk, expected_prk, sizeof(prk)) == 0);
    CHECK(hkdf_sha256_expand(prk, sizeof(prk), info, sizeof(info),
                             okm, sizeof(okm)) == SHA_OK);
    CHECK(memcmp(okm, expected_okm, sizeof(okm)) == 0);
    return 1;
}

static int test_rfc5869_case2(void)
{
    static const char prk_hex[] =
        "06a6b88c5853361a06104c9ceb35b45c"
        "ef760014904671014a193f40c15fc244";
    static const char okm_hex[] =
        "b11e398dc80327a1c8e7f78c596a4934"
        "4f012eda2d4efad8a050cc4c19afa97c"
        "59045a99cac7827271cb41c65e590e09"
        "da3275600c2f09b8367793a9aca3db71"
        "cc30c58179ec3e87c14c01d5c1f3434f"
        "1d87";
    uint8_t ikm[80];
    uint8_t salt[80];
    uint8_t info[80];
    uint8_t prk[32];
    uint8_t expected_prk[32];
    uint8_t okm[82];
    uint8_t expected_okm[82];
    size_t expected_len;

    for (uint32_t i = 0; i < 80; i++) {
        ikm[i] = (uint8_t)i;
        salt[i] = (uint8_t)(0x60u + i);
        info[i] = (uint8_t)(0xb0u + i);
    }
    CHECK(decode_hex(prk_hex, expected_prk, sizeof(expected_prk),
                     &expected_len));
    CHECK(expected_len == sizeof(expected_prk));
    CHECK(decode_hex(okm_hex, expected_okm, sizeof(expected_okm),
                     &expected_len));
    CHECK(expected_len == sizeof(expected_okm));

    CHECK(hkdf_sha256_extract(salt, sizeof(salt), ikm, sizeof(ikm), prk) ==
          SHA_OK);
    CHECK(memcmp(prk, expected_prk, sizeof(prk)) == 0);
    CHECK(hkdf_sha256_expand(prk, sizeof(prk), info, sizeof(info),
                             okm, sizeof(okm)) == SHA_OK);
    CHECK(memcmp(okm, expected_okm, sizeof(okm)) == 0);
    return 1;
}

static int test_rfc5869_case3_empty_salt_and_info(void)
{
    static const char prk_hex[] =
        "19ef24a32c717b167f33a91d6f648bdf"
        "96596776afdb6377ac434c1c293ccb04";
    static const char okm_hex[] =
        "8da4e775a563c18f715f802a063c5a31"
        "b8a11f5c5ee1879ec3454e5f3c738d2d"
        "9d201395faa4b61a96c8";
    uint8_t ikm[22];
    uint8_t prk[32];
    uint8_t expected_prk[32];
    uint8_t okm[42];
    uint8_t expected_okm[42];
    size_t expected_len;

    memset(ikm, 0x0b, sizeof(ikm));
    CHECK(decode_hex(prk_hex, expected_prk, sizeof(expected_prk),
                     &expected_len));
    CHECK(expected_len == sizeof(expected_prk));
    CHECK(decode_hex(okm_hex, expected_okm, sizeof(expected_okm),
                     &expected_len));
    CHECK(expected_len == sizeof(expected_okm));

    CHECK(hkdf_sha256_extract(NULL, 0, ikm, sizeof(ikm), prk) == SHA_OK);
    CHECK(memcmp(prk, expected_prk, sizeof(prk)) == 0);
    CHECK(hkdf_sha256_expand(prk, sizeof(prk), NULL, 0,
                             okm, sizeof(okm)) == SHA_OK);
    CHECK(memcmp(okm, expected_okm, sizeof(okm)) == 0);
    return 1;
}

static int test_output_length_boundaries_and_canaries(void)
{
    static const uint32_t lengths[] = {1, 31, 32, 33, 64, 65, 8160};
    uint8_t prk[HKDF_SHA256_HASH_LEN];
    uint8_t long_prk[64];
    uint8_t info[] = {0x56, 0x61, 0x75, 0x6c, 0x74};
    uint8_t guarded[HKDF_SHA256_MAX_OUTPUT_LEN + 2u];

    for (uint32_t i = 0; i < sizeof(prk); i++) {
        prk[i] = (uint8_t)i;
    }
    for (uint32_t i = 0; i < sizeof(long_prk); i++) {
        long_prk[i] = (uint8_t)(0xa0u + i);
    }

    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        uint32_t len = lengths[i];
        memset(guarded, 0xa5, sizeof(guarded));
        CHECK(hkdf_sha256_expand(prk, sizeof(prk), info, sizeof(info),
                                 guarded + 1, len) == SHA_OK);
        CHECK(guarded[0] == 0xa5);
        CHECK(guarded[len + 1u] == 0xa5);
    }

    memset(guarded, 0xa5, sizeof(guarded));
    CHECK(hkdf_sha256_expand(long_prk, sizeof(long_prk), info,
                             sizeof(info), guarded + 1, 32) == SHA_OK);
    CHECK(guarded[0] == 0xa5 && guarded[33] == 0xa5);
    CHECK(hkdf_sha256_expand(prk, sizeof(prk), NULL, 0, NULL, 0) == SHA_OK);
    return 1;
}

static int test_reject_oversized_output_without_writes(void)
{
    uint8_t prk[HKDF_SHA256_HASH_LEN] = {0};
    uint8_t guarded[HKDF_SHA256_MAX_OUTPUT_LEN + 3u];

    memset(guarded, 0x5a, sizeof(guarded));
    CHECK(hkdf_sha256_expand(prk, sizeof(prk), NULL, 0, guarded + 1,
                             HKDF_SHA256_MAX_OUTPUT_LEN + 1u) == SHA_ERR_ARG);
    for (size_t i = 0; i < sizeof(guarded); i++) {
        CHECK(guarded[i] == 0x5a);
    }
    return 1;
}

static int test_invalid_pointer_length_pairs(void)
{
    uint8_t salt[1] = {0};
    uint8_t ikm[1] = {0};
    uint8_t prk[HKDF_SHA256_HASH_LEN] = {0};
    uint8_t info[1] = {0};
    uint8_t output[2] = {0xa5, 0x5a};

    CHECK(hkdf_sha256_extract(salt, 1, ikm, 1, NULL) == SHA_ERR_ARG);
    CHECK(hkdf_sha256_extract(NULL, 1, ikm, 1, prk) == SHA_ERR_ARG);
    CHECK(hkdf_sha256_extract(salt, 1, NULL, 1, prk) == SHA_ERR_ARG);
    CHECK(hkdf_sha256_extract(NULL, 0, NULL, 0, prk) == SHA_OK);
    CHECK(hkdf_sha256_expand(NULL, sizeof(prk), NULL, 0,
                             output, 1) == SHA_ERR_ARG);
    CHECK(hkdf_sha256_expand(prk, sizeof(prk), NULL, 1,
                             output, 1) == SHA_ERR_ARG);
    CHECK(hkdf_sha256_expand(prk, sizeof(prk), info, 1,
                             NULL, 1) == SHA_ERR_ARG);
    CHECK(hkdf_sha256_expand(prk, sizeof(prk) - 1u, NULL, 0,
                             output, 1) == SHA_ERR_ARG);
    CHECK(output[0] == 0xa5 && output[1] == 0x5a);
    return 1;
}

static int test_hmac_error_propagation_and_cleanup(void)
{
    static const enum hkdf_host_hmac_operation operations[] = {
        HKDF_HOST_HMAC_INIT, HKDF_HOST_HMAC_UPDATE, HKDF_HOST_HMAC_FINAL
    };
    uint8_t salt[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t ikm[8] = {8, 7, 6, 5, 4, 3, 2, 1};
    uint8_t info[4] = {0x56, 0x4f, 0x53, 0x01};
    uint8_t prk[HKDF_SHA256_HASH_LEN];
    uint8_t output[64];

    for (size_t i = 0; i < sizeof(operations) / sizeof(operations[0]); i++) {
        memset(prk, 0xa5, sizeof(prk));
        hkdf_host_hmac_reset();
        hkdf_host_hmac_fail_next(operations[i], SHA_ERR_TIMEOUT);
        CHECK(hkdf_sha256_extract(salt, sizeof(salt), ikm, sizeof(ikm),
                                  prk) == SHA_ERR_TIMEOUT);
        CHECK(is_zero(prk, sizeof(prk)));

        memset(output, 0xa5, sizeof(output));
        hkdf_host_hmac_reset();
        hkdf_host_hmac_fail_next(operations[i], SHA_ERR_TIMEOUT);
        CHECK(hkdf_sha256_expand(prk, sizeof(prk), info, sizeof(info), output,
                                 sizeof(output)) == SHA_ERR_TIMEOUT);
        CHECK(is_zero(output, sizeof(output)));
    }

    memset(output, 0xa5, sizeof(output));
    hkdf_host_hmac_reset();
    hkdf_host_hmac_fail_on(HKDF_HOST_HMAC_FINAL, 2, SHA_ERR_TIMEOUT);
    CHECK(hkdf_sha256_expand(prk, sizeof(prk), info, sizeof(info), output,
                             sizeof(output)) == SHA_ERR_TIMEOUT);
    CHECK(is_zero(output, sizeof(output)));
    hkdf_host_hmac_reset();
    return 1;
}

static int run_test(const char *name, int (*test)(void))
{
    int passed = test();

    printf("%s: %s\n", passed ? "PASS" : "FAIL", name);
    return passed;
}

int main(void)
{
    int passed = 1;

    passed &= run_test("software HMAC backend RFC 4231 case 1",
                       test_reference_hmac_rfc4231_case1);
    passed &= run_test("RFC 5869 SHA-256 test case 1",
                       test_rfc5869_case1);
    passed &= run_test("RFC 5869 SHA-256 test case 2",
                       test_rfc5869_case2);
    passed &= run_test("RFC 5869 SHA-256 test case 3 (empty salt/info)",
                       test_rfc5869_case3_empty_salt_and_info);
    passed &= run_test("output lengths, maximum, and canaries",
                       test_output_length_boundaries_and_canaries);
    passed &= run_test("reject output length 8161 without writes",
                       test_reject_oversized_output_without_writes);
    passed &= run_test("invalid pointer/length pairs",
                       test_invalid_pointer_length_pairs);
    passed &= run_test("HMAC error propagation and temporary cleanup",
                       test_hmac_error_propagation_and_cleanup);

    printf("%s: HKDF host tests\n", passed ? "ALL PASS" : "TEST FAILURE");
    return passed ? 0 : 1;
}
