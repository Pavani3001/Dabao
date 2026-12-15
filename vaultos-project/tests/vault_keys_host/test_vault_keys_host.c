#include "vault_keys.h"
#include "hmac_sha256_reference.h"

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

static uint8_t test_master[VAULT_KEYS_MASTER_SECRET_SIZE];
static uint8_t test_salt[VAULT_KEYS_SALT_SIZE];
static uint8_t test_verifier[VAULT_KEYS_VERIFIER_SIZE];

static int is_zero(const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (data[i] != 0) {
            return 0;
        }
    }
    return 1;
}

static void initialize_test_material(void)
{
    for (uint32_t i = 0; i < sizeof(test_master); i++) {
        test_master[i] = (uint8_t)(0x31u + i);
        test_salt[i] = (uint8_t)(0xA7u - i);
    }
    memset(test_verifier, 0, sizeof(test_verifier));
    vault_keys_lock();
    hkdf_host_hmac_reset();
}

static int create_test_verifier(void)
{
    return vault_keys_create_verifier(test_master, sizeof(test_master),
                                      test_salt, sizeof(test_salt),
                                      test_verifier, sizeof(test_verifier));
}

static int test_verifier_creation(void)
{
    initialize_test_material();

    CHECK(create_test_verifier() == SHA_OK);
    CHECK(!is_zero(test_verifier, sizeof(test_verifier)));
    CHECK(!vault_keys_is_unlocked());
    return 1;
}

static int test_correct_unlock_and_gated_access(void)
{
    const uint8_t *encryption_key = NULL;
    const uint8_t *authentication_key = NULL;
    uint32_t encryption_key_len = 0;
    uint32_t authentication_key_len = 0;

    initialize_test_material();
    CHECK(vault_keys_get_encryption_key(&encryption_key,
                                        &encryption_key_len) == SHA_ERR_STATE);
    CHECK(encryption_key == NULL && encryption_key_len == 0);
    CHECK(create_test_verifier() == SHA_OK);
    CHECK(!vault_keys_is_unlocked());

    CHECK(vault_keys_unlock(test_master, sizeof(test_master),
                            test_salt, sizeof(test_salt),
                            test_verifier, sizeof(test_verifier)) == SHA_OK);
    CHECK(vault_keys_is_unlocked());
    CHECK(vault_keys_get_encryption_key(&encryption_key,
                                        &encryption_key_len) == SHA_OK);
    CHECK(vault_keys_get_authentication_key(&authentication_key,
                                            &authentication_key_len) ==
          SHA_OK);
    CHECK(encryption_key != NULL && authentication_key != NULL);
    CHECK(encryption_key_len == VAULT_KEYS_KEY_SIZE);
    CHECK(authentication_key_len == VAULT_KEYS_KEY_SIZE);
    CHECK(memcmp(encryption_key, authentication_key,
                 VAULT_KEYS_KEY_SIZE) != 0);
    return 1;
}

static int test_wrong_master_rejected(void)
{
    uint8_t wrong_master[VAULT_KEYS_MASTER_SECRET_SIZE];

    initialize_test_material();
    CHECK(create_test_verifier() == SHA_OK);
    memcpy(wrong_master, test_master, sizeof(wrong_master));
    wrong_master[0] ^= 0x80u;

    CHECK(vault_keys_unlock(wrong_master, sizeof(wrong_master),
                            test_salt, sizeof(test_salt),
                            test_verifier, sizeof(test_verifier)) ==
          VAULT_KEYS_ERR_VERIFY);
    CHECK(!vault_keys_is_unlocked());
    return 1;
}

static int test_modified_salt_and_verifier_rejected(void)
{
    uint8_t modified_salt[VAULT_KEYS_SALT_SIZE];
    uint8_t modified_verifier[VAULT_KEYS_VERIFIER_SIZE];

    initialize_test_material();
    CHECK(create_test_verifier() == SHA_OK);
    memcpy(modified_salt, test_salt, sizeof(modified_salt));
    modified_salt[sizeof(modified_salt) - 1u] ^= 0x01u;

    CHECK(vault_keys_unlock(test_master, sizeof(test_master),
                            modified_salt, sizeof(modified_salt),
                            test_verifier, sizeof(test_verifier)) ==
          VAULT_KEYS_ERR_VERIFY);
    CHECK(!vault_keys_is_unlocked());

    memcpy(modified_verifier, test_verifier, sizeof(modified_verifier));
    modified_verifier[0] ^= 0x01u;
    CHECK(vault_keys_unlock(test_master, sizeof(test_master),
                            test_salt, sizeof(test_salt),
                            modified_verifier, sizeof(modified_verifier)) ==
          VAULT_KEYS_ERR_VERIFY);
    CHECK(!vault_keys_is_unlocked());

    memcpy(modified_verifier, test_verifier, sizeof(modified_verifier));
    modified_verifier[sizeof(modified_verifier) - 1u] ^= 0x01u;
    CHECK(vault_keys_unlock(test_master, sizeof(test_master),
                            test_salt, sizeof(test_salt),
                            modified_verifier, sizeof(modified_verifier)) ==
          VAULT_KEYS_ERR_VERIFY);
    CHECK(!vault_keys_is_unlocked());
    return 1;
}

static int test_invalid_arguments(void)
{
    const uint8_t *key = test_master;
    uint32_t key_len = 123;

    initialize_test_material();
    CHECK(vault_keys_create_verifier(NULL, sizeof(test_master),
                                     test_salt, sizeof(test_salt),
                                     test_verifier, sizeof(test_verifier)) ==
          SHA_ERR_ARG);
    CHECK(vault_keys_create_verifier(test_master,
                                     sizeof(test_master) - 1u,
                                     test_salt, sizeof(test_salt),
                                     test_verifier, sizeof(test_verifier)) ==
          SHA_ERR_ARG);
    CHECK(vault_keys_create_verifier(test_master, sizeof(test_master),
                                     NULL, sizeof(test_salt),
                                     test_verifier, sizeof(test_verifier)) ==
          SHA_ERR_ARG);
    CHECK(vault_keys_create_verifier(test_master, sizeof(test_master),
                                     test_salt, sizeof(test_salt) - 1u,
                                     test_verifier, sizeof(test_verifier)) ==
          SHA_ERR_ARG);
    CHECK(vault_keys_create_verifier(test_master, sizeof(test_master),
                                     test_salt, sizeof(test_salt),
                                     NULL, sizeof(test_verifier)) ==
          SHA_ERR_ARG);
    CHECK(vault_keys_create_verifier(test_master, sizeof(test_master),
                                     test_salt, sizeof(test_salt),
                                     test_verifier,
                                     sizeof(test_verifier) - 1u) ==
          SHA_ERR_ARG);

    CHECK(create_test_verifier() == SHA_OK);
    CHECK(vault_keys_unlock(NULL, sizeof(test_master),
                            test_salt, sizeof(test_salt),
                            test_verifier, sizeof(test_verifier)) ==
          SHA_ERR_ARG);
    CHECK(!vault_keys_is_unlocked());
    CHECK(vault_keys_unlock(test_master, sizeof(test_master),
                            test_salt, sizeof(test_salt),
                            NULL, sizeof(test_verifier)) == SHA_ERR_ARG);
    CHECK(!vault_keys_is_unlocked());
    CHECK(vault_keys_unlock(test_master, sizeof(test_master) - 1u,
                            test_salt, sizeof(test_salt),
                            test_verifier, sizeof(test_verifier)) ==
          SHA_ERR_ARG);
    CHECK(!vault_keys_is_unlocked());
    CHECK(vault_keys_unlock(test_master, sizeof(test_master),
                            test_salt, sizeof(test_salt) - 1u,
                            test_verifier, sizeof(test_verifier)) ==
          SHA_ERR_ARG);
    CHECK(!vault_keys_is_unlocked());
    CHECK(vault_keys_unlock(test_master, sizeof(test_master),
                            test_salt, sizeof(test_salt),
                            test_verifier, sizeof(test_verifier) - 1u) ==
          SHA_ERR_ARG);
    CHECK(!vault_keys_is_unlocked());

    CHECK(vault_keys_get_encryption_key(NULL, &key_len) == SHA_ERR_ARG);
    CHECK(vault_keys_get_encryption_key(&key, NULL) == SHA_ERR_ARG);
    CHECK(key == NULL && key_len == 0);
    CHECK(vault_keys_get_authentication_key(NULL, &key_len) == SHA_ERR_ARG);
    return 1;
}

static int test_repeated_lock_unlock_and_key_clearing(void)
{
    const uint8_t *encryption_key = NULL;
    uint32_t encryption_key_len = 0;

    initialize_test_material();
    CHECK(create_test_verifier() == SHA_OK);
    CHECK(vault_keys_unlock(test_master, sizeof(test_master),
                            test_salt, sizeof(test_salt),
                            test_verifier, sizeof(test_verifier)) == SHA_OK);
    CHECK(vault_keys_get_encryption_key(&encryption_key,
                                        &encryption_key_len) == SHA_OK);
    CHECK(encryption_key_len == VAULT_KEYS_KEY_SIZE);
    CHECK(!is_zero(encryption_key, encryption_key_len));

    vault_keys_lock();
    CHECK(!vault_keys_is_unlocked());
    CHECK(is_zero(encryption_key, VAULT_KEYS_KEY_SIZE));
    vault_keys_lock();
    CHECK(!vault_keys_is_unlocked());
    CHECK(vault_keys_get_encryption_key(&encryption_key,
                                        &encryption_key_len) ==
          SHA_ERR_STATE);
    CHECK(encryption_key == NULL && encryption_key_len == 0);

    CHECK(vault_keys_unlock(test_master, sizeof(test_master),
                            test_salt, sizeof(test_salt),
                            test_verifier, sizeof(test_verifier)) == SHA_OK);
    CHECK(vault_keys_is_unlocked());
    vault_keys_lock();
    CHECK(vault_keys_unlock(test_master, sizeof(test_master),
                            test_salt, sizeof(test_salt),
                            test_verifier, sizeof(test_verifier)) == SHA_OK);
    CHECK(vault_keys_is_unlocked());
    vault_keys_lock();
    return 1;
}

static int test_hkdf_and_hmac_errors_fail_closed(void)
{
    initialize_test_material();
    memset(test_verifier, 0xA5, sizeof(test_verifier));
    hkdf_host_hmac_fail_next(HKDF_HOST_HMAC_UPDATE, SHA_ERR_TIMEOUT);
    CHECK(vault_keys_create_verifier(test_master, sizeof(test_master),
                                     test_salt, sizeof(test_salt),
                                     test_verifier, sizeof(test_verifier)) ==
          SHA_ERR_TIMEOUT);
    CHECK(is_zero(test_verifier, sizeof(test_verifier)));
    CHECK(!vault_keys_is_unlocked());

    hkdf_host_hmac_reset();
    CHECK(create_test_verifier() == SHA_OK);

    hkdf_host_hmac_reset();
    hkdf_host_hmac_fail_on(HKDF_HOST_HMAC_INIT, 2, SHA_ERR_TIMEOUT);
    CHECK(vault_keys_unlock(test_master, sizeof(test_master),
                            test_salt, sizeof(test_salt),
                            test_verifier, sizeof(test_verifier)) ==
          SHA_ERR_TIMEOUT);
    CHECK(!vault_keys_is_unlocked());

    hkdf_host_hmac_reset();
    hkdf_host_hmac_fail_on(HKDF_HOST_HMAC_FINAL, 5, SHA_ERR_TIMEOUT);
    CHECK(vault_keys_unlock(test_master, sizeof(test_master),
                            test_salt, sizeof(test_salt),
                            test_verifier, sizeof(test_verifier)) ==
          SHA_ERR_TIMEOUT);
    CHECK(!vault_keys_is_unlocked());
    return 1;
}

static int run_test(const char *name, int (*test)(void))
{
    if (!test()) {
        fprintf(stderr, "FAIL: %s\n", name);
        return 0;
    }
    printf("PASS: %s\n", name);
    return 1;
}

int main(void)
{
    int passed = 0;

    passed += run_test("verifier creation", test_verifier_creation);
    passed += run_test("correct unlock and gated access",
                       test_correct_unlock_and_gated_access);
    passed += run_test("wrong master rejected", test_wrong_master_rejected);
    passed += run_test("modified salt and verifier rejected",
                       test_modified_salt_and_verifier_rejected);
    passed += run_test("invalid arguments", test_invalid_arguments);
    passed += run_test("repeated lock/unlock and key clearing",
                       test_repeated_lock_unlock_and_key_clearing);
    passed += run_test("HKDF/HMAC errors fail closed",
                       test_hkdf_and_hmac_errors_fail_closed);

    printf("%d/7 tests passed\n", passed);
    vault_keys_lock();
    return passed == 7 ? 0 : 1;
}
