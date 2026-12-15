/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * RAM-only VaultOS key derivation, verifier checking, and lock lifecycle.
 */

#include "vault_keys.h"

#include "hardware/hkdf.h"

typedef struct {
    uint8_t encryption_key[VAULT_KEYS_KEY_SIZE];
    uint8_t authentication_key[VAULT_KEYS_KEY_SIZE];
    uint8_t verification_key[VAULT_KEYS_KEY_SIZE];
} vault_key_material_t;

typedef struct {
    vault_key_material_t keys;
    bool unlocked;
} vault_key_context_t;

static vault_key_context_t s_vault_key_context;

static const uint8_t s_aes_info[] = "VaultOS-v1-AES-256";
static const uint8_t s_hmac_info[] = "VaultOS-v1-HMAC-SHA256";
static const uint8_t s_verification_info[] = "VaultOS-v1-KEY-CHECK";
static const uint8_t s_verification_message[] = "VaultOS-v1-VERIFIER-CHECK";

static void vault_secure_zero(void *ptr, uint32_t len)
{
    volatile uint8_t *bytes = (volatile uint8_t *)ptr;

    while (len > 0) {
        *bytes++ = 0;
        len--;
    }
}

static int derive_key_material(const uint8_t *master_secret,
                               const uint8_t *salt,
                               vault_key_material_t *keys)
{
    uint8_t prk[HKDF_SHA256_HASH_LEN];
    int rc;

    vault_secure_zero(prk, sizeof(prk));
    vault_secure_zero(keys, sizeof(*keys));

    rc = hkdf_sha256_extract(salt, VAULT_KEYS_SALT_SIZE,
                             master_secret, VAULT_KEYS_MASTER_SECRET_SIZE,
                             prk);
    if (rc != SHA_OK) {
        goto error;
    }

    rc = hkdf_sha256_expand(prk, sizeof(prk),
                            s_aes_info, sizeof(s_aes_info) - 1u,
                            keys->encryption_key,
                            sizeof(keys->encryption_key));
    if (rc != SHA_OK) {
        goto error;
    }

    rc = hkdf_sha256_expand(prk, sizeof(prk),
                            s_hmac_info, sizeof(s_hmac_info) - 1u,
                            keys->authentication_key,
                            sizeof(keys->authentication_key));
    if (rc != SHA_OK) {
        goto error;
    }

    rc = hkdf_sha256_expand(prk, sizeof(prk),
                            s_verification_info,
                            sizeof(s_verification_info) - 1u,
                            keys->verification_key,
                            sizeof(keys->verification_key));
    if (rc != SHA_OK) {
        goto error;
    }

    vault_secure_zero(prk, sizeof(prk));
    return SHA_OK;

error:
    vault_secure_zero(prk, sizeof(prk));
    vault_secure_zero(keys, sizeof(*keys));
    return rc;
}

static bool verifier_matches(const uint8_t *actual, const uint8_t *expected)
{
    volatile uint8_t difference = 0;

    for (uint32_t i = 0; i < VAULT_KEYS_VERIFIER_SIZE; i++) {
        difference |= (uint8_t)(actual[i] ^ expected[i]);
    }
    return difference == 0;
}

static int key_access(const uint8_t **key_out, uint32_t *key_len,
                      const uint8_t *key)
{
    if (key_out != NULL) {
        *key_out = NULL;
    }
    if (key_len != NULL) {
        *key_len = 0;
    }
    if (key_out == NULL || key_len == NULL) {
        return SHA_ERR_ARG;
    }
    if (!s_vault_key_context.unlocked) {
        return SHA_ERR_STATE;
    }

    *key_out = key;
    *key_len = VAULT_KEYS_KEY_SIZE;
    return SHA_OK;
}

int vault_keys_create_verifier(const uint8_t *master_secret,
                               uint32_t master_secret_len,
                               const uint8_t *salt,
                               uint32_t salt_len,
                               uint8_t *verifier,
                               uint32_t verifier_len)
{
    vault_key_material_t keys;
    int rc;

    if (master_secret == NULL || salt == NULL || verifier == NULL ||
        master_secret_len != VAULT_KEYS_MASTER_SECRET_SIZE ||
        salt_len != VAULT_KEYS_SALT_SIZE ||
        verifier_len != VAULT_KEYS_VERIFIER_SIZE) {
        return SHA_ERR_ARG;
    }

    vault_secure_zero(verifier, verifier_len);
    vault_secure_zero(&keys, sizeof(keys));

    rc = derive_key_material(master_secret, salt, &keys);
    if (rc != SHA_OK) {
        goto cleanup;
    }

    rc = hmac_sha256(keys.verification_key,
                     sizeof(keys.verification_key),
                     s_verification_message,
                     sizeof(s_verification_message) - 1u,
                     verifier);
    if (rc != SHA_OK) {
        vault_secure_zero(verifier, verifier_len);
    }

cleanup:
    vault_secure_zero(&keys, sizeof(keys));
    return rc;
}

int vault_keys_unlock(const uint8_t *master_secret,
                      uint32_t master_secret_len,
                      const uint8_t *salt,
                      uint32_t salt_len,
                      const uint8_t *expected_verifier,
                      uint32_t expected_verifier_len)
{
    vault_key_material_t candidate;
    uint8_t actual_verifier[VAULT_KEYS_VERIFIER_SIZE];
    int rc;

    vault_keys_lock();
    vault_secure_zero(&candidate, sizeof(candidate));
    vault_secure_zero(actual_verifier, sizeof(actual_verifier));

    if (master_secret == NULL || salt == NULL || expected_verifier == NULL ||
        master_secret_len != VAULT_KEYS_MASTER_SECRET_SIZE ||
        salt_len != VAULT_KEYS_SALT_SIZE ||
        expected_verifier_len != VAULT_KEYS_VERIFIER_SIZE) {
        rc = SHA_ERR_ARG;
        goto cleanup;
    }

    rc = derive_key_material(master_secret, salt, &candidate);
    if (rc != SHA_OK) {
        goto cleanup;
    }

    rc = hmac_sha256(candidate.verification_key,
                     sizeof(candidate.verification_key),
                     s_verification_message,
                     sizeof(s_verification_message) - 1u,
                     actual_verifier);
    if (rc != SHA_OK) {
        goto cleanup;
    }

    if (!verifier_matches(actual_verifier, expected_verifier)) {
        rc = VAULT_KEYS_ERR_VERIFY;
        goto cleanup;
    }

    s_vault_key_context.keys = candidate;
    s_vault_key_context.unlocked = true;
    rc = SHA_OK;

cleanup:
    vault_secure_zero(&candidate, sizeof(candidate));
    vault_secure_zero(actual_verifier, sizeof(actual_verifier));
    if (rc != SHA_OK) {
        vault_keys_lock();
    }
    return rc;
}

void vault_keys_lock(void)
{
    vault_secure_zero(&s_vault_key_context, sizeof(s_vault_key_context));
}

bool vault_keys_is_unlocked(void)
{
    return s_vault_key_context.unlocked;
}

int vault_keys_get_encryption_key(const uint8_t **key, uint32_t *key_len)
{
    return key_access(key, key_len,
                      s_vault_key_context.keys.encryption_key);
}

int vault_keys_get_authentication_key(const uint8_t **key, uint32_t *key_len)
{
    return key_access(key, key_len,
                      s_vault_key_context.keys.authentication_key);
}

static const uint8_t s_bind_info[] = "VaultOS-v1-META-BIND";

static int compute_binding(const uint8_t *context, uint32_t context_len,
                           uint8_t *tag)
{
    uint8_t kbind[VAULT_KEYS_KEY_SIZE];
    int rc;

    if (!s_vault_key_context.unlocked) {
        return SHA_ERR_STATE;
    }
    rc = hmac_sha256(s_vault_key_context.keys.authentication_key,
                     VAULT_KEYS_KEY_SIZE, s_bind_info,
                     sizeof(s_bind_info) - 1u, kbind);
    if (rc == SHA_OK) {
        rc = hmac_sha256(kbind, sizeof(kbind), context, context_len, tag);
    }
    vault_secure_zero(kbind, sizeof(kbind));
    return rc;
}

int vault_keys_create_binding(const uint8_t *context, uint32_t context_len,
                              uint8_t *tag, uint32_t tag_len)
{
    int rc;

    if (tag != NULL && tag_len > 0) {
        vault_secure_zero(tag, tag_len);
    }
    if (context == NULL || context_len == 0 || tag == NULL ||
        tag_len != VAULT_KEYS_BINDING_TAG_SIZE) {
        return SHA_ERR_ARG;
    }
    rc = compute_binding(context, context_len, tag);
    if (rc != SHA_OK) {
        vault_secure_zero(tag, tag_len);
    }
    return rc;
}

int vault_keys_verify_binding(const uint8_t *context, uint32_t context_len,
                              const uint8_t *tag, uint32_t tag_len)
{
    uint8_t actual[VAULT_KEYS_BINDING_TAG_SIZE];
    volatile uint8_t difference = 0;
    int rc;

    if (context == NULL || context_len == 0 || tag == NULL ||
        tag_len != VAULT_KEYS_BINDING_TAG_SIZE) {
        return SHA_ERR_ARG;
    }
    rc = compute_binding(context, context_len, actual);
    if (rc == SHA_OK) {
        for (uint32_t i = 0; i < sizeof(actual); i++) {
            difference |= (uint8_t)(actual[i] ^ tag[i]);
        }
        rc = difference == 0 ? SHA_OK : VAULT_KEYS_ERR_VERIFY;
    }
    vault_secure_zero(actual, sizeof(actual));
    return rc;
}