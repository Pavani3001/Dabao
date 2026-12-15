/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS authenticated encrypted record engine. See vault_record.h for the
 * serialized format.
 */
#include "vault_record.h"
#include "vault_keys.h"
#include "hardware/aes.h"
#include "hardware/sha.h"
#include "hardware/trng.h"
#include <stddef.h>
#include <stdbool.h>

#define AES_BLOCK 16u
#define OFF_VERSION 0u
#define OFF_NONCE   1u
#define OFF_PT_LEN  13u
#define OFF_CT_LEN  17u
#define OFF_CT      21u

/* Counter wrap protection: the driver wraps the last 32-bit word without
 * carry, so the block count must stay below 2^32. */
_Static_assert((VAULT_RECORD_MAX_PLAINTEXT / AES_BLOCK) + 1u < 0xFFFFFFFFu,
               "record too large for 32-bit CTR counter");
_Static_assert(VAULT_RECORD_NONCE_SIZE + 4u == AES_BLOCK,
               "nonce plus counter must fill one AES block");

static void secure_zero(void *ptr, uint32_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len > 0) {
        *p++ = 0;
        len--;
    }
}

static void store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static bool ranges_overlap(const void *a, uint32_t alen,
                           const void *b, uint32_t blen)
{
    uintptr_t a0 = (uintptr_t)a, b0 = (uintptr_t)b;
    if (alen == 0 || blen == 0) {
        return false;
    }
    return a0 < b0 + blen && b0 < a0 + alen;
}

/* Constant-time comparison of two tags. */
static bool tags_equal(const uint8_t *a, const uint8_t *b)
{
    volatile uint8_t diff = 0;
    for (uint32_t i = 0; i < VAULT_RECORD_TAG_SIZE; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

/* Fetch a key pointer; the caller must use it immediately and not keep it. */
static int fetch_key(int (*getter)(const uint8_t **, uint32_t *),
                     const uint8_t **key)
{
    uint32_t len = 0;
    int rc;
    *key = NULL;
    rc = getter(key, &len);
    if (rc == SHA_ERR_STATE) {
        *key = NULL;
        return VAULT_RECORD_ERR_LOCKED;
    }
    if (rc != 0 || *key == NULL || len != VAULT_KEYS_KEY_SIZE) {
        *key = NULL;
        return VAULT_RECORD_ERR_CRYPTO;
    }
    return VAULT_RECORD_OK;
}

int vault_record_size(uint32_t plaintext_len, uint32_t *record_len)
{
    if (record_len == NULL) {
        return VAULT_RECORD_ERR_ARG;
    }
    *record_len = 0;
    if (plaintext_len > VAULT_RECORD_MAX_PLAINTEXT) {
        return VAULT_RECORD_ERR_ARG;
    }
    *record_len = plaintext_len + VAULT_RECORD_OVERHEAD;
    return VAULT_RECORD_OK;
}

int vault_record_validate(const uint8_t *record, uint32_t record_len,
                          uint32_t *plaintext_len)
{
    uint32_t pt_len, ct_len;
    if (plaintext_len != NULL) {
        *plaintext_len = 0;
    }
    if (record == NULL || plaintext_len == NULL) {
        return VAULT_RECORD_ERR_ARG;
    }
    if (record_len < 1u) {
        return VAULT_RECORD_ERR_FORMAT;
    }
    if (record[OFF_VERSION] != VAULT_RECORD_VERSION_1) {
        return VAULT_RECORD_ERR_VERSION;
    }
    if (record_len < VAULT_RECORD_OVERHEAD ||
        record_len > VAULT_RECORD_MAX_RECORD) {
        return VAULT_RECORD_ERR_FORMAT;
    }
    pt_len = load_be32(record + OFF_PT_LEN);
    ct_len = load_be32(record + OFF_CT_LEN);
    if (pt_len > VAULT_RECORD_MAX_PLAINTEXT || ct_len != pt_len ||
        record_len != VAULT_RECORD_OVERHEAD + ct_len) {
        return VAULT_RECORD_ERR_FORMAT;
    }
    *plaintext_len = pt_len;
    return VAULT_RECORD_OK;
}

/* HMAC-SHA256 over record[0 .. OFF_CT + ct_len), using the auth key. */
static int compute_tag(const uint8_t *record, uint32_t ct_len, uint8_t *tag)
{
    hmac_sha256_ctx_t ctx;
    const uint8_t *key;
    int rc;

    secure_zero(&ctx, sizeof(ctx));
    rc = fetch_key(vault_keys_get_authentication_key, &key);
    if (rc != VAULT_RECORD_OK) {
        return rc;
    }
    rc = VAULT_RECORD_ERR_CRYPTO;
    if (hmac_sha256_init(&ctx, key, VAULT_KEYS_KEY_SIZE) != SHA_OK) {
        goto done;
    }
    key = NULL;
    if (hmac_sha256_update(&ctx, record, OFF_CT) != SHA_OK) {
        goto done;
    }
    if (ct_len > 0 &&
        hmac_sha256_update(&ctx, record + OFF_CT, ct_len) != SHA_OK) {
        goto done;
    }
    if (hmac_sha256_final(&ctx, tag) != SHA_OK) {
        goto done;
    }
    rc = VAULT_RECORD_OK;
done:
    secure_zero(&ctx, sizeof(ctx));
    if (rc != VAULT_RECORD_OK) {
        secure_zero(tag, VAULT_RECORD_TAG_SIZE);
    }
    return rc;
}

/*
 * AES-256-CTR keystream XOR. CTR encryption and decryption are the same
 * operation, so the driver's forward-cipher entry point is used for both.
 * The driver only accepts whole 16-byte blocks, so a partial final block is
 * zero-padded in a temporary, processed, and truncated; only the needed
 * bytes are copied out. in and out must not overlap.
 */
static int ctr_apply(const uint8_t *nonce, const uint8_t *in, uint8_t *out,
                     uint32_t len)
{
    uint8_t iv[AES_BLOCK];
    uint8_t block[AES_BLOCK];
    uint8_t zero_key[AES_KEY_256];
    const uint8_t *key;
    uint32_t full = len & ~(AES_BLOCK - 1u);
    uint32_t tail = len - full;
    int rc;

    if (len == 0) {
        return VAULT_RECORD_OK;
    }
    secure_zero(zero_key, sizeof(zero_key));
    rc = fetch_key(vault_keys_get_encryption_key, &key);
    if (rc != VAULT_RECORD_OK) {
        return rc;
    }
    for (uint32_t i = 0; i < VAULT_RECORD_NONCE_SIZE; i++) {
        iv[i] = nonce[i];
    }
    store_be32(iv + VAULT_RECORD_NONCE_SIZE, 0u);

    rc = VAULT_RECORD_ERR_CRYPTO;
    if (aes_set_key(key, AES_KEY_256) != 0) {
        goto done;
    }
    key = NULL;
    if (aes_set_iv(iv) != 0) {
        goto done;
    }
    if (full > 0 &&
        aes_encrypt_mode(AES_MODE_CTR, in, out, full) != 0) {
        goto done;
    }
    if (tail > 0) {
        uint8_t ks_out[AES_BLOCK];
        for (uint32_t i = 0; i < AES_BLOCK; i++) {
            block[i] = (i < tail) ? in[full + i] : 0u;
        }
        /* The driver continues the counter from the previous call. */
        if (aes_encrypt_mode(AES_MODE_CTR, block, ks_out, AES_BLOCK) != 0) {
            secure_zero(ks_out, sizeof(ks_out));
            goto done;
        }
        for (uint32_t i = 0; i < tail; i++) {
            out[full + i] = ks_out[i];
        }
        secure_zero(ks_out, sizeof(ks_out));
    }
    rc = VAULT_RECORD_OK;
done:
    secure_zero(iv, sizeof(iv));
    secure_zero(block, sizeof(block));
    /* Best effort: overwrite the key and IV held by the AES engine. */
    (void)aes_set_key(zero_key, AES_KEY_256);
    secure_zero(zero_key, sizeof(zero_key));
    return rc;
}

int vault_record_encrypt(const uint8_t *plaintext, uint32_t plaintext_len,
                         uint8_t *record, uint32_t record_capacity,
                         uint32_t *record_len)
{
    uint32_t need = 0;
    uint32_t words[3];
    int rc;

    if (record_len != NULL) {
        *record_len = 0;
    }
    if (record_len == NULL || record == NULL ||
        (plaintext == NULL && plaintext_len != 0)) {
        return VAULT_RECORD_ERR_ARG;
    }
    if (vault_record_size(plaintext_len, &need) != VAULT_RECORD_OK) {
        return VAULT_RECORD_ERR_ARG;
    }
    if (record_capacity < need) {
        return VAULT_RECORD_ERR_BUFFER;
    }
    if (ranges_overlap(plaintext, plaintext_len, record, need)) {
        return VAULT_RECORD_ERR_ARG;
    }
    if (!vault_keys_is_unlocked()) {
        return VAULT_RECORD_ERR_LOCKED;
    }

    secure_zero(record, need);
    secure_zero(words, sizeof(words));

    /* Fresh nonce; no fallback if the TRNG fails. */
    if (trng_generate(words, 3) != 0) {
        rc = VAULT_RECORD_ERR_RANDOM;
        goto fail;
    }
    for (uint32_t i = 0; i < 3; i++) {
        store_be32(record + OFF_NONCE + 4u * i, words[i]);
    }
    secure_zero(words, sizeof(words));

    record[OFF_VERSION] = VAULT_RECORD_VERSION_1;
    store_be32(record + OFF_PT_LEN, plaintext_len);
    store_be32(record + OFF_CT_LEN, plaintext_len);

    rc = ctr_apply(record + OFF_NONCE, plaintext, record + OFF_CT,
                   plaintext_len);
    if (rc != VAULT_RECORD_OK) {
        goto fail;
    }
    rc = compute_tag(record, plaintext_len, record + OFF_CT + plaintext_len);
    if (rc != VAULT_RECORD_OK) {
        goto fail;
    }
    *record_len = need;
    return VAULT_RECORD_OK;
fail:
    secure_zero(words, sizeof(words));
    secure_zero(record, need);
    *record_len = 0;
    return rc;
}

int vault_record_decrypt(const uint8_t *record, uint32_t record_len,
                         uint8_t *plaintext, uint32_t plaintext_capacity,
                         uint32_t *plaintext_len)
{
    uint8_t expected[VAULT_RECORD_TAG_SIZE];
    uint32_t pt_len = 0;
    int rc;

    if (plaintext_len != NULL) {
        *plaintext_len = 0;
    }
    if (plaintext_len == NULL || record == NULL ||
        (plaintext == NULL && plaintext_capacity != 0)) {
        return VAULT_RECORD_ERR_ARG;
    }
    if (ranges_overlap(record, record_len, plaintext, plaintext_capacity)) {
        return VAULT_RECORD_ERR_ARG;
    }
    secure_zero(plaintext, plaintext_capacity);
    secure_zero(expected, sizeof(expected));

    if (!vault_keys_is_unlocked()) {
        return VAULT_RECORD_ERR_LOCKED;
    }
    rc = vault_record_validate(record, record_len, &pt_len);
    if (rc != VAULT_RECORD_OK) {
        goto fail;
    }
    if (plaintext_capacity < pt_len) {
        rc = VAULT_RECORD_ERR_BUFFER;
        goto fail;
    }
    /* Authenticate everything before any decryption. */
    rc = compute_tag(record, pt_len, expected);
    if (rc != VAULT_RECORD_OK) {
        goto fail;
    }
    if (!tags_equal(expected, record + OFF_CT + pt_len)) {
        rc = VAULT_RECORD_ERR_AUTH;
        goto fail;
    }
    rc = ctr_apply(record + OFF_NONCE, record + OFF_CT, plaintext, pt_len);
    if (rc != VAULT_RECORD_OK) {
        goto fail;
    }
    secure_zero(expected, sizeof(expected));
    *plaintext_len = pt_len;
    return VAULT_RECORD_OK;
fail:
    secure_zero(expected, sizeof(expected));
    secure_zero(plaintext, plaintext_capacity);
    *plaintext_len = 0;
    return rc;
}
