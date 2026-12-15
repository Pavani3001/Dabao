/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * RFC 5869 HKDF-SHA256 built on the SDK's streaming HMAC-SHA256 API.
 */

#include "hardware/hkdf.h"

static void hkdf_secure_zero(void *ptr, uint32_t len)
{
    volatile uint8_t *bytes = (volatile uint8_t *)ptr;

    while (len > 0) {
        *bytes++ = 0;
        len--;
    }
}

int hkdf_sha256_extract(const uint8_t *salt, uint32_t salt_len,
                        const uint8_t *ikm, uint32_t ikm_len,
                        uint8_t prk[HKDF_SHA256_HASH_LEN])
{
    static const uint8_t default_salt[HKDF_SHA256_HASH_LEN] = {0};
    hmac_sha256_ctx_t ctx;
    const uint8_t *hmac_key = salt;
    uint32_t hmac_key_len = salt_len;
    int rc;

    if (prk == NULL || (salt_len > 0 && salt == NULL) ||
        (ikm_len > 0 && ikm == NULL)) {
        return SHA_ERR_ARG;
    }

    if (salt_len == 0) {
        hmac_key = default_salt;
        hmac_key_len = sizeof(default_salt);
    }

    rc = hmac_sha256_init(&ctx, hmac_key, hmac_key_len);
    if (rc != SHA_OK) {
        goto error;
    }

    if (ikm_len > 0) {
        rc = hmac_sha256_update(&ctx, ikm, ikm_len);
        if (rc != SHA_OK) {
            goto error;
        }
    }

    rc = hmac_sha256_final(&ctx, prk);
    if (rc != SHA_OK) {
        goto error;
    }

    hkdf_secure_zero(&ctx, sizeof(ctx));
    return SHA_OK;

error:
    hkdf_secure_zero(prk, HKDF_SHA256_HASH_LEN);
    hkdf_secure_zero(&ctx, sizeof(ctx));
    return rc;
}

int hkdf_sha256_expand(const uint8_t *prk, uint32_t prk_len,
                       const uint8_t *info, uint32_t info_len,
                       uint8_t *okm, uint32_t okm_len)
{
    hmac_sha256_ctx_t ctx;
    uint8_t block[HKDF_SHA256_HASH_LEN];
    uint32_t produced = 0;
    uint16_t block_number = 1;
    int rc = SHA_OK;

    if (prk == NULL || prk_len < HKDF_SHA256_HASH_LEN ||
        (info_len > 0 && info == NULL) ||
        okm_len > HKDF_SHA256_MAX_OUTPUT_LEN ||
        (okm_len > 0 && okm == NULL)) {
        return SHA_ERR_ARG;
    }

    if (okm_len == 0) {
        return SHA_OK;
    }

    hkdf_secure_zero(&ctx, sizeof(ctx));
    hkdf_secure_zero(block, sizeof(block));

    while (produced < okm_len) {
        uint8_t counter;
        uint32_t take;

        if (block_number > 255u) {
            rc = SHA_ERR_ARG;
            goto error;
        }
        counter = (uint8_t)block_number;

        rc = hmac_sha256_init(&ctx, prk, prk_len);
        if (rc != SHA_OK) {
            goto error;
        }

        if (block_number > 1u) {
            rc = hmac_sha256_update(&ctx, block, sizeof(block));
            if (rc != SHA_OK) {
                goto error;
            }
        }

        if (info_len > 0) {
            rc = hmac_sha256_update(&ctx, info, info_len);
            if (rc != SHA_OK) {
                goto error;
            }
        }

        rc = hmac_sha256_update(&ctx, &counter, sizeof(counter));
        if (rc != SHA_OK) {
            goto error;
        }

        rc = hmac_sha256_final(&ctx, block);
        if (rc != SHA_OK) {
            goto error;
        }

        take = okm_len - produced;
        if (take > sizeof(block)) {
            take = sizeof(block);
        }
        for (uint32_t i = 0; i < take; i++) {
            okm[produced + i] = block[i];
        }
        produced += take;
        block_number++;
    }

    hkdf_secure_zero(&ctx, sizeof(ctx));
    hkdf_secure_zero(block, sizeof(block));
    return SHA_OK;

error:
    hkdf_secure_zero(&ctx, sizeof(ctx));
    hkdf_secure_zero(block, sizeof(block));
    hkdf_secure_zero(okm, okm_len);
    return rc;
}
