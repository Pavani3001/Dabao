/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * HKDF-SHA256 (RFC 5869), implemented using the SDK HMAC-SHA256 driver.
 */

#ifndef _HARDWARE_HKDF_H
#define _HARDWARE_HKDF_H

#include "hardware/sha.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HKDF_SHA256_HASH_LEN       SHA256_DIGEST_SIZE
#define HKDF_SHA256_MAX_OUTPUT_LEN (255u * HKDF_SHA256_HASH_LEN)

/*
 * RFC 5869 HKDF-Extract.
 *
 * A zero salt_len selects the RFC default salt (32 zero octets); salt may
 * then be NULL. ikm may be NULL only when ikm_len is zero. prk must point
 * to 32 writable octets and must not overlap salt or ikm.
 *
 * Returns SHA_OK or the first argument/HMAC error. On an HMAC failure, prk
 * is cleared best-effort.
 */
int hkdf_sha256_extract(const uint8_t *salt, uint32_t salt_len,
                        const uint8_t *ikm, uint32_t ikm_len,
                        uint8_t prk[HKDF_SHA256_HASH_LEN]);

/*
 * RFC 5869 HKDF-Expand for a PRK of at least 32 octets.
 *
 * info may be NULL only when info_len is zero. For okm_len == 0, okm may
 * be NULL and the function returns SHA_OK without making HMAC calls.
 * Otherwise okm must point to okm_len writable octets. okm must not
 * overlap prk or info. The maximum accepted output is 8160 octets.
 *
 * Returns SHA_OK or the first argument/HMAC error. On an HMAC failure,
 * temporary material and the requested output range are cleared
 * best-effort.
 */
int hkdf_sha256_expand(const uint8_t *prk, uint32_t prk_len,
                       const uint8_t *info, uint32_t info_len,
                       uint8_t *okm, uint32_t okm_len);

#ifdef __cplusplus
}
#endif

#endif
