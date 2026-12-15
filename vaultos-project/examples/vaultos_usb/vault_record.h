/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS authenticated encrypted record engine (AES-256-CTR +
 * HMAC-SHA256, encrypt-then-MAC).
 *
 * Serialized record, version 1. All integers are big-endian.
 *
 *   offset  size  field
 *   0       1     version            (must be 0x01)
 *   1       12    nonce              (fresh TRNG output per record)
 *   13      4     plaintext_len
 *   17      4     ciphertext_len     (must equal plaintext_len)
 *   21      n     ciphertext         (n = ciphertext_len, may be 0)
 *   21+n    32    tag                HMAC-SHA256(auth_key, bytes[0 .. 21+n))
 *
 * The tag covers the version, nonce, both lengths and the ciphertext.
 *
 * AES-CTR counter block (16 bytes) = nonce[12] || counter[4, big-endian],
 * counter starting at 0 for the first block. The SDK AES driver increments
 * only that last 32-bit word and wraps it without carry, so a record is
 * limited to VAULT_RECORD_MAX_PLAINTEXT bytes (4096 blocks), far below the
 * 2^32 blocks at which the counter would wrap.
 *
 * Empty plaintext (length 0) IS supported. The record then holds only the
 * header and tag; the AES engine is not used, but the tag still binds the
 * header.
 *
 * Callers must have called trng_init() once before encrypting.
 */
#ifndef VAULTOS_VAULT_RECORD_H
#define VAULTOS_VAULT_RECORD_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#define VAULT_RECORD_VERSION_1        0x01u
#define VAULT_RECORD_NONCE_SIZE       12u
#define VAULT_RECORD_TAG_SIZE         32u
#define VAULT_RECORD_HEADER_SIZE      21u
#define VAULT_RECORD_OVERHEAD         (VAULT_RECORD_HEADER_SIZE + VAULT_RECORD_TAG_SIZE)
#define VAULT_RECORD_MAX_PLAINTEXT    65536u
#define VAULT_RECORD_MAX_RECORD       (VAULT_RECORD_MAX_PLAINTEXT + VAULT_RECORD_OVERHEAD)

#define VAULT_RECORD_OK               0
#define VAULT_RECORD_ERR_ARG          (-1)  /* NULL, overlap, oversized length */
#define VAULT_RECORD_ERR_LOCKED       (-2)  /* vault is locked */
#define VAULT_RECORD_ERR_BUFFER       (-3)  /* output buffer too small */
#define VAULT_RECORD_ERR_RANDOM       (-4)  /* TRNG failure */
#define VAULT_RECORD_ERR_CRYPTO       (-5)  /* AES, HMAC or key access failure */
#define VAULT_RECORD_ERR_AUTH         (-6)  /* tag mismatch */
#define VAULT_RECORD_ERR_FORMAT       (-7)  /* truncated, oversized or inconsistent */
#define VAULT_RECORD_ERR_VERSION      (-8)  /* unknown format version */

/* Serialized size for a plaintext length. ERR_ARG if above the maximum. */
int vault_record_size(uint32_t plaintext_len, uint32_t *record_len);

/*
 * Check structure only (version, lengths, exact total size). Does not check
 * the tag, needs no keys. On success stores the claimed plaintext length;
 * that value is unauthenticated until vault_record_decrypt succeeds.
 */
int vault_record_validate(const uint8_t *record, uint32_t record_len,
                          uint32_t *plaintext_len);

/*
 * Encrypt into a caller buffer. Requires an unlocked vault. plaintext may be
 * NULL only when plaintext_len is 0. Buffers must not overlap. On any
 * failure the record buffer region is zeroed and *record_len is 0.
 */
int vault_record_encrypt(const uint8_t *plaintext, uint32_t plaintext_len,
                         uint8_t *record, uint32_t record_capacity,
                         uint32_t *record_len);

/*
 * Authenticate, then decrypt. Requires an unlocked vault. Plaintext is only
 * written after the tag verifies. On any failure plaintext_capacity bytes of
 * plaintext are zeroed and *plaintext_len is 0. plaintext may be NULL only
 * when plaintext_capacity is 0 (then only an empty record can succeed).
 * Buffers must not overlap.
 */
int vault_record_decrypt(const uint8_t *record, uint32_t record_len,
                         uint8_t *plaintext, uint32_t plaintext_capacity,
                         uint32_t *plaintext_len);

#ifdef __cplusplus
}
#endif
#endif
