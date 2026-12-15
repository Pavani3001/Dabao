#ifndef VAULTOS_VAULT_KEYS_H
#define VAULTOS_VAULT_KEYS_H

#include <stdbool.h>
#include <stdint.h>

#include "hardware/sha.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VAULT_KEYS_MASTER_SECRET_SIZE 32u
#define VAULT_KEYS_SALT_SIZE          32u
#define VAULT_KEYS_VERIFIER_SIZE      32u
#define VAULT_KEYS_KEY_SIZE           32u

#define VAULT_KEYS_ERR_VERIFY         (-4)

/*
 * Create the version-1 verifier for provisioning. This does not unlock the
 * vault or retain any derived keys. Inputs and verifier must be disjoint.
 * Lengths must exactly match the constants above.
 */
int vault_keys_create_verifier(const uint8_t *master_secret,
                               uint32_t master_secret_len,
                               const uint8_t *salt,
                               uint32_t salt_len,
                               uint8_t *verifier,
                               uint32_t verifier_len);

/*
 * Derive candidate keys and unlock only if the expected verifier matches.
 * Every call first locks/clears the current key context. A failed call leaves
 * the vault locked and never creates or replaces the expected verifier.
 */
int vault_keys_unlock(const uint8_t *master_secret,
                      uint32_t master_secret_len,
                      const uint8_t *salt,
                      uint32_t salt_len,
                      const uint8_t *expected_verifier,
                      uint32_t expected_verifier_len);

/* Clear the in-RAM key context. Safe to call repeatedly. */
void vault_keys_lock(void);

/* Report whether a successful unlock is currently active. */
bool vault_keys_is_unlocked(void);

/*
 * Return pointers to the private AES and HMAC keys only while unlocked.
 * The returned pointers remain valid only until vault_keys_lock() or another
 * unlock attempt. The verification key is never exposed.
 */
int vault_keys_get_encryption_key(const uint8_t **key, uint32_t *key_len);
int vault_keys_get_authentication_key(const uint8_t **key, uint32_t *key_len);

/*
 * Keyed metadata binding (Batch 1 R2, Correction B). Both calls need an
 * unlocked vault. K_bind = HMAC(authentication_key, "VaultOS-v1-META-BIND")
 * and tag = HMAC(K_bind, context). The context is chosen by the caller (the
 * metadata module). This gives authenticity ONLY to someone who does not know
 * the master secret; CRCs do not. Before unlock the metadata is CRC-protected
 * only. verify returns VAULT_KEYS_ERR_VERIFY on mismatch (constant time).
 */
#define VAULT_KEYS_BINDING_TAG_SIZE   32u
int vault_keys_create_binding(const uint8_t *context, uint32_t context_len,
                              uint8_t *tag, uint32_t tag_len);
int vault_keys_verify_binding(const uint8_t *context, uint32_t context_len,
                              const uint8_t *tag, uint32_t tag_len);
#ifdef __cplusplus
}
#endif

#endif
