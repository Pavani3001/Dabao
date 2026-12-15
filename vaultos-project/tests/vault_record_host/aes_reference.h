#ifndef VAULT_RECORD_HOST_AES_REFERENCE_H
#define VAULT_RECORD_HOST_AES_REFERENCE_H
#include <stdint.h>

/* Test-only controls for the software AES model. */
enum aes_host_op { AES_HOST_SET_KEY = 1, AES_HOST_SET_IV, AES_HOST_CRYPT };

void aes_host_reset(void);
void aes_host_fail_next(enum aes_host_op op, int code);
void aes_host_fail_after(enum aes_host_op op, uint32_t skip, int code);
uint32_t aes_host_calls(enum aes_host_op op);
int aes_host_key_is_zero(void);      /* engine key currently all zero? */
int aes_host_counter_wrapped(void);  /* did the 32-bit counter ever wrap? */
/* Reference single-block AES-256 encrypt, used for known-answer checks. */
void aes_host_ecb_block(const uint8_t key[32], const uint8_t in[16],
                        uint8_t out[16]);
#endif
