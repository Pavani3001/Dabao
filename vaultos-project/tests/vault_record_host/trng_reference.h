#ifndef VAULT_RECORD_HOST_TRNG_REFERENCE_H
#define VAULT_RECORD_HOST_TRNG_REFERENCE_H
#include <stdint.h>
void trng_host_reset(void);
void trng_host_fail_next(int code);
void trng_host_set_fixed(const uint32_t words[3]);
uint32_t trng_host_calls(void);
#endif
