#ifndef HKDF_HOST_HMAC_SHA256_REFERENCE_H
#define HKDF_HOST_HMAC_SHA256_REFERENCE_H

#include <stdint.h>

enum hkdf_host_hmac_operation {
    HKDF_HOST_HMAC_INIT = 1,
    HKDF_HOST_HMAC_UPDATE,
    HKDF_HOST_HMAC_FINAL
};

void hkdf_host_hmac_reset(void);
void hkdf_host_hmac_fail_next(enum hkdf_host_hmac_operation operation,
                              int error_code);
void hkdf_host_hmac_fail_on(enum hkdf_host_hmac_operation operation,
                            uint32_t call_number,
                            int error_code);

#endif
