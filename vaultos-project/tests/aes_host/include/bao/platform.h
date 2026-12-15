/* host stub of bao/platform.h: types and a no-op fence only */
#ifndef AES_HOST_PLATFORM_H
#define AES_HOST_PLATFORM_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
static inline void memory_fence(void) {}
#endif
