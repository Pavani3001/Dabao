/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * Bounded RRAM adapter for vault_store (Milestone 4B, COMPILE-TIME ONLY).
 *
 * Implements vault_store_backend_t on top of the SDK's rram_read() and
 * rram_write_page(). In 4B nothing calls these functions: they are compiled
 * and linked only. No startup path, USB command or initialisation routine
 * uses them, and they perform no automatic format, erase, superblock write
 * or recovery.
 *
 * Every access is validated here, independently of the SDK driver, against
 * the VaultOS cell area [VAULT_RRAM_ADAPTER_BASE, VAULT_RRAM_ADAPTER_END).
 * That interval sits inside the SDK runtime storage, above the SDK demo
 * area, and ends far below the security region.
 *
 * Return codes (the vault_store backend contract):
 *   0   success
 *   -1  rejected before the driver was called, or driver refused
 *   -2  rram_write_page read-back verification failed after its retries
 */
#ifndef VAULTOS_VAULT_RRAM_ADAPTER_H
#define VAULTOS_VAULT_RRAM_ADAPTER_H
#include <stdint.h>
#include "vault_store.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VAULT_RRAM_ADAPTER_BASE   0x60210000UL   /* first byte of the cell area */
#define VAULT_RRAM_ADAPTER_END    0x60310000UL   /* first byte past the cell area */

/* Pure bounds checks, no hardware access. Return 1 if allowed, else 0. */
int vault_rram_adapter_range_ok(uint32_t addr, uint32_t len);
int vault_rram_adapter_page_ok(uint32_t page_addr);   /* 32-byte aligned page */

/* Backend callbacks. ctx is unused and may be NULL. */
int vault_rram_adapter_read(void *ctx, uint32_t addr, uint8_t *buf, uint32_t len);
int vault_rram_adapter_write_page(void *ctx, uint32_t page_addr, const uint8_t *page32);

/* Fill a backend descriptor. Touches no hardware. Returns 0, or -1 if NULL. */
int vault_rram_adapter_get_backend(vault_store_backend_t *backend);

#ifdef __cplusplus
}
#endif
#endif
