/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * Bounded RRAM adapter for vault_store. See vault_rram_adapter.h.
 * COMPILE-TIME INTEGRATION ONLY in Milestone 4B: nothing calls this module.
 */
#include "vault_rram_adapter.h"
#include "hardware/rram.h"
#include <stddef.h>

/* The adapter limits must match the storage layout and must stay inside the
 * SDK runtime storage, above the SDK demo area and below the security
 * region. These checks use the SDK's own named limits, so the security
 * region address is never written as a literal here. */
_Static_assert(VAULT_RRAM_ADAPTER_BASE == VAULT_STORE_CELL_AREA_BASE,
               "adapter base must equal the storage cell area base");
_Static_assert(VAULT_RRAM_ADAPTER_END == VAULT_STORE_CELL_AREA_END,
               "adapter end must equal the storage cell area end");
_Static_assert(VAULT_RRAM_ADAPTER_BASE >= RRAM_USER_BASE + 0xA0000UL,
               "adapter must stay above the SDK demo area (runtime storage + 640 KiB)");
_Static_assert(VAULT_RRAM_ADAPTER_END <= RRAM_USER_TOP,
               "adapter must end below RRAM_USER_TOP (security region start)");
_Static_assert(VAULT_RRAM_ADAPTER_BASE < VAULT_RRAM_ADAPTER_END,
               "adapter interval must not be empty");
_Static_assert((VAULT_RRAM_ADAPTER_BASE % RRAM_PAGE_SIZE) == 0 &&
               (VAULT_RRAM_ADAPTER_END % RRAM_PAGE_SIZE) == 0,
               "adapter interval must be page aligned");
_Static_assert(RRAM_PAGE_SIZE == VAULT_STORE_PAGE_SIZE,
               "driver page size must equal the storage page size");

int vault_rram_adapter_range_ok(uint32_t addr, uint32_t len)
{
    /* The address is bounded on both sides before END - addr is evaluated,
     * so the subtraction cannot underflow and addr + len is never formed. */
    if (len == 0) {
        return 0;
    }
    if (addr < VAULT_RRAM_ADAPTER_BASE || addr >= VAULT_RRAM_ADAPTER_END) {
        return 0;
    }
    return len <= VAULT_RRAM_ADAPTER_END - addr;
}

int vault_rram_adapter_page_ok(uint32_t page_addr)
{
    if ((page_addr & (RRAM_PAGE_SIZE - 1u)) != 0) {
        return 0;
    }
    return vault_rram_adapter_range_ok(page_addr, RRAM_PAGE_SIZE);
}

int vault_rram_adapter_read(void *ctx, uint32_t addr, uint8_t *buf, uint32_t len)
{
    (void)ctx;
    if (buf == NULL || !vault_rram_adapter_range_ok(addr, len)) {
        return -1;
    }
    rram_read(addr, buf, len);   /* void in the SDK; reads are never refused by it */
    return 0;
}

int vault_rram_adapter_write_page(void *ctx, uint32_t page_addr,
                                  const uint8_t *page32)
{
    int rc;
    (void)ctx;
    if (page32 == NULL || !vault_rram_adapter_page_ok(page_addr)) {
        return -1;
    }
    rc = rram_write_page(page_addr, page32);
    if (rc == 0) {
        return 0;
    }
    return rc == -2 ? -2 : -1;
}

int vault_rram_adapter_get_backend(vault_store_backend_t *backend)
{
    if (backend == NULL) {
        return -1;
    }
    backend->ctx = NULL;
    backend->read = vault_rram_adapter_read;
    backend->write_page = vault_rram_adapter_write_page;
    return 0;
}
