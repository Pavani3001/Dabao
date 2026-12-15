/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS Batch 1 (R1/R2): shared M-IN layout constants and bounded backend
 * helpers. HOST/SOFTWARE ONLY: nothing here references a physical RRAM
 * function. The backend is injected.
 *
 *   0x60210000  superblock A (4 KiB): descriptor copy A + VOSS metadata copy A
 *   0x60211000  superblock B (4 KiB): descriptor copy B + VOSS metadata copy B
 *   0x60212000  record cells: 254 x 4 KiB = 127 slots x 2 cells
 *   0x60310000  end (exclusive)
 *
 * Page-write atomicity, erased value and power-loss behaviour of the real
 * RRAM are UNKNOWN. All claims here are about the simulation only.
 */
#ifndef VAULTOS_VAULT_LAYOUT_H
#define VAULTOS_VAULT_LAYOUT_H
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VL_PAGE            32u
#define VL_CELL            4096u
#define VL_BASE            0x60210000UL
#define VL_END             0x60310000UL
#define VL_SB_A            0x60210000UL
#define VL_SB_B            0x60211000UL
#define VL_REC_BASE        0x60212000UL
#define VL_SLOTS           127u
#define VL_CELLS_PER_SLOT  2u
#define VL_REC_CELLS       (VL_SLOTS * VL_CELLS_PER_SLOT)   /* 254 */

_Static_assert((VL_END - VL_BASE) / VL_CELL == 2u + 254u, "layout size");
_Static_assert(VL_REC_CELLS == 254u, "cell count");
_Static_assert(VL_REC_BASE + VL_REC_CELLS * VL_CELL == VL_END, "layout end");
_Static_assert(VL_SB_B + VL_CELL == VL_REC_BASE, "superblocks");

/* Error numbers shared with vault_store.h (same values). */
#define VL_OK              0
#define VL_E_ARG           (-1)
#define VL_E_BACKEND       (-5)
#define VL_E_VERIFY        (-6)

typedef struct {
    void *ctx;
    int (*read)(void *ctx, uint32_t addr, uint8_t *buf, uint32_t len);
    int (*write_page)(void *ctx, uint32_t page_addr, const uint8_t *page32);
} vault_backend_t;

typedef vault_backend_t vault_store_backend_t;   /* adapter compatibility */

static inline void vl_secure_zero(void *p, uint32_t n)
{
    volatile uint8_t *b = (volatile uint8_t *)p;
    while (n > 0) {
        *b++ = 0;
        n--;
    }
}

static inline void vl_put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static inline uint32_t vl_get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void vl_put_be16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static inline uint32_t vl_get_be16(const uint8_t *p)
{
    return ((uint32_t)p[0] << 8) | (uint32_t)p[1];
}

static inline uint32_t vl_crc32(const uint8_t *d, uint32_t n)
{
    uint32_t crc = 0xFFFFFFFFu;
    while (n--) {
        crc ^= *d++;
        for (int k = 0; k < 8; k++) {
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

/* CRC over a running state (init with 0xFFFFFFFF, finish with ~). */
static inline uint32_t vl_crc32_update(uint32_t crc, const uint8_t *d, uint32_t n)
{
    while (n--) {
        crc ^= *d++;
        for (int k = 0; k < 8; k++) {
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
    }
    return crc;
}

/* Constant-time-ish equality for short public/secret buffers. */
static inline int vl_equal(const uint8_t *a, const uint8_t *b, uint32_t n)
{
    uint8_t d = 0;
    while (n--) {
        d |= (uint8_t)(*a++ ^ *b++);
    }
    return d == 0;
}

/* Address of record cell (0..253) = slot*2 + cell. 0 if out of range. */
static inline uint32_t vl_rec_cell_addr(uint32_t index)
{
    return index < VL_REC_CELLS ? (uint32_t)VL_REC_BASE + index * VL_CELL : 0u;
}

/* Bounded read: the whole range must lie inside [VL_BASE, VL_END). */
static inline int vl_read(const vault_backend_t *be, uint32_t addr,
                          uint8_t *buf, uint32_t len)
{
    if (be == 0 || be->read == 0 || buf == 0 || addr < VL_BASE ||
        addr >= VL_END || len == 0 || len > VL_END - addr) {
        return VL_E_ARG;
    }
    return be->read(be->ctx, addr, buf, len) == 0 ? VL_OK : VL_E_BACKEND;
}

/* Bounded, page-aligned write. -2 from the backend is a verify failure. */
static inline int vl_write_page(const vault_backend_t *be, uint32_t addr,
                                const uint8_t *page)
{
    int rc;
    if (be == 0 || be->write_page == 0 || page == 0 || addr < VL_BASE ||
        addr >= VL_END || VL_END - addr < VL_PAGE ||
        (addr & (VL_PAGE - 1u)) != 0) {
        return VL_E_ARG;
    }
    rc = be->write_page(be->ctx, addr, page);
    if (rc == 0) {
        return VL_OK;
    }
    return rc == -2 ? VL_E_VERIFY : VL_E_BACKEND;
}

#ifdef __cplusplus
}
#endif
#endif
