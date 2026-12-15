/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS Batch 1 R2: format descriptor ("VOSF") and vault metadata ("VOSS")
 * with two copies each (superblock A at 0x60210000, B at 0x60211000).
 * HOST/SOFTWARE ONLY, no physical RRAM function is referenced.
 *
 * Descriptor (32 bytes, page 0 of each superblock), big-endian:
 *   0 4 "VOSF"   4 1 version (1)   5 1 state (1 IN_PROGRESS, 2 COMPLETE)
 *   6 2 reserved 8 4 sequence      12 4 begin_seq (sequence of the IN_PROGRESS
 *   descriptor that started this format)   16 8 format_id
 *   24 2 slot count (127)  26 2 reserved  28 4 CRC-32 over bytes 0..27
 *
 * Metadata (192 bytes = 6 pages at superblock offset 64):
 *   p0 0 4 "VOSS"  4 1 version (1)  5 1 kdf_ver  6 1 store_ver (2)
 *      7 1 flags (bit0 provisioned)  8 4 sequence  12 16 vault_id
 *      28 4 CRC-32 over p0[0..27] || p1..p5
 *   p1 salt(32)  p2 verifier(32)  p3 binding tag(32)
 *   p4 0 8 format_id  8 4 begin_seq (the descriptor binding)  rest 0
 *   p5 reserved (0)
 * Pages p1..p5 are written first, p0 last, then all 192 bytes are read back.
 *
 * Copy selection and conflicts are specified in vault_meta.c. CRCs detect
 * accidental damage ONLY. Authenticity comes from the keyed binding tag
 * (vault_keys_create_binding), checkable after unlock only.
 */
#ifndef VAULTOS_VAULT_META_H
#define VAULTOS_VAULT_META_H
#include <stdint.h>
#include "vault_layout.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VM_DESC_IN_PROGRESS   1u
#define VM_DESC_COMPLETE      2u
#define VM_DESC_VERSION       1u
#define VM_META_VERSION       1u
#define VM_KDF_VERSION        1u
#define VM_STORE_VERSION      2u
#define VM_META_SIZE          192u
#define VM_META_OFFSET        64u
#define VM_SEQ_LIMIT          0xFFFFFFF0u   /* refuse to start/advance past this */
#define VM_BIND_CTX_MAX       128u

typedef struct {
    uint8_t  state;          /* VM_DESC_* */
    uint32_t seq;
    uint32_t begin_seq;
    uint8_t  format_id[8];
} vm_desc_t;

typedef struct {
    int      provisioned;
    uint8_t  kdf_ver;
    uint8_t  store_ver;
    uint32_t seq;
    uint8_t  vault_id[16];
    uint8_t  salt[32];
    uint8_t  verifier[32];
    uint8_t  bind_tag[32];
    uint8_t  format_id[8];
    uint32_t begin_seq;
} vm_meta_t;

typedef enum {
    VM_L_UNFORMATTED = 0,    /* no valid descriptor copy */
    VM_L_FORMAT_INCOMPLETE,  /* newest descriptor is IN_PROGRESS */
    VM_L_FMT_CONFLICT,       /* descriptor copies inconsistent */
    VM_L_UNSUPPORTED,        /* unknown descriptor/metadata version */
    VM_L_META_INVALID,       /* COMPLETE but no valid metadata copy */
    VM_L_META_MISMATCH,      /* valid metadata only for another format instance */
    VM_L_META_CONFLICT,      /* metadata copies inconsistent */
    VM_L_UNPROVISIONED,
    VM_L_PROVISIONED
} vm_layout_t;

typedef struct {
    vm_layout_t state;
    uint32_t max_seq;        /* highest sequence among valid descriptor copies */
    vm_desc_t desc;          /* valid unless UNFORMATTED/FMT_CONFLICT/UNSUPPORTED */
    int desc_copy;           /* copy holding desc (0 = A, 1 = B), -1 if none */
    vm_meta_t meta;          /* valid for UNPROVISIONED / PROVISIONED */
    int meta_copy;           /* -1 if none */
} vm_scan_t;

/* Read-only. Returns 0, or VL_E_BACKEND (a read failed: state not trusted). */
int vm_scan(const vault_backend_t *be, vm_scan_t *out);

/* Re-scan only the metadata copies for scan->desc (COMPLETE or IN_PROGRESS).
 * Sets state to UNPROVISIONED/PROVISIONED/META_*; used by FORMAT verify. */
int vm_scan_meta(const vault_backend_t *be, vm_scan_t *scan);

/* Copy that should receive the next descriptor / metadata write. */
int vm_next_desc_copy(const vm_scan_t *scan);
int vm_next_meta_copy(const vm_scan_t *scan);

/* Write with read-back verification. Return 0, VL_E_BACKEND, VL_E_VERIFY, VL_E_ARG. */
int vm_desc_write(const vault_backend_t *be, int copy, const vm_desc_t *d);
int vm_meta_write(const vault_backend_t *be, int copy, const vm_meta_t *m);

/* Batch 3A raw-copy helpers (used by META REPAIR and confirmation binding).
 * They never select a copy; they expose exact on-RRAM bytes. */
#define VM_RAW_INVALID 0
#define VM_RAW_UNSUP   1
#define VM_RAW_OK      2
int vm_desc_read_raw(const vault_backend_t *be, int copy, uint8_t out[32]);
int vm_meta_read_raw(const vault_backend_t *be, int copy, uint8_t out[VM_META_SIZE]);
/* Parse a raw metadata copy exactly as scan_meta does: VM_RAW_*. */
int vm_meta_raw_kind(const uint8_t raw[VM_META_SIZE]);
/* The exact bytes vm_meta_write would store for m. */
void vm_meta_build_raw(const vm_meta_t *m, uint8_t out[VM_META_SIZE]);

/* Context bytes covered by the keyed binding tag. Returns the length. */
uint32_t vm_binding_context(const vm_meta_t *m, uint8_t *buf, uint32_t cap);

#ifdef __cplusplus
}
#endif
#endif
