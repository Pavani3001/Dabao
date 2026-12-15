/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS Batch 3A: fail-closed DATA-PRESENCE classification of the 254
 * record cells. HOST/SOFTWARE ONLY design; no physical RRAM function is
 * referenced (the backend is injected). Read-only: it never writes, never
 * decrypts and needs no keys.
 *
 * Classes (per cell):
 *   EMPTY       valid v2 EMPTY marker (any format ID; a foreign marker is
 *               still a marker, never a record)
 *   RECORD      valid v2 record header + matching body CRC, current format ID
 *   FOREIGN     the same, but a different (or no current) format ID
 *   V1_RECORD   valid legacy v1 header + matching body CRC (data, cannot be
 *               attributed to a format ID, so it can never be proven)
 *   MALFORMED   "VOSC" magic present but the header is not a valid v1/v2
 *               header (bad CRC, unknown version, bad fields, wrong slot)
 *   PARTIAL     valid record header whose body CRC does not match
 *   UNKNOWN     anything else, including all-0xFF and all-0x00 content
 *   SIM_ERASED  the whole 4096-byte cell is 0xFF. ONLY compiled when
 *               VAULTOS_SIM_ERASED_FF is defined for a HOST TEST build; the
 *               erased state of real RRAM is NOT characterised, so firmware
 *               classifies such cells as UNKNOWN.
 * A READ ERROR at any read aborts the whole scan (VL_E_BACKEND); a partial
 * scan is never returned as complete.
 *
 * Policy helpers: positively empty = EMPTY (or SIM_ERASED in host tests);
 * data = RECORD / FOREIGN / V1_RECORD; unknown/damaged = MALFORMED / PARTIAL /
 * UNKNOWN. Unknown/damaged cells must never be treated as empty.
 */
#ifndef VAULTOS_VAULT_PRESENCE_H
#define VAULTOS_VAULT_PRESENCE_H
#include <stdint.h>
#include "vault_layout.h"

#ifdef __cplusplus
extern "C" {
#endif

#if defined(VAULTOS_SIM_ERASED_FF)
#  if defined(__riscv) || !defined(VAULTOS_HOST_TEST)
#    error "VAULTOS_SIM_ERASED_FF is a host-simulator-only option and must never be built into firmware"
#  endif
#endif

#define VP_CELLS VL_REC_CELLS

typedef enum {
    VP_NONE = 0,       /* not classified (incomplete scan) */
    VP_EMPTY,
    VP_RECORD,
    VP_FOREIGN,
    VP_V1_RECORD,
    VP_MALFORMED,
    VP_PARTIAL,
    VP_UNKNOWN,
    VP_SIM_ERASED
} vp_class_t;

typedef struct {
    int complete;                  /* 1 only after all 254 cells classified */
    uint8_t cls[VP_CELLS];         /* vp_class_t */
    uint8_t fid[VP_CELLS][8];      /* RECORD / FOREIGN only, else zero */
    uint32_t n_empty, n_sim_erased, n_record, n_foreign, n_v1;
    uint32_t n_malformed, n_partial, n_unknown;
} vp_scan_t;

/* Scan all 254 cells. cur_fid8 may be NULL (then every v2 record is FOREIGN).
 * work must hold VL_CELL - 32 bytes (4064); it is zeroed before returning.
 * Returns VL_OK, VL_E_ARG, or VL_E_BACKEND (scan aborted, *out zeroed). */
int vp_scan(const vault_backend_t *be, const uint8_t *cur_fid8,
            uint8_t *work, uint32_t work_len, vp_scan_t *out);

/* Policy queries on a COMPLETE scan (an incomplete scan answers "unsafe"). */
int vp_all_empty(const vp_scan_t *s);      /* every cell EMPTY / SIM_ERASED */
int vp_has_unknown(const vp_scan_t *s);    /* any MALFORMED/PARTIAL/UNKNOWN */
int vp_has_data(const vp_scan_t *s);       /* any RECORD/FOREIGN/V1_RECORD */

/* Distinct format IDs of RECORD/FOREIGN cells, in first-seen cell order.
 * Returns the count (at most max). */
uint32_t vp_distinct_fids(const vp_scan_t *s, uint8_t (*out)[8], uint32_t max);

/* Cells holding data under format ID fid8 (RECORD or FOREIGN). */
uint32_t vp_count_fid(const vp_scan_t *s, const uint8_t *fid8);

#ifdef __cplusplus
}
#endif
#endif
