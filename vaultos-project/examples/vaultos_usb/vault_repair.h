/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS Batch 3A: META REPAIR raw-copy apply step (4H.4 design D6).
 * HOST/SOFTWARE ONLY design; the backend is injected.
 *
 * Given a deterministic repaired metadata image M' (seq = VR_REPAIR_SEQ),
 * vr_apply() makes both metadata copies byte-identical to M':
 *   - each copy is read RAW and classified EXACT (bytes == M'), UNSUP (the
 *     metadata parser reports an unsupported version) or OTHER;
 *   - any UNSUP copy: refuse, nothing written;
 *   - EXACT/EXACT: nothing written, verify only;
 *   - one EXACT: only the OTHER copy is written (the EXACT one is preserved);
 *   - OTHER/OTHER: copy 0, then copy 1;
 *   - before every write both raw descriptor pages must equal the snapshot;
 *   - writes use vm_meta_write (write p1..p5, p0 last, read back 192 bytes);
 *   - finally both copies must be byte-identical to M' and vm_scan must
 *     report PROVISIONED with metadata equal to M'.
 * It never uses metadata sequence numbers for arithmetic, never uses normal
 * copy selection to choose targets, and never writes descriptor pages or
 * record cells. Power-loss claims are limited to the simulator fault model.
 */
#ifndef VAULTOS_VAULT_REPAIR_H
#define VAULTOS_VAULT_REPAIR_H
#include <stdint.h>
#include "vault_layout.h"
#include "vault_meta.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VR_REPAIR_SEQ        2u

#define VR_OK                0
#define VR_ERR_ARG           (-1)
#define VR_ERR_BACKEND       (-5)    /* read failed before any write: nothing written */
#define VR_ERR_VERIFY        (-6)    /* a write read back different: stop, rerun later */
#define VR_ERR_INDETERMINATE (-16)   /* ambiguous write or final check failed: no retry */
#define VR_ERR_UNSUP         (-20)   /* a copy has an unsupported version: refused */
#define VR_ERR_DESC_CHANGED  (-21)   /* descriptor changed: stopped before the next write */

typedef struct {
    int exact_before[2];     /* classification on entry (1 = EXACT) */
    int written[2];          /* copies actually written */
    uint32_t writes;         /* number of vm_meta_write calls */
} vr_report_t;

int vr_apply(const vault_backend_t *be, const vm_meta_t *mprime,
             const uint8_t desc_snapshot[2 * VL_PAGE], vr_report_t *rep);

#ifdef __cplusplus
}
#endif
#endif
