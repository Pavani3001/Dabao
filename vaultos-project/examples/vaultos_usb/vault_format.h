/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS Batch 1 R2: transactional, resumable FORMAT. HOST/SOFTWARE ONLY.
 *
 * Sequence (each step verified by read-back):
 *   0. read-only preflight (vm_scan): FORMAT is allowed only for UNFORMATTED,
 *      FMT_CONFLICT, META_INVALID, META_MISMATCH, META_CONFLICT. RESUME only
 *      for FORMAT_INCOMPLETE. UNSUPPORTED and healthy layouts are refused.
 *   1. derive a new 64-bit format_id (never equal to a previous one)
 *   2. write the IN_PROGRESS descriptor (seq = max+1, begin_seq = seq) to the
 *      copy that is not current
 *   3. write unprovisioned metadata bound to (format_id, begin_seq) to both
 *      metadata copies
 *   4. write 254 EMPTY markers (floor 0) in bounded steps
 *   5. verify all 254 markers and both metadata copies
 *   6. write the COMPLETE descriptor (seq+1) to the other copy and verify
 * Any interruption leaves FORMAT_INCOMPLETE (or the previous layout state if
 * step 2 did not complete); only an explicit resume continues. A marker is
 * skipped on resume only if it verifies as belonging to the SAME format
 * instance. A failure at or after step 6 begins returns ERR_INDETERMINATE:
 * rescan decides, there is no automatic retry.
 *
 * Page-write atomicity and power-loss behaviour of the real RRAM are unknown.
 */
#ifndef VAULTOS_VAULT_FORMAT_H
#define VAULTOS_VAULT_FORMAT_H
#include <stdint.h>
#include "vault_layout.h"
#include "vault_meta.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VF_OK              0
#define VF_ERR_ARG         (-1)
#define VF_ERR_BACKEND     (-5)
#define VF_ERR_VERIFY      (-6)
#define VF_ERR_RANDOM      (-11)
#define VF_ERR_INDETERMINATE (-16)
#define VF_ERR_STATE       (-17)
#define VF_STEP_UNITS      8u      /* default bounded work per step */

/* Fill `out` with n entropy bytes. Return 0 on success, non-zero on failure. */
typedef int (*vf_entropy_fn)(void *ctx, uint8_t *out, uint32_t n);

typedef enum { VF_IDLE = 0, VF_MARKERS, VF_VERIFY, VF_COMMIT, VF_DONE, VF_FAILED } vf_phase_t;

typedef struct {
    vault_backend_t be;
    vf_phase_t phase;
    vm_desc_t ip;            /* the IN_PROGRESS descriptor of this format */
    int ip_copy;
    uint32_t cursor;         /* cell index in MARKERS / VERIFY */
} vault_format_t;

/* True if FORMAT (not resume) is allowed for this layout state. */
int vf_format_allowed(vm_layout_t s);

/* Begin a fresh FORMAT (does its own read-only preflight). allow_healthy = 0:
 * only the states vf_format_allowed() accepts. allow_healthy = 1 (explicit WIPE
 * VAULT): also UNPROVISIONED, PROVISIONED and FORMAT_INCOMPLETE; UNSUPPORTED
 * is never allowed. */
int vf_begin(vault_format_t *vf, const vault_backend_t *be,
             vf_entropy_fn entropy, void *entropy_ctx, uint32_t now_ms,
             int allow_healthy);

/* Resume an interrupted FORMAT (layout must be FORMAT_INCOMPLETE). */
int vf_resume(vault_format_t *vf, const vault_backend_t *be);

/* Do at most max_units units of work (marker writes/checks). Returns 1 when
 * the format is committed and verified, 0 when more steps are needed, or a
 * negative VF_ERR_*. After an error the object is FAILED: rescan, then resume
 * if the layout reports FORMAT_INCOMPLETE. */
int vf_step(vault_format_t *vf, uint32_t max_units);

/* 0..254 cells processed in the current phase, for status display. */
uint32_t vf_progress(const vault_format_t *vf);

#ifdef __cplusplus
}
#endif
#endif
