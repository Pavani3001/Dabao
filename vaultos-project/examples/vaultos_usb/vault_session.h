/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS Batch 1 R4: session state machine. HOST/SOFTWARE ONLY, no physical
 * RRAM function is referenced; the storage backend, clock and entropy source
 * are injected.
 *
 * States:
 *   LOCKED                 layout healthy (provisioned or not), keys cleared
 *   PROVISIONING_PENDING   PROV BEGIN accepted, waiting for PROV SECRET
 *   UNLOCKED               verifier AND keyed metadata binding validated
 *   RECOVERY_REQUIRED      layout needs FORMAT / FORMAT RESUME (also locked)
 * Startup is LOCKED (or RECOVERY_REQUIRED). Provisioning always ends LOCKED.
 *
 * Recovery transition (correction B): whenever a fresh layout scan reports a
 * state other than UNPROVISIONED/PROVISIONED (invalid or conflicting
 * descriptors, metadata invalid/mismatch/conflict, unsupported, incomplete
 * FORMAT), or the layout no longer matches the one that was unlocked, the
 * session immediately locks the keys, drops the pending confirmation and
 * provisioning values, clears the store workspace, calls the clear callback
 * (only when leaving UNLOCKED, see vsess_set_clear_cb) and enters
 * RECOVERY_REQUIRED. While UNLOCKED every command re-scans the layout
 * first. A backend READ ERROR during a scan is reported as a transient error
 * (VL_E_BACKEND) and changes no state. Slot-level integrity states (CORRUPT,
 * CONFLICT, DEGRADED, TAMPER, AUTHFAIL, INDETERMINATE writes) are NOT layout
 * failures: they are repaired per slot with RECOVER, which needs the vault
 * unlocked, so they do not trigger the transition.
 * LOCK calls vault_keys_lock. Disconnect locks, discards pending provisioning
 * data and any pending confirmation, and pauses a running FORMAT (it then
 * shows as FORMAT_INCOMPLETE and needs an explicit resume).
 *
 * Confirmations: a destructive command is two-step. REQUEST returns a code
 * derived from (counter, time, operation, target). The code is bound to that
 * exact operation and target, expires after VSESS_CONFIRM_TTL_MS, and is
 * invalidated by ANY other command, a disconnect, LOCK, or a state change. A
 * wrong code also invalidates it. This is accident prevention only, not
 * cryptographic authorisation.
 *
 * The confirmation TTL always uses now_ms (an unreliable clock can only make a
 * code expire early or late). Idle timeout (VSESS_IDLE_TIMEOUT_MS) is enforced
 * only when the caller states
 * that now_ms comes from a reliable monotonic clock; otherwise it is not.
 *
 * Memory clearing is best effort. Not claimed: TinyUSB FIFO/endpoint buffers,
 * CPU registers, AES I/O buffers, compiler temporaries.
 *
 * The vault_store_t is large (about 12 KiB); the caller must give it static
 * storage.
 */
#ifndef VAULTOS_VAULT_SESSION_H
#define VAULTOS_VAULT_SESSION_H
#include <stdint.h>
#include "vault_layout.h"
#include "vault_meta.h"
#include "vault_format.h"
#include "vault_store.h"
#include "vault_presence.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VSESS_OK                0
#define VSESS_ERR_STATE         (-101)  /* command not allowed in this state */
#define VSESS_ERR_UNLOCK        (-102)  /* generic unlock failure */
#define VSESS_ERR_NOT_PROV      (-103)
#define VSESS_ERR_CONFIRM       (-104)  /* no/invalid/expired/mismatched code */
#define VSESS_ERR_BUSY          (-105)  /* FORMAT running */
#define VSESS_ERR_RECOVERY      (-106)  /* layout needs FORMAT / RESUME */
#define VSESS_ERR_ARG           (-107)
#define VSESS_ERR_INTERNAL      (-108)
/* Batch 3A */
#define VSESS_ERR_PROOF         (-109)  /* generic: secret did not authenticate any record */
#define VSESS_ERR_AUTH_REQUIRED (-110)  /* data present: unauthenticated FORMAT refused */
#define VSESS_ERR_RETRY         (-111)  /* back-off active: retry later */
#define VSESS_ERR_AREA_UNKNOWN  (-112)  /* unknown/damaged cells block whole-area ops */
#define VSESS_ERR_DATA_PRESENT  (-113)  /* PROV refused: data present (use META REPAIR) */
#define VSESS_ERR_UNPROVABLE    (-114)  /* legacy v1 data cannot be proven */

#define VSESS_BACKOFF_MAX_LEVEL 4u      /* 1, 2, 4, 8 seconds */

#define VSESS_CONFIRM_TTL_MS    60000u
#define VSESS_IDLE_TIMEOUT_MS   300000u
#define VSESS_MAX_DATA          56u      /* MVP payload cap */
#define VSESS_LIST_PAGE_SLOTS   8u
#define VSESS_LIST_PAGES        16u

typedef enum {
    VSESS_LOCKED = 0, VSESS_PROVISIONING_PENDING, VSESS_UNLOCKED,
    VSESS_RECOVERY_REQUIRED
} vsess_state_t;

typedef enum {
    VSESS_OP_NONE = 0, VSESS_OP_FORMAT, VSESS_OP_RESUME, VSESS_OP_WIPE_SLOT,
    VSESS_OP_WIPE_VAULT, VSESS_OP_DISCARD, VSESS_OP_KEEP0, VSESS_OP_KEEP1,
    VSESS_OP_REPAIR, VSESS_OP_FORMAT_AUTH
} vsess_op_t;

/* Batch 3A multi-command flows (base state stays LOCKED / RECOVERY_REQUIRED). */
typedef enum {
    VSESS_AUX_NONE = 0, VSESS_AUX_MR_BEGUN, VSESS_AUX_MR_READY,
    VSESS_AUX_FA_BEGUN, VSESS_AUX_FA_COLLECT, VSESS_AUX_FA_READY
} vsess_aux_t;

typedef enum { VSESS_CONFIRM_FORMAT = 1, VSESS_CONFIRM_WIPE, VSESS_CONFIRM_RECOVER,
               VSESS_CONFIRM_REPAIR } vsess_confirm_kind_t;

typedef struct {
    vault_store_t *store;
    vault_backend_t be;
    vf_entropy_fn entropy;
    void *entropy_ctx;
    int time_reliable;
    vsess_state_t state;
    vm_scan_t scan;
    uint32_t last_activity_ms;
    uint8_t pv_vault_id[16];
    uint8_t pv_salt[32];
    vsess_op_t pend_op;
    uint32_t pend_target;
    uint32_t pend_code;
    uint32_t pend_issued_ms;
    uint32_t counter;
    int formatting;
    vault_format_t vf;
    int last_format_error;
    /* Batch 1 correction B: identity of the layout that was unlocked. */
    uint8_t ul_format_id[8];
    uint32_t ul_begin_seq;
    uint8_t ul_bind_tag[32];
    /* Batch 1 correction A: called on every lock and recovery transition to
     * discard pending plaintext responses (e.g. vosp_cdc_discard_tx_cb). */
    void (*clear_cb)(void *ctx);
    void *clear_ctx;
    uint32_t recovery_entries;    /* diagnostics: recovery transitions taken */
    /* Batch 3A: confirmation binding (SHA-256 over the full state snapshot). */
    uint8_t pend_digest[32];
    vp_scan_t presence;           /* latest complete data-presence scan */
    /* Batch 3A: META REPAIR / FORMAT AUTH flows. No master secret is kept. */
    vsess_aux_t aux;
    uint32_t aux_issued_ms;
    uint8_t aux_vault_id[16];
    uint8_t aux_salt[32];
    vm_meta_t rp_meta;            /* repaired M' (salt, verifier, tag: no secret) */
    uint8_t rp_mdigest[32];       /* SHA-256 of the raw M' bytes */
    uint8_t rp_desc_snap[2 * VL_PAGE];
    uint8_t fa_start_digest[32];  /* state when the proven set was started */
    uint32_t fa_nproven;
    uint8_t fa_proven[VP_CELLS][8];
    uint8_t fa_list[VP_CELLS][8]; /* scratch: distinct data-bearing format IDs */
    int last_repair_result;
    /* Batch 3A: RAM-only back-off (only when time_reliable). */
    uint32_t bo_level, bo_start_ms, bo_dur_ms;
    int bo_active;
} vsess_t;

typedef struct {
    vsess_state_t state;
    vm_layout_t layout;
    int formatting;
    uint32_t progress;       /* cells processed in the current FORMAT phase */
    int confirm_pending;
    int last_format_error;
    vsess_aux_t aux;
    int backoff_active;
} vsess_status_t;

typedef struct { uint32_t slot; vault_slot_state_t state; uint32_t generation; } vsess_list_entry_t;

typedef struct {
    uint32_t checked, ok, problems;
    uint32_t first_problem_slot;
    vault_slot_state_t first_problem_state;
} vsess_verify_summary_t;

int vsess_init(vsess_t *s, vault_store_t *store, const vault_backend_t *be,
               vf_entropy_fn entropy, void *entropy_ctx, int time_reliable,
               uint32_t now_ms);

/* Register the pending-output discard callback (NULL removes it). It is called
 * synchronously from lock, idle-lock and recovery transitions that LEAVE
 * VSESS_UNLOCKED (the only state that produces plaintext responses), before
 * any response to the current command is produced. Transitions from LOCKED,
 * RECOVERY_REQUIRED or PROVISIONING_PENDING still clear keys and session
 * secrets but do not call it (Batch 3D Option A). Returns 0 or VSESS_ERR_ARG. */
int vsess_set_clear_cb(vsess_t *s, void (*cb)(void *ctx), void *ctx);

/* Periodic: runs bounded FORMAT steps and the idle timeout. */
void vsess_tick(vsess_t *s, uint32_t now_ms);
/* Transport disconnect callback. No storage access. */
void vsess_disconnect(vsess_t *s);

/* Any command that has no own confirm logic calls one of these first; they all
 * invalidate a pending confirmation. */
int vsess_touch(vsess_t *s, uint32_t now_ms);           /* e.g. HELP */
int vsess_status(vsess_t *s, uint32_t now_ms, vsess_status_t *out);
int vsess_lock(vsess_t *s, uint32_t now_ms);

int vsess_prov_begin(vsess_t *s, uint32_t now_ms, const uint8_t *vault_id16,
                     const uint8_t *salt32);
int vsess_prov_secret(vsess_t *s, uint32_t now_ms, const uint8_t *master32);
int vsess_prov_cancel(vsess_t *s, uint32_t now_ms);
int vsess_unlock(vsess_t *s, uint32_t now_ms, const uint8_t *master32);

int vsess_store(vsess_t *s, uint32_t now_ms, uint32_t slot,
                const uint8_t *data, uint32_t len, uint32_t *generation);
int vsess_get(vsess_t *s, uint32_t now_ms, uint32_t slot, uint8_t *out,
              uint32_t cap, uint32_t *len, uint32_t *generation,
              uint32_t *flags);
int vsess_list(vsess_t *s, uint32_t now_ms, uint32_t page,
               vsess_list_entry_t *entries, uint32_t *count);
int vsess_verify_slot(vsess_t *s, uint32_t now_ms, uint32_t slot,
                      vault_slot_info_t *info);
int vsess_verify_all(vsess_t *s, uint32_t now_ms, vsess_verify_summary_t *sum);

/* REQUEST commands return the code through *code. */
int vsess_format_request(vsess_t *s, uint32_t now_ms, uint32_t *code);
int vsess_format_resume_request(vsess_t *s, uint32_t now_ms, uint32_t *code);
int vsess_wipe_request_slot(vsess_t *s, uint32_t now_ms, uint32_t slot,
                            uint32_t *code);
int vsess_wipe_request_vault(vsess_t *s, uint32_t now_ms, uint32_t *code);
int vsess_recover_request(vsess_t *s, uint32_t now_ms, vsess_op_t op,
                          uint32_t slot, uint32_t *code);
/*
 * Batch 3A: META REPAIR (non-destructive; never writes descriptor or record
 * cells) and FORMAT AUTH (Option A: every data-bearing format ID proven).
 * Secrets are passed per call and never retained; only non-secret M' and the
 * proven format-ID set are kept between commands, and any other command,
 * LOCK, disconnect, recovery transition or 60 s inactivity clears them.
 */
int vsess_repair_begin(vsess_t *s, uint32_t now_ms, const uint8_t *vault_id16,
                       const uint8_t *salt32);
/* *noop = 1: existing metadata already authenticates; nothing to do. */
int vsess_repair_secret(vsess_t *s, uint32_t now_ms, const uint8_t *master32,
                        int *noop, uint32_t *code);
int vsess_repair_confirm(vsess_t *s, uint32_t now_ms, uint32_t code);
int vsess_repair_cancel(vsess_t *s, uint32_t now_ms);
int vsess_fa_begin(vsess_t *s, uint32_t now_ms, const uint8_t *salt32);
/* On success *proven / *remaining count format IDs; *ready = 1 and *code set
 * when every data-bearing format ID is proven (confirm with FORMAT CONFIRM). */
int vsess_fa_secret(vsess_t *s, uint32_t now_ms, const uint8_t *master32,
                    uint32_t *proven, uint32_t *remaining, int *ready,
                    uint32_t *code);
int vsess_fa_cancel(vsess_t *s, uint32_t now_ms);

/* CONFIRM executes the pending op if kind, code and TTL match AND the full
 * state snapshot (descriptor + metadata raw copies, all 254 cell
 * classifications, proven set, M' digest) is unchanged. Otherwise 304 and
 * nothing is written. The code is accident prevention, not authorization. */
int vsess_confirm(vsess_t *s, uint32_t now_ms, vsess_confirm_kind_t kind,
                  uint32_t code);

#ifdef __cplusplus
}
#endif
#endif
