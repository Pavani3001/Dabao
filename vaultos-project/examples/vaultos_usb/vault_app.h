/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS Batch 3B: firmware application wiring, platform independent.
 *
 * Connects the approved modules in one place so that the exact same wiring
 * runs in the firmware (main.c supplies TinyUSB callbacks, the bounded RRAM
 * adapter backend, TRNG entropy and millis()) and in host integration tests
 * (fake CDC, simulated RRAM). It adds no protocol, crypto or storage logic:
 *
 *   USB CDC bytes -> vosp_cdc_poll (bounded RX, TX ring, disconnect reset)
 *     -> vosp2_cdc_feed -> VOSP/2 parser (128-byte lines, 5 tokens, no echo)
 *       -> vsess_* (session, confirmation binding, data presence, recovery)
 *         -> vault_store / vault_meta / vault_format / vault_repair
 *           -> injected backend (firmware: vault_rram_adapter)
 *   responses -> vosp_cdc_queue_write (all-or-nothing, <= 512 bytes/line)
 *   disconnect / reconnect -> vosp2_cdc_reset + on_disconnect -> vsess_disconnect
 *   transitions leaving UNLOCKED -> vsess clear callback -> app discard wrapper:
 *     vosp_cdc_discard_tx_report, then, only if bytes were discarded while
 *     connected and outside a session reset, VOSP2_DISCARD_NOTICE (ERR 308)
 *   periodic -> vosp2_tick (bounded FORMAT steps, idle timeout)
 *
 * The vault_app_t is large (about 23 KiB); give it static storage.
 */
#ifndef VAULTOS_VAULT_APP_H
#define VAULTOS_VAULT_APP_H
#include <stdint.h>
#include "vault_cdc_transport.h"
#include "vault_proto2.h"
#include "vault_session.h"
#include "vault_store.h"

#ifdef __cplusplus
extern "C" {
#endif

_Static_assert(VOSP2_MAX_RESPONSE <= VOSP_MAX_RESPONSE,
               "a VOSP/2 response must fit the transport's reserved TX space");
_Static_assert(VOSP2_MAX_LINE <= VOSP_CDC_TX_QUEUE,
               "line limit sanity");

_Static_assert(sizeof(VOSP2_DISCARD_NOTICE) - 1u == VOSP2_DISCARD_NOTICE_LEN,
               "discard notice length");

typedef struct {
    vault_backend_t be;
    vault_store_t store;
    vsess_t sess;
    vosp2_t p2;
    vosp_cdc_t cdc;
    int init_rc;            /* result of vsess_init (0 or VL_E_BACKEND) */
    uint32_t discard_notices;   /* Batch 3D: ERR 308 notices queued (diagnostic) */
} vault_app_t;

/*
 * Wire everything. Returns:
 *   0             ready; session LOCKED or RECOVERY_REQUIRED per the layout
 *   VL_E_BACKEND  storage could not be read; the session starts in
 *                 RECOVERY_REQUIRED (fail closed) and later commands rescan
 *   <0 other      programming error (NULL argument or callback): do not run
 */
int vault_app_init(vault_app_t *a, const vosp_cdc_ops_t *ops,
                   const vault_backend_t *be, vf_entropy_fn entropy,
                   void *entropy_ctx, vosp2_now_fn now, void *now_ctx,
                   int time_reliable);

/* One bounded, non-blocking service pass. */
void vault_app_poll(vault_app_t *a);

/* Batch 3D Stage 4C (R3-1): record a USB link-down event (CDC DTR falling
 * edge, unmount). Latch plus immediate CDC TX FIFO clear only; the next
 * vault_app_poll performs the disconnect (session lock, queue discard, RX
 * flush) exactly once, even if DTR has already risen again. For the firmware's
 * TinyUSB callbacks, which run inside tud_task() in the main-loop thread; not
 * for interrupt context. Safe on a zeroed (not yet initialised) vault_app_t. */
void vault_app_link_down(vault_app_t *a);

/* Batch 3D Stage 7B (R-USB3): stop-and-wait transmission, thin wrappers of
 * vosp_cdc_set_tx_gate / vosp_cdc_tx_complete / vosp_cdc_tx_reset (see
 * vault_cdc_transport.h). The firmware turns the gate on after
 * vault_app_init and calls tx_complete from tud_cdc_tx_complete_cb and
 * tx_reset from tud_mount_cb / tud_umount_cb. Main-loop thread only, like
 * vault_app_link_down. Safe on a zeroed vault_app_t (no-op, -1 for NULL). */
int vault_app_set_tx_gate(vault_app_t *a, int on);
void vault_app_tx_complete(vault_app_t *a);
void vault_app_tx_reset(vault_app_t *a);

#ifdef __cplusplus
}
#endif
#endif
