/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS Batch 3B: firmware application wiring. See vault_app.h.
 * Calls only the documented public APIs of the approved modules.
 */
#include "vault_app.h"
#include "vault_keys.h"
#include <stddef.h>

static void app_on_disconnect(void *ctx)
{
    vsess_disconnect((vsess_t *)ctx);       /* lock, drop confirmations, flows */
}

/* Batch 3D Option B. Session clear callback, called only when the session
 * leaves UNLOCKED (Option A), before the reply of the command that caused it.
 * Discard everything queued or in the CDC FIFO; if anything was actually lost,
 * the link is up and this is not a connect/disconnect reset, queue the ERR 308
 * notice. The queue is empty after the discard, so the notice always fits and
 * lands after the surviving (in-flight / delivered) bytes and before the
 * triggering reply. Bytes already in flight on USB are not affected. */
static void app_on_clear(void *ctx)
{
    vault_app_t *a = (vault_app_t *)ctx;
    int lost = vosp_cdc_discard_tx_report(&a->cdc);
    if (lost && !vosp_cdc_in_reset(&a->cdc) && a->cdc.was_connected &&
        a->cdc.ops.connected(a->cdc.ops.ctx)) {
        if (vosp_cdc_queue_write(&a->cdc, (const uint8_t *)VOSP2_DISCARD_NOTICE,
                                 VOSP2_DISCARD_NOTICE_LEN) == 0) {
            a->discard_notices++;
        }
    }
}

int vault_app_init(vault_app_t *a, const vosp_cdc_ops_t *ops,
                   const vault_backend_t *be, vf_entropy_fn entropy,
                   void *entropy_ctx, vosp2_now_fn now, void *now_ctx,
                   int time_reliable)
{
    int rc;

    if (a == NULL || ops == NULL || be == NULL || be->read == NULL ||
        be->write_page == NULL || entropy == NULL || now == NULL) {
        return VSESS_ERR_ARG;
    }
    vl_secure_zero(a, sizeof(*a));
    a->be = *be;
    if (vosp_cdc_init(&a->cdc, ops) != 0) {
        return VSESS_ERR_ARG;
    }
    /* Startup is always locked: vsess_init locks the keys and settles to
     * LOCKED or RECOVERY_REQUIRED from a fresh, read-only layout scan. */
    rc = vsess_init(&a->sess, &a->store, &a->be, entropy, entropy_ctx,
                    time_reliable, now(now_ctx));
    if (rc != VSESS_OK && rc != VL_E_BACKEND) {
        return rc;
    }
    a->init_rc = rc;
    if (vsess_set_clear_cb(&a->sess, app_on_clear, a) != VSESS_OK ||
        vosp2_init(&a->p2, &a->sess, vosp_cdc_queue_write, &a->cdc, now,
                   now_ctx) != 0 ||
        vosp_cdc_set_protocol(&a->cdc, vosp2_cdc_feed, vosp2_cdc_reset,
                              &a->p2) != 0 ||
        vosp_cdc_set_disconnect_cb(&a->cdc, app_on_disconnect, &a->sess) != 0) {
        vault_keys_lock();
        return VSESS_ERR_INTERNAL;
    }
    return rc;
}

void vault_app_link_down(vault_app_t *a)
{
    if (a == NULL) {
        return;
    }
    vosp_cdc_link_down(&a->cdc);            /* no teardown here: see vault_app.h */
}

int vault_app_set_tx_gate(vault_app_t *a, int on)
{
    if (a == NULL) {
        return -1;
    }
    return vosp_cdc_set_tx_gate(&a->cdc, on);
}

void vault_app_tx_complete(vault_app_t *a)
{
    if (a == NULL) {
        return;
    }
    vosp_cdc_tx_complete(&a->cdc);          /* no-op before vault_app_init */
}

void vault_app_tx_reset(vault_app_t *a)
{
    if (a == NULL) {
        return;
    }
    vosp_cdc_tx_reset(&a->cdc);
}

void vault_app_poll(vault_app_t *a)
{
    if (a == NULL) {
        return;
    }
    vosp_cdc_poll(&a->cdc);
    vosp2_tick(&a->p2);
}
