/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS Batch 1 R4: session state machine. HOST/SOFTWARE ONLY.
 * See vault_session.h.
 */
#include "vault_session.h"
#include "vault_keys.h"
#include "vault_repair.h"
#include "hardware/sha.h"
#include <stddef.h>

static int layout_ok(const vsess_t *s)
{
    return s->scan.state == VM_L_UNPROVISIONED ||
           s->scan.state == VM_L_PROVISIONED;
}

static void drop_pending(vsess_t *s)
{
    s->pend_op = VSESS_OP_NONE;
    s->pend_target = 0;
    s->pend_code = 0;
    s->pend_issued_ms = 0;
    vl_secure_zero(s->pend_digest, sizeof(s->pend_digest));
}

static void clear_prov(vsess_t *s)
{
    vl_secure_zero(s->pv_vault_id, sizeof(s->pv_vault_id));
    vl_secure_zero(s->pv_salt, sizeof(s->pv_salt));
}

/* ---------------- Batch 3A: flow state, back-off, binding ---------------- */
static void clear_aux(vsess_t *s)
{
    s->aux = VSESS_AUX_NONE;
    s->aux_issued_ms = 0;
    vl_secure_zero(s->aux_vault_id, sizeof(s->aux_vault_id));
    vl_secure_zero(s->aux_salt, sizeof(s->aux_salt));
    vl_secure_zero(&s->rp_meta, sizeof(s->rp_meta));
    vl_secure_zero(s->rp_mdigest, sizeof(s->rp_mdigest));
    vl_secure_zero(s->rp_desc_snap, sizeof(s->rp_desc_snap));
    vl_secure_zero(s->fa_start_digest, sizeof(s->fa_start_digest));
    s->fa_nproven = 0;
    vl_secure_zero(s->fa_proven, sizeof(s->fa_proven));
    vl_secure_zero(s->fa_list, sizeof(s->fa_list));
}

static int aux_fresh(const vsess_t *s, uint32_t now_ms)
{
    return (uint32_t)(now_ms - s->aux_issued_ms) <= VSESS_CONFIRM_TTL_MS;
}

/* RAM-only, non-blocking. Applied only with a reliable clock (D7). */
static int backoff_active(const vsess_t *s, uint32_t now_ms)
{
    return s->time_reliable && s->bo_active &&
           (uint32_t)(now_ms - s->bo_start_ms) < s->bo_dur_ms;
}

static void backoff_fail(vsess_t *s, uint32_t now_ms)
{
    if (!s->time_reliable) {
        return;
    }
    if (s->bo_level < VSESS_BACKOFF_MAX_LEVEL) {
        s->bo_level++;
    }
    s->bo_dur_ms = 1000u << (s->bo_level - 1u);      /* 1, 2, 4, 8 s */
    s->bo_start_ms = now_ms;
    s->bo_active = 1;
}

static void backoff_reset(vsess_t *s)
{
    s->bo_level = 0;
    s->bo_start_ms = 0;
    s->bo_dur_ms = 0;
    s->bo_active = 0;
}
/* Everything a lock or a recovery transition must clear. Idempotent.
 * Batch 3D Option A: keys, provisioning values, pending confirmation, flows,
 * the unlocked layout identity and the store workspace are cleared on every
 * call. Pending TX output is discarded only when leaving UNLOCKED: plaintext
 * responses (GET, LIST, VERIFY, WIPE/RECOVER codes) are produced only in that
 * state, and every exit from UNLOCKED runs this function before the state
 * changes. Output queued in any other state carries no plaintext, so it is
 * no longer truncated. Disconnect discards everything in the transport. */
static void clear_sensitive(vsess_t *s)
{
    const int had_plaintext = (s->state == VSESS_UNLOCKED);   /* before any change */
    vault_keys_lock();
    clear_prov(s);
    drop_pending(s);
    clear_aux(s);
    vl_secure_zero(s->ul_format_id, sizeof(s->ul_format_id));
    vl_secure_zero(s->ul_bind_tag, sizeof(s->ul_bind_tag));
    s->ul_begin_seq = 0;
    vault_store_clear_workspace(s->store);
    if (had_plaintext && s->clear_cb != NULL) {
        s->clear_cb(s->clear_ctx);       /* pending plaintext responses */
    }
}

/* Correction B: immediate, idempotent transition to RECOVERY_REQUIRED. */
static void enter_recovery(vsess_t *s)
{
    clear_sensitive(s);
    s->recovery_entries++;
    s->state = VSESS_RECOVERY_REQUIRED;
}

/* Keys cleared, pending data discarded, state settles to LOCKED/RECOVERY. */
static void do_lock(vsess_t *s)
{
    clear_sensitive(s);
    if (s->formatting) {        /* pause: stays FORMAT_INCOMPLETE until resumed */
        s->formatting = 0;
        vl_secure_zero(&s->vf, sizeof(s->vf));
        s->state = VSESS_RECOVERY_REQUIRED;
        return;
    }
    if (s->state != VSESS_RECOVERY_REQUIRED) {
        s->state = VSESS_LOCKED;
    }
}

static void check_idle(vsess_t *s, uint32_t now_ms)
{
    if (s->time_reliable &&
        (s->state == VSESS_UNLOCKED || s->state == VSESS_PROVISIONING_PENDING) &&
        (uint32_t)(now_ms - s->last_activity_ms) >= VSESS_IDLE_TIMEOUT_MS) {
        do_lock(s);
    }
}

/* Every command invalidates a pending confirmation. Unless keep_aux, it also
 * ends any META REPAIR / FORMAT AUTH flow (an intervening command). */
static int begin_cmd_keep(vsess_t *s, uint32_t now_ms, int keep_aux)
{
    if (s == NULL) {
        return VSESS_ERR_ARG;
    }
    check_idle(s, now_ms);
    drop_pending(s);
    if (!keep_aux) {
        clear_aux(s);
    }
    s->last_activity_ms = now_ms;
    return VSESS_OK;
}

static int begin_cmd(vsess_t *s, uint32_t now_ms)
{
    return begin_cmd_keep(s, now_ms, 0);
}

static int refresh(vsess_t *s)
{
    int rc = vm_scan(&s->be, &s->scan);
    return rc == VL_OK ? VSESS_OK : VL_E_BACKEND;
}

/* The layout still is the one that was unlocked (same format instance and
 * the same authenticated metadata binding). */
static int unlocked_matches(const vsess_t *s)
{
    return s->scan.state == VM_L_PROVISIONED &&
           vl_equal(s->scan.desc.format_id, s->ul_format_id, 8) &&
           s->scan.desc.begin_seq == s->ul_begin_seq &&
           vl_equal(s->scan.meta.bind_tag, s->ul_bind_tag, 32);
}

/*
 * Fresh layout scan plus the correction-B decision. Must not be called while
 * a FORMAT is running. Returns:
 *   VSESS_OK            layout healthy; RECOVERY_REQUIRED settles to LOCKED
 *   VL_E_BACKEND        a read failed: transient, NO state change, no lock
 *   VSESS_ERR_RECOVERY  persistent layout condition: enter_recovery() taken
 */
static int check_layout(vsess_t *s)
{
    if (refresh(s) != VSESS_OK) {
        return VL_E_BACKEND;
    }
    if (!layout_ok(s) ||
        (s->state == VSESS_UNLOCKED && !unlocked_matches(s))) {
        enter_recovery(s);
        return VSESS_ERR_RECOVERY;
    }
    if (s->state == VSESS_RECOVERY_REQUIRED) {
        s->state = VSESS_LOCKED;
    }
    return VSESS_OK;
}

static int need_unlocked(vsess_t *s)
{
    if (s->formatting) {
        return VSESS_ERR_BUSY;
    }
    if (s->state == VSESS_RECOVERY_REQUIRED) {
        return VSESS_ERR_RECOVERY;
    }
    if (s->state != VSESS_UNLOCKED) {
        return VSESS_ERR_STATE;
    }
    if (!vault_keys_is_unlocked()) {       /* defensive: never trust the flag alone */
        do_lock(s);
        return VSESS_ERR_STATE;
    }
    /* Correction B: every unlocked command re-checks the layout first. */
    return check_layout(s);
}

/*
 * Batch 3A confirmation binding. A fresh, complete snapshot: the layout scan,
 * both raw descriptor pages, both raw metadata copies and all 254 data-
 * presence classifications (with the format IDs of data-bearing cells), plus
 * the proven format-ID set (FORMAT AUTH) or the SHA-256 of M' (META REPAIR).
 * SHA-256 is the SDK's sha256_stream API. Also refreshes s->presence.
 * Returns VSESS_OK, VL_E_BACKEND (any read error: nothing may be written) or
 * VSESS_ERR_INTERNAL.
 */
static int bind_scan(vsess_t *s, vsess_op_t op, uint32_t target, uint8_t out[32])
{
    static const uint8_t domain[10] = {'V', 'O', 'S', '-', 'B', 'I', 'N', 'D', '-', '1'};
    static const uint8_t zero8[8] = {0};
    vm_scan_t sc;
    uint8_t dr[2][VL_PAGE], mr[2][VM_META_SIZE], b[16];
    sha256_ctx_t ctx;
    const uint8_t *fid = NULL;
    int rc = VSESS_OK, ok = 1;

    vl_secure_zero(out, 32);
    vl_secure_zero(&ctx, sizeof(ctx));
    vl_secure_zero(dr, sizeof(dr));
    vl_secure_zero(mr, sizeof(mr));
    if (vm_scan(&s->be, &sc) != VL_OK) {
        vl_secure_zero(&sc, sizeof(sc));
        return VL_E_BACKEND;
    }
    for (int c = 0; c < 2; c++) {
        if (vm_desc_read_raw(&s->be, c, dr[c]) != VL_OK ||
            vm_meta_read_raw(&s->be, c, mr[c]) != VL_OK) {
            rc = VL_E_BACKEND;
            goto out;
        }
    }
    if (sc.desc_copy >= 0) {
        fid = sc.desc.format_id;
    }
    if (vp_scan(&s->be, fid, s->store->verify, sizeof(s->store->verify),
                &s->presence) != VL_OK) {
        rc = VL_E_BACKEND;
        goto out;
    }
    if (sha256_stream_init(&ctx) != SHA_OK) {
        rc = VSESS_ERR_INTERNAL;
        goto out;
    }
    b[0] = (uint8_t)op;
    vl_put_be32(b + 1, target);
    b[5] = (uint8_t)sc.state;
    vl_put_be32(b + 6, sc.desc_copy >= 0 ? sc.desc.seq : 0u);
    ok = sha256_stream_update(&ctx, domain, sizeof(domain)) == SHA_OK &&
         sha256_stream_update(&ctx, b, 10) == SHA_OK &&
         sha256_stream_update(&ctx, fid != NULL ? fid : zero8, 8) == SHA_OK &&
         sha256_stream_update(&ctx, &dr[0][0], sizeof(dr)) == SHA_OK &&
         sha256_stream_update(&ctx, &mr[0][0], sizeof(mr)) == SHA_OK &&
         sha256_stream_update(&ctx, s->presence.cls, VP_CELLS) == SHA_OK &&
         sha256_stream_update(&ctx, &s->presence.fid[0][0],
                              sizeof(s->presence.fid)) == SHA_OK;
    if (ok && op == VSESS_OP_FORMAT_AUTH) {
        vl_put_be32(b, s->fa_nproven);
        ok = sha256_stream_update(&ctx, b, 4) == SHA_OK &&
             sha256_stream_update(&ctx, &s->fa_proven[0][0],
                                  s->fa_nproven * 8u) == SHA_OK;
    }
    if (ok && op == VSESS_OP_REPAIR) {
        ok = sha256_stream_update(&ctx, s->rp_mdigest, 32) == SHA_OK;
    }
    if (!ok || sha256_stream_final(&ctx, out) != SHA_OK) {
        vl_secure_zero(out, 32);
        rc = VSESS_ERR_INTERNAL;
    }
out:
    vl_secure_zero(&ctx, sizeof(ctx));
    vl_secure_zero(&sc, sizeof(sc));
    vl_secure_zero(dr, sizeof(dr));
    vl_secure_zero(mr, sizeof(mr));
    vl_secure_zero(b, sizeof(b));
    return rc;
}

/* Recompute the snapshot and compare. 304 (VSESS_ERR_CONFIRM) on any change. */
static int verify_bind(vsess_t *s, vsess_op_t op, uint32_t target,
                       const uint8_t expect[32])
{
    uint8_t now_d[32];
    int rc = bind_scan(s, op, target, now_d);
    if (rc == VSESS_OK && !vl_equal(now_d, expect, 32)) {
        rc = VSESS_ERR_CONFIRM;
    }
    vl_secure_zero(now_d, sizeof(now_d));
    return rc;
}

/*
 * Layout check for the META REPAIR / FORMAT AUTH flows. A session that is
 * ALREADY in RECOVERY_REQUIRED keeps its flow (the flow is the recovery
 * action); keys stay locked and nothing else is retained. A NEW transition
 * into recovery (from LOCKED) still runs enter_recovery(), which ends the
 * flow; the caller then sees aux cleared and refuses. Read errors are
 * transient and change nothing.
 */
static int check_layout_flow(vsess_t *s)
{
    if (s->state != VSESS_RECOVERY_REQUIRED) {
        return check_layout(s);
    }
    if (refresh(s) != VSESS_OK) {
        return VL_E_BACKEND;
    }
    vault_keys_lock();
    if (layout_ok(s)) {
        s->state = VSESS_LOCKED;
        return VSESS_OK;
    }
    return VSESS_ERR_RECOVERY;
}
/* PROV policy (D4): every cell must be positively empty. */
static int prov_presence_ok(vsess_t *s)
{
    if (vp_scan(&s->be, s->scan.desc_copy >= 0 ? s->scan.desc.format_id : NULL,
                s->store->verify, sizeof(s->store->verify),
                &s->presence) != VL_OK) {
        return VL_E_BACKEND;
    }
    if (vp_has_unknown(&s->presence)) {
        return VSESS_ERR_AREA_UNKNOWN;
    }
    if (!vp_all_empty(&s->presence)) {
        return VSESS_ERR_DATA_PRESENT;
    }
    return VSESS_OK;
}

static int repair_layout_ok(const vsess_t *s)
{
    vm_layout_t l = s->scan.state;
    return s->scan.desc_copy >= 0 && s->scan.desc.state == VM_DESC_COMPLETE &&
           (l == VM_L_UNPROVISIONED || l == VM_L_PROVISIONED ||
            l == VM_L_META_INVALID || l == VM_L_META_MISMATCH ||
            l == VM_L_META_CONFLICT);
}

static int fa_layout_ok(const vsess_t *s)
{
    vm_layout_t l = s->scan.state;
    return l == VM_L_UNFORMATTED || l == VM_L_FMT_CONFLICT ||
           l == VM_L_META_INVALID || l == VM_L_META_MISMATCH ||
           l == VM_L_META_CONFLICT || l == VM_L_UNPROVISIONED ||
           l == VM_L_PROVISIONED;
}

/* Install keys derived from a SUPPLIED master/salt pair. The caller must call
 * vault_keys_lock() on every exit; the session never becomes UNLOCKED. */
static int install_candidate(const uint8_t *master32, const uint8_t *salt32,
                             uint8_t verifier[32])
{
    if (vault_keys_create_verifier(master32, 32, salt32, 32, verifier, 32) != 0 ||
        vault_keys_unlock(master32, 32, salt32, 32, verifier, 32) != 0) {
        vault_keys_lock();
        return VSESS_ERR_INTERNAL;
    }
    return VSESS_OK;
}
int vsess_init(vsess_t *s, vault_store_t *store, const vault_backend_t *be,
               vf_entropy_fn entropy, void *entropy_ctx, int time_reliable,
               uint32_t now_ms)
{
    int rc;
    if (s == NULL || store == NULL || be == NULL || entropy == NULL) {
        return VSESS_ERR_ARG;
    }
    vl_secure_zero(s, sizeof(*s));
    if (vault_store_init(store, be) != VAULT_STORE_OK) {
        return VSESS_ERR_ARG;
    }
    s->store = store;
    s->be = *be;
    s->entropy = entropy;
    s->entropy_ctx = entropy_ctx;
    s->time_reliable = time_reliable;
    s->last_activity_ms = now_ms;
    vault_keys_lock();
    s->state = VSESS_RECOVERY_REQUIRED;      /* until the layout is known good */
    rc = check_layout(s);
    /* A read error leaves the (locked) unknown state; the next STATUS,
     * UNLOCK or PROV BEGIN scans again. */
    return rc == VL_E_BACKEND ? rc : VSESS_OK;
}

int vsess_set_clear_cb(vsess_t *s, void (*cb)(void *ctx), void *ctx)
{
    if (s == NULL) {
        return VSESS_ERR_ARG;
    }
    s->clear_cb = cb;
    s->clear_ctx = cb != NULL ? ctx : NULL;
    return VSESS_OK;
}

void vsess_disconnect(vsess_t *s)
{
    if (s == NULL) {
        return;
    }
    do_lock(s);
    backoff_reset(s);                    /* D7: reset on disconnect */
}

void vsess_tick(vsess_t *s, uint32_t now_ms)
{
    int r;
    if (s == NULL) {
        return;
    }
    check_idle(s, now_ms);
    if (!s->formatting) {
        return;
    }
    r = vf_step(&s->vf, VF_STEP_UNITS);
    if (r == 0) {
        return;
    }
    s->formatting = 0;
    s->last_format_error = r < 0 ? r : 0;
    vl_secure_zero(&s->vf, sizeof(s->vf));
    s->state = VSESS_RECOVERY_REQUIRED;  /* LOCKED only once a scan proves it */
    (void)check_layout(s);
}

int vsess_touch(vsess_t *s, uint32_t now_ms)
{
    return begin_cmd(s, now_ms);
}

int vsess_status(vsess_t *s, uint32_t now_ms, vsess_status_t *out)
{
    int rc = begin_cmd(s, now_ms);
    if (rc != VSESS_OK) {
        return rc;
    }
    if (out == NULL) {
        return VSESS_ERR_ARG;
    }
    vl_secure_zero(out, sizeof(*out));
    out->last_format_error = s->last_format_error;
    out->state = s->state;
    out->aux = s->aux;
    out->backoff_active = backoff_active(s, now_ms);
    if (s->formatting) {
        out->layout = VM_L_FORMAT_INCOMPLETE;
        out->formatting = 1;
        out->progress = vf_progress(&s->vf);
        return VSESS_OK;
    }
    rc = check_layout(s);
    if (rc == VL_E_BACKEND) {
        return rc;                       /* transient: state unchanged */
    }
    out->state = s->state;
    out->layout = s->scan.state;
    return VSESS_OK;
}

int vsess_lock(vsess_t *s, uint32_t now_ms)
{
    int rc = begin_cmd(s, now_ms);
    if (rc != VSESS_OK) {
        return rc;
    }
    do_lock(s);
    return VSESS_OK;
}

/* ---------------- provisioning and unlock ---------------- */

int vsess_prov_begin(vsess_t *s, uint32_t now_ms, const uint8_t *vault_id16,
                     const uint8_t *salt32)
{
    int rc = begin_cmd(s, now_ms);
    if (rc != VSESS_OK) {
        return rc;
    }
    if (vault_id16 == NULL || salt32 == NULL) {
        return VSESS_ERR_ARG;
    }
    if (s->formatting) {
        return VSESS_ERR_BUSY;
    }
    if (s->state != VSESS_LOCKED && s->state != VSESS_RECOVERY_REQUIRED) {
        return VSESS_ERR_STATE;
    }
    rc = check_layout(s);                      /* RECOVERY -> LOCKED if healthy */
    if (rc != VSESS_OK) {
        return rc;
    }
    if (s->scan.state != VM_L_UNPROVISIONED) {
        return VSESS_ERR_STATE;                /* already provisioned */
    }
    rc = prov_presence_ok(s);                  /* D4: refuse if data or unknown */
    if (rc != VSESS_OK) {
        return rc;
    }
    for (uint32_t i = 0; i < 16; i++) {
        s->pv_vault_id[i] = vault_id16[i];
    }
    for (uint32_t i = 0; i < 32; i++) {
        s->pv_salt[i] = salt32[i];
    }
    s->state = VSESS_PROVISIONING_PENDING;
    return VSESS_OK;
}

int vsess_prov_cancel(vsess_t *s, uint32_t now_ms)
{
    int rc = begin_cmd(s, now_ms);
    if (rc != VSESS_OK) {
        return rc;
    }
    if (s->state != VSESS_PROVISIONING_PENDING) {
        return VSESS_ERR_STATE;
    }
    clear_prov(s);
    s->state = VSESS_LOCKED;
    return VSESS_OK;
}

int vsess_prov_secret(vsess_t *s, uint32_t now_ms, const uint8_t *master32)
{
    uint8_t verifier[VAULT_KEYS_VERIFIER_SIZE];
    uint8_t ctx[VM_BIND_CTX_MAX];
    vm_meta_t m;
    uint32_t n;
    int rc;

    rc = begin_cmd(s, now_ms);
    if (rc != VSESS_OK) {
        return rc;
    }
    if (s->state != VSESS_PROVISIONING_PENDING) {
        return VSESS_ERR_STATE;
    }
    if (master32 == NULL) {
        return VSESS_ERR_ARG;
    }
    if (backoff_active(s, now_ms)) {
        return VSESS_ERR_RETRY;
    }
    /* From here every path ends LOCKED (or RECOVERY_REQUIRED if the layout
     * turned out broken) with pending data cleared. */
    rc = check_layout(s);
    if (rc == VSESS_OK && s->scan.state != VM_L_UNPROVISIONED) {
        rc = VSESS_ERR_STATE;
    }
    if (rc == VSESS_OK) {
        rc = prov_presence_ok(s);
    }
    if (rc != VSESS_OK) {
        goto fail;
    }
    rc = vault_keys_create_verifier(master32, 32, s->pv_salt, 32, verifier, 32);
    if (rc != 0) {
        rc = VSESS_ERR_INTERNAL;
        goto fail;
    }
    rc = vault_keys_unlock(master32, 32, s->pv_salt, 32, verifier, 32);
    if (rc != 0) {
        rc = VSESS_ERR_INTERNAL;
        goto fail;
    }
    vl_secure_zero(&m, sizeof(m));
    m.provisioned = 1;
    m.kdf_ver = VM_KDF_VERSION;
    m.store_ver = VM_STORE_VERSION;
    m.seq = s->scan.meta.seq + 1u;
    for (uint32_t i = 0; i < 16; i++) {
        m.vault_id[i] = s->pv_vault_id[i];
    }
    for (uint32_t i = 0; i < 32; i++) {
        m.salt[i] = s->pv_salt[i];
        m.verifier[i] = verifier[i];
    }
    for (uint32_t i = 0; i < 8; i++) {
        m.format_id[i] = s->scan.desc.format_id[i];
    }
    m.begin_seq = s->scan.desc.begin_seq;
    n = vm_binding_context(&m, ctx, sizeof(ctx));
    if (n == 0 ||
        vault_keys_create_binding(ctx, n, m.bind_tag, sizeof(m.bind_tag)) != 0) {
        rc = VSESS_ERR_INTERNAL;
        goto fail;
    }
    rc = vm_meta_write(&s->be, vm_next_meta_copy(&s->scan), &m);
    if (rc != VL_OK) {
        goto fail;                       /* BACKEND / VERIFY pass through */
    }
    rc = check_layout(s);
    if (rc != VSESS_OK || s->scan.state != VM_L_PROVISIONED ||
        !vl_equal(s->scan.meta.verifier, verifier, 32) ||
        !vl_equal(s->scan.meta.bind_tag, m.bind_tag, 32)) {
        rc = VF_ERR_INDETERMINATE;
        goto fail;
    }
    rc = VSESS_OK;
fail:
    vl_secure_zero(verifier, sizeof(verifier));
    vl_secure_zero(&m, sizeof(m));
    vl_secure_zero(ctx, sizeof(ctx));
    vault_keys_lock();
    clear_prov(s);
    vault_store_clear_workspace(s->store);
    if (s->state != VSESS_RECOVERY_REQUIRED) {
        s->state = VSESS_LOCKED;         /* provisioning always ends locked */
    }
    return rc;
}

int vsess_unlock(vsess_t *s, uint32_t now_ms, const uint8_t *master32)
{
    uint8_t ctx[VM_BIND_CTX_MAX];
    uint32_t n;
    int rc;

    rc = begin_cmd(s, now_ms);
    if (rc != VSESS_OK) {
        return rc;
    }
    if (master32 == NULL) {
        return VSESS_ERR_ARG;
    }
    if (backoff_active(s, now_ms)) {
        return VSESS_ERR_RETRY;
    }
    if (s->formatting) {
        return VSESS_ERR_BUSY;
    }
    if (s->state != VSESS_LOCKED && s->state != VSESS_RECOVERY_REQUIRED) {
        return VSESS_ERR_STATE;
    }
    rc = check_layout(s);                      /* RECOVERY -> LOCKED if healthy */
    if (rc != VSESS_OK) {
        return rc;
    }
    if (s->scan.state != VM_L_PROVISIONED) {
        return VSESS_ERR_NOT_PROV;
    }
    rc = vault_keys_unlock(master32, 32, s->scan.meta.salt, 32,
                           s->scan.meta.verifier, 32);
    if (rc != 0) {
        vault_keys_lock();
        if (rc == VAULT_KEYS_ERR_VERIFY) {
            backoff_fail(s, now_ms);
            return VSESS_ERR_UNLOCK;
        }
        return VSESS_ERR_INTERNAL;
    }
    n = vm_binding_context(&s->scan.meta, ctx, sizeof(ctx));
    rc = n == 0 ? VSESS_ERR_INTERNAL
               : vault_keys_verify_binding(ctx, n, s->scan.meta.bind_tag, 32);
    vl_secure_zero(ctx, sizeof(ctx));
    if (rc != 0) {                        /* binding mismatch: same generic failure */
        vault_keys_lock();
        if (rc == VAULT_KEYS_ERR_VERIFY) {
            backoff_fail(s, now_ms);
            return VSESS_ERR_UNLOCK;
        }
        return VSESS_ERR_INTERNAL;
    }
    rc = vault_store_set_format(s->store, s->scan.desc.format_id);
    if (rc != 0) {
        vault_keys_lock();
        return VSESS_ERR_INTERNAL;
    }
    for (uint32_t i = 0; i < 8; i++) {
        s->ul_format_id[i] = s->scan.desc.format_id[i];
    }
    for (uint32_t i = 0; i < 32; i++) {
        s->ul_bind_tag[i] = s->scan.meta.bind_tag[i];
    }
    s->ul_begin_seq = s->scan.desc.begin_seq;
    s->state = VSESS_UNLOCKED;
    backoff_reset(s);                    /* D7: reset on successful authentication */
    return VSESS_OK;
}

/* ---------------- data commands ---------------- */

int vsess_store(vsess_t *s, uint32_t now_ms, uint32_t slot,
                const uint8_t *data, uint32_t len, uint32_t *generation)
{
    int rc = begin_cmd(s, now_ms);
    if (generation != NULL) {
        *generation = 0;
    }
    if (rc != VSESS_OK) {
        return rc;
    }
    rc = need_unlocked(s);
    if (rc != VSESS_OK) {
        return rc;
    }
    if (len > VSESS_MAX_DATA) {
        return VAULT_STORE_ERR_TOO_LARGE;
    }
    return vault_store_put(s->store, slot, data, len, generation);
}

int vsess_get(vsess_t *s, uint32_t now_ms, uint32_t slot, uint8_t *out,
              uint32_t cap, uint32_t *len, uint32_t *generation,
              uint32_t *flags)
{
    int rc;
    if (out != NULL) {
        vl_secure_zero(out, cap);
    }
    rc = begin_cmd(s, now_ms);
    if (rc != VSESS_OK) {
        return rc;
    }
    rc = need_unlocked(s);
    if (rc != VSESS_OK) {
        return rc;
    }
    return vault_store_get(s->store, slot, out, cap, len, generation, flags);
}

int vsess_list(vsess_t *s, uint32_t now_ms, uint32_t page,
               vsess_list_entry_t *entries, uint32_t *count)
{
    int rc = begin_cmd(s, now_ms);
    if (count != NULL) {
        *count = 0;
    }
    if (rc != VSESS_OK) {
        return rc;
    }
    if (entries == NULL || count == NULL || page >= VSESS_LIST_PAGES) {
        return VSESS_ERR_ARG;
    }
    rc = need_unlocked(s);
    if (rc != VSESS_OK) {
        return rc;
    }
    for (uint32_t i = 0; i < VSESS_LIST_PAGE_SLOTS; i++) {
        vault_slot_info_t info;
        uint32_t slot = page * VSESS_LIST_PAGE_SLOTS + i;
        if (slot >= VAULT_STORE_MAX_SLOTS) {
            break;
        }
        rc = vault_store_slot_info(s->store, slot, &info);
        if (rc != 0) {
            *count = 0;
            return rc;
        }
        entries[*count].slot = slot;
        entries[*count].state = info.state;
        entries[*count].generation = info.g_valid;
        (*count)++;
    }
    return VSESS_OK;
}

int vsess_verify_slot(vsess_t *s, uint32_t now_ms, uint32_t slot,
                      vault_slot_info_t *info)
{
    int rc = begin_cmd(s, now_ms);
    if (rc != VSESS_OK) {
        return rc;
    }
    if (info == NULL) {
        return VSESS_ERR_ARG;
    }
    rc = need_unlocked(s);
    if (rc != VSESS_OK) {
        return rc;
    }
    return vault_store_slot_info(s->store, slot, info);
}

int vsess_verify_all(vsess_t *s, uint32_t now_ms, vsess_verify_summary_t *sum)
{
    int rc = begin_cmd(s, now_ms);
    if (rc != VSESS_OK) {
        return rc;
    }
    if (sum == NULL) {
        return VSESS_ERR_ARG;
    }
    vl_secure_zero(sum, sizeof(*sum));
    rc = need_unlocked(s);
    if (rc != VSESS_OK) {
        return rc;
    }
    for (uint32_t slot = 0; slot < VAULT_STORE_MAX_SLOTS; slot++) {
        vault_slot_info_t info;
        rc = vault_store_slot_info(s->store, slot, &info);
        if (rc != 0) {
            return rc;
        }
        sum->checked++;
        if (info.state == VAULT_SLOT_BLANK || info.state == VAULT_SLOT_SINGLE ||
            info.state == VAULT_SLOT_REDUNDANT || info.state == VAULT_SLOT_DUP) {
            sum->ok++;
        } else {
            if (sum->problems == 0) {
                sum->first_problem_slot = slot;
                sum->first_problem_state = info.state;
            }
            sum->problems++;
        }
    }
    return VSESS_OK;
}

/* ---------------- two-step destructive commands ---------------- */

static uint32_t make_code(vsess_t *s, uint32_t now_ms, vsess_op_t op,
                          uint32_t target)
{
    uint8_t b[13];
    s->counter++;
    vl_put_be32(b, s->counter);
    vl_put_be32(b + 4, now_ms);
    b[8] = (uint8_t)op;
    vl_put_be32(b + 9, target);
    return vl_crc32(b, sizeof(b));
}

static int issue_with(vsess_t *s, uint32_t now_ms, vsess_op_t op,
                      uint32_t target, const uint8_t digest[32], uint32_t *code)
{
    if (code == NULL) {
        return VSESS_ERR_ARG;
    }
    s->pend_op = op;
    s->pend_target = target;
    s->pend_issued_ms = now_ms;
    for (uint32_t i = 0; i < 32; i++) {
        s->pend_digest[i] = digest[i];
    }
    s->pend_code = make_code(s, now_ms, op, target);
    *code = s->pend_code;
    return VSESS_OK;
}

/* Snapshot the full state, then issue a code bound to it. */
static int issue(vsess_t *s, uint32_t now_ms, vsess_op_t op, uint32_t target,
                 uint32_t *code)
{
    uint8_t d[32];
    int rc;
    if (code == NULL) {
        return VSESS_ERR_ARG;
    }
    rc = bind_scan(s, op, target, d);
    if (rc == VSESS_OK) {
        rc = issue_with(s, now_ms, op, target, d, code);
    }
    vl_secure_zero(d, sizeof(d));
    return rc;
}

int vsess_format_request(vsess_t *s, uint32_t now_ms, uint32_t *code)
{
    int rc = begin_cmd(s, now_ms);
    if (rc != VSESS_OK) {
        return rc;
    }
    if (s->formatting) {
        return VSESS_ERR_BUSY;
    }
    if (s->state != VSESS_LOCKED && s->state != VSESS_RECOVERY_REQUIRED) {
        return VSESS_ERR_STATE;
    }
    rc = check_layout(s);                      /* a broken layout enters recovery */
    if (rc == VL_E_BACKEND) {
        return rc;
    }
    if (!vf_format_allowed(s->scan.state)) {
        return VSESS_ERR_STATE;            /* healthy, incomplete (use RESUME) or unsupported */
    }
    {
        uint8_t d[32];
        if (code == NULL) {
            return VSESS_ERR_ARG;
        }
        rc = bind_scan(s, VSESS_OP_FORMAT, 0, d);
        if (rc == VSESS_OK && vp_has_unknown(&s->presence)) {
            rc = VSESS_ERR_AREA_UNKNOWN;       /* D2/D4: unknown never counts as empty */
        } else if (rc == VSESS_OK && !vp_all_empty(&s->presence)) {
            rc = VSESS_ERR_AUTH_REQUIRED;      /* data present: FORMAT AUTH or META REPAIR */
        }
        if (rc == VSESS_OK) {
            rc = issue_with(s, now_ms, VSESS_OP_FORMAT, 0, d, code);
        }
        vl_secure_zero(d, sizeof(d));
        return rc;
    }
}

int vsess_format_resume_request(vsess_t *s, uint32_t now_ms, uint32_t *code)
{
    int rc = begin_cmd(s, now_ms);
    if (rc != VSESS_OK) {
        return rc;
    }
    if (s->formatting) {
        return VSESS_ERR_BUSY;
    }
    if (s->state != VSESS_LOCKED && s->state != VSESS_RECOVERY_REQUIRED) {
        return VSESS_ERR_STATE;
    }
    rc = check_layout(s);
    if (rc == VL_E_BACKEND) {
        return rc;
    }
    if (s->scan.state != VM_L_FORMAT_INCOMPLETE) {
        return VSESS_ERR_STATE;
    }
    return issue(s, now_ms, VSESS_OP_RESUME, 0, code);
}

int vsess_wipe_request_slot(vsess_t *s, uint32_t now_ms, uint32_t slot,
                            uint32_t *code)
{
    int rc = begin_cmd(s, now_ms);
    if (rc != VSESS_OK) {
        return rc;
    }
    rc = need_unlocked(s);
    if (rc != VSESS_OK) {
        return rc;
    }
    if (slot >= VAULT_STORE_MAX_SLOTS) {
        return VAULT_STORE_ERR_SLOT;
    }
    return issue(s, now_ms, VSESS_OP_WIPE_SLOT, slot, code);
}

int vsess_wipe_request_vault(vsess_t *s, uint32_t now_ms, uint32_t *code)
{
    int rc = begin_cmd(s, now_ms);
    if (rc != VSESS_OK) {
        return rc;
    }
    rc = need_unlocked(s);
    if (rc != VSESS_OK) {
        return rc;
    }
    {
        uint8_t d[32];
        if (code == NULL) {
            return VSESS_ERR_ARG;
        }
        rc = bind_scan(s, VSESS_OP_WIPE_VAULT, 0, d);
        if (rc == VSESS_OK && vp_has_unknown(&s->presence)) {
            rc = VSESS_ERR_AREA_UNKNOWN;       /* DISCARD those slots first */
        } else if (rc == VSESS_OK && s->presence.n_v1 != 0) {
            rc = VSESS_ERR_UNPROVABLE;
        } else if (rc == VSESS_OK && s->presence.n_foreign != 0) {
            rc = VSESS_ERR_AUTH_REQUIRED;      /* foreign data is not this vault's */
        }
        if (rc == VSESS_OK) {
            rc = issue_with(s, now_ms, VSESS_OP_WIPE_VAULT, 0, d, code);
        }
        vl_secure_zero(d, sizeof(d));
        return rc;
    }
}

int vsess_recover_request(vsess_t *s, uint32_t now_ms, vsess_op_t op,
                          uint32_t slot, uint32_t *code)
{
    vault_slot_info_t info;
    int rc = begin_cmd(s, now_ms);
    if (rc != VSESS_OK) {
        return rc;
    }
    if (op != VSESS_OP_DISCARD && op != VSESS_OP_KEEP0 && op != VSESS_OP_KEEP1) {
        return VSESS_ERR_ARG;
    }
    rc = need_unlocked(s);
    if (rc != VSESS_OK) {
        return rc;
    }
    rc = vault_store_slot_info(s->store, slot, &info);
    if (rc != 0) {
        return rc;
    }
    if (op == VSESS_OP_DISCARD) {
        if (info.state != VAULT_SLOT_DEGRADED && info.state != VAULT_SLOT_TAMPER &&
            info.state != VAULT_SLOT_AUTHFAIL && info.state != VAULT_SLOT_CORRUPT) {
            return VSESS_ERR_STATE;
        }
    } else if (info.state != VAULT_SLOT_CONFLICT) {
        return VSESS_ERR_STATE;
    }
    return issue(s, now_ms, op, slot, code);
}

static int start_format(vsess_t *s, uint32_t now_ms, int resume, int healthy)
{
    int rc;
    enter_recovery(s);                   /* keys, pending data and TX cleared */
    s->last_format_error = 0;
    if (resume) {
        rc = vf_resume(&s->vf, &s->be);
    } else {
        rc = vf_begin(&s->vf, &s->be, s->entropy, s->entropy_ctx, now_ms, healthy);
    }
    if (rc == VF_ERR_STATE) {
        vl_secure_zero(&s->vf, sizeof(s->vf));
        (void)check_layout(s);           /* layout changed since REQUEST */
        return VSESS_ERR_STATE;
    }
    if (rc != VF_OK && s->vf.phase != VF_MARKERS) {
        /* The IN_PROGRESS descriptor may or may not have landed. */
        vl_secure_zero(&s->vf, sizeof(s->vf));
        (void)check_layout(s);           /* stays RECOVERY_REQUIRED unless healthy */
        return rc;
    }
    s->formatting = 1;
    s->state = VSESS_RECOVERY_REQUIRED;
    return VSESS_OK;
}

int vsess_confirm(vsess_t *s, uint32_t now_ms, vsess_confirm_kind_t kind,
                  uint32_t code)
{
    vsess_op_t op;
    uint32_t target, issued, expect;
    uint8_t dig[32];
    int rc, kind_ok = 0, fa_ready;

    if (s == NULL) {
        return VSESS_ERR_ARG;
    }
    check_idle(s, now_ms);
    op = s->pend_op;
    target = s->pend_target;
    issued = s->pend_issued_ms;
    expect = s->pend_code;
    for (uint32_t i = 0; i < 32; i++) {
        dig[i] = s->pend_digest[i];
    }
    fa_ready = s->aux == VSESS_AUX_FA_READY && op == VSESS_OP_FORMAT_AUTH;
    drop_pending(s);                       /* single use, wrong code included */
    if (!fa_ready) {
        clear_aux(s);                      /* any other flow ends here */
    }
    s->last_activity_ms = now_ms;
    rc = VSESS_ERR_CONFIRM;
    if (op == VSESS_OP_NONE) {
        goto out;
    }
    switch (kind) {
    case VSESS_CONFIRM_FORMAT:
        kind_ok = op == VSESS_OP_FORMAT || op == VSESS_OP_RESUME ||
                  (op == VSESS_OP_FORMAT_AUTH && fa_ready);
        break;
    case VSESS_CONFIRM_WIPE:
        kind_ok = op == VSESS_OP_WIPE_SLOT || op == VSESS_OP_WIPE_VAULT; break;
    case VSESS_CONFIRM_RECOVER:
        kind_ok = op == VSESS_OP_DISCARD || op == VSESS_OP_KEEP0 ||
                  op == VSESS_OP_KEEP1; break;
    default: break;
    }
    if (!kind_ok || code != expect ||
        (uint32_t)(now_ms - issued) > VSESS_CONFIRM_TTL_MS) {
        goto out;
    }
    if (s->formatting) {
        rc = VSESS_ERR_BUSY;
        goto out;
    }
    switch (op) {
    case VSESS_OP_FORMAT:
    case VSESS_OP_RESUME:
    case VSESS_OP_FORMAT_AUTH:
        if (s->state != VSESS_LOCKED && s->state != VSESS_RECOVERY_REQUIRED) {
            rc = VSESS_ERR_STATE;
            break;
        }
        rc = verify_bind(s, op, target, dig);          /* 304 on any change */
        if (rc == VSESS_OK) {
            rc = start_format(s, now_ms, op == VSESS_OP_RESUME,
                              op == VSESS_OP_FORMAT_AUTH);
        }
        break;
    case VSESS_OP_WIPE_SLOT:
    case VSESS_OP_WIPE_VAULT:
    case VSESS_OP_DISCARD:
    case VSESS_OP_KEEP0:
    case VSESS_OP_KEEP1:
        rc = need_unlocked(s);
        if (rc == VSESS_OK) {
            rc = verify_bind(s, op, target, dig);
        }
        if (rc != VSESS_OK) {
            break;
        }
        if (op == VSESS_OP_WIPE_SLOT) {
            rc = vault_store_wipe_slot(s->store, target);
        } else if (op == VSESS_OP_WIPE_VAULT) {
            rc = start_format(s, now_ms, 0, 1);
        } else if (op == VSESS_OP_DISCARD) {
            rc = vault_store_recover_discard(s->store, target);
        } else {
            rc = vault_store_recover_keep(s->store, target,
                                          op == VSESS_OP_KEEP0 ? 0u : 1u);
        }
        break;
    default:
        rc = VSESS_ERR_CONFIRM;
        break;
    }
out:
    if (fa_ready) {
        clear_aux(s);
    }
    vl_secure_zero(dig, sizeof(dig));
    return rc;
}

/* ---------------- Batch 3A: META REPAIR ---------------- */

int vsess_repair_begin(vsess_t *s, uint32_t now_ms, const uint8_t *vault_id16,
                       const uint8_t *salt32)
{
    int rc = begin_cmd(s, now_ms);           /* a new flow replaces any other */
    if (rc != VSESS_OK) {
        return rc;
    }
    if (vault_id16 == NULL || salt32 == NULL) {
        return VSESS_ERR_ARG;
    }
    if (s->formatting) {
        return VSESS_ERR_BUSY;
    }
    if (s->state != VSESS_LOCKED && s->state != VSESS_RECOVERY_REQUIRED) {
        return VSESS_ERR_STATE;                /* never while UNLOCKED */
    }
    rc = check_layout(s);
    if (rc == VL_E_BACKEND) {
        return rc;
    }
    if (!repair_layout_ok(s)) {
        return VSESS_ERR_STATE;
    }
    for (uint32_t i = 0; i < 16; i++) {
        s->aux_vault_id[i] = vault_id16[i];
    }
    for (uint32_t i = 0; i < 32; i++) {
        s->aux_salt[i] = salt32[i];
    }
    s->aux = VSESS_AUX_MR_BEGUN;
    s->aux_issued_ms = now_ms;
    return VSESS_OK;
}

int vsess_repair_secret(vsess_t *s, uint32_t now_ms, const uint8_t *master32,
                        int *noop, uint32_t *code)
{
    uint8_t verifier[32], ctx[VM_BIND_CTX_MAX], raw[VM_META_SIZE], d[32];
    sha256_ctx_t h;
    vm_meta_t m;
    uint32_t n;
    int rc, found = 0;

    vl_secure_zero(&m, sizeof(m));
    vl_secure_zero(&h, sizeof(h));
    vl_secure_zero(verifier, sizeof(verifier));
    vl_secure_zero(ctx, sizeof(ctx));
    vl_secure_zero(raw, sizeof(raw));
    vl_secure_zero(d, sizeof(d));
    if (noop != NULL) {
        *noop = 0;
    }
    if (code != NULL) {
        *code = 0;
    }
    rc = begin_cmd_keep(s, now_ms, 1);
    if (rc != VSESS_OK) {
        return rc;
    }
    if (master32 == NULL || noop == NULL || code == NULL) {
        return VSESS_ERR_ARG;
    }
    if (s->aux != VSESS_AUX_MR_BEGUN || !aux_fresh(s, now_ms)) {
        clear_aux(s);
        return VSESS_ERR_STATE;
    }
    if (backoff_active(s, now_ms)) {
        return VSESS_ERR_RETRY;                /* flow kept; not counted */
    }
    if (s->formatting) {
        clear_aux(s);
        return VSESS_ERR_BUSY;
    }
    rc = check_layout_flow(s);
    if (rc == VL_E_BACKEND) {
        return rc;                             /* transient: flow kept, not counted */
    }
    if (s->aux != VSESS_AUX_MR_BEGUN || !repair_layout_ok(s)) {
        clear_aux(s);
        return VSESS_ERR_STATE;
    }
    for (int c = 0; c < 2; c++) {
        if (vm_meta_read_raw(&s->be, c, raw) != VL_OK) {
            rc = VL_E_BACKEND;
            goto out;
        }
        if (vm_meta_raw_kind(raw) == VM_RAW_UNSUP) {
            clear_aux(s);                      /* never overwrite an unsupported copy */
            rc = VSESS_ERR_STATE;
            goto out;
        }
    }
    /* Already healthy? The stored metadata authenticates under this secret. */
    if (s->scan.state == VM_L_PROVISIONED) {
        int vr = vault_keys_unlock(master32, 32, s->scan.meta.salt, 32,
                                   s->scan.meta.verifier, 32);
        if (vr == 0) {
            n = vm_binding_context(&s->scan.meta, ctx, sizeof(ctx));
            vr = n == 0 ? -1 : vault_keys_verify_binding(ctx, n, s->scan.meta.bind_tag, 32);
        }
        vault_keys_lock();
        if (vr == 0) {
            clear_aux(s);
            backoff_reset(s);
            *noop = 1;
            rc = VSESS_OK;
            goto out;
        }
    }
    /* Proof: the supplied secret must authenticate a current-format record. */
    rc = install_candidate(master32, s->aux_salt, verifier);
    if (rc != VSESS_OK) {
        goto out;
    }
    rc = vault_store_proof_find(s->store, s->scan.desc.format_id, &found);
    if (rc != VAULT_STORE_OK) {
        rc = rc == VAULT_STORE_ERR_BACKEND ? VL_E_BACKEND : VSESS_ERR_INTERNAL;
        goto out;
    }
    if (!found) {
        vault_keys_lock();
        clear_aux(s);
        backoff_fail(s, now_ms);
        rc = VSESS_ERR_PROOF;                  /* generic: wrong secret or no record */
        goto out;
    }
    /* Deterministic M': seq = 2, supplied identity, current descriptor binding. */
    m.provisioned = 1;
    m.kdf_ver = VM_KDF_VERSION;
    m.store_ver = VM_STORE_VERSION;
    m.seq = VR_REPAIR_SEQ;
    for (uint32_t i = 0; i < 16; i++) {
        m.vault_id[i] = s->aux_vault_id[i];
    }
    for (uint32_t i = 0; i < 32; i++) {
        m.salt[i] = s->aux_salt[i];
        m.verifier[i] = verifier[i];
    }
    for (uint32_t i = 0; i < 8; i++) {
        m.format_id[i] = s->scan.desc.format_id[i];
    }
    m.begin_seq = s->scan.desc.begin_seq;
    n = vm_binding_context(&m, ctx, sizeof(ctx));
    if (n == 0 || vault_keys_create_binding(ctx, n, m.bind_tag, 32) != 0) {
        rc = VSESS_ERR_INTERNAL;
        goto out;
    }
    vault_keys_lock();
    backoff_reset(s);                          /* successful proof */
    s->rp_meta = m;
    vm_meta_build_raw(&m, raw);
    if (sha256_stream_init(&h) != SHA_OK ||
        sha256_stream_update(&h, raw, VM_META_SIZE) != SHA_OK ||
        sha256_stream_final(&h, s->rp_mdigest) != SHA_OK) {
        clear_aux(s);
        rc = VSESS_ERR_INTERNAL;
        goto out;
    }
    for (int c = 0; c < 2; c++) {
        if (vm_desc_read_raw(&s->be, c, s->rp_desc_snap + c * VL_PAGE) != VL_OK) {
            clear_aux(s);
            rc = VL_E_BACKEND;
            goto out;
        }
    }
    rc = bind_scan(s, VSESS_OP_REPAIR, 0, d);
    if (rc != VSESS_OK) {
        clear_aux(s);
        goto out;
    }
    rc = issue_with(s, now_ms, VSESS_OP_REPAIR, 0, d, code);
    if (rc == VSESS_OK) {
        s->aux = VSESS_AUX_MR_READY;
        s->aux_issued_ms = now_ms;
    } else {
        clear_aux(s);
    }
out:
    vault_keys_lock();                         /* never leave candidate keys */
    vault_store_clear_workspace(s->store);
    vl_secure_zero(&m, sizeof(m));
    vl_secure_zero(&h, sizeof(h));
    vl_secure_zero(verifier, sizeof(verifier));
    vl_secure_zero(ctx, sizeof(ctx));
    vl_secure_zero(raw, sizeof(raw));
    vl_secure_zero(d, sizeof(d));
    return rc;
}

int vsess_repair_confirm(vsess_t *s, uint32_t now_ms, uint32_t code)
{
    vsess_op_t op;
    uint32_t issued, expect;
    uint8_t dig[32];
    vr_report_t rep;
    int rc, ready;

    if (s == NULL) {
        return VSESS_ERR_ARG;
    }
    check_idle(s, now_ms);
    op = s->pend_op;
    issued = s->pend_issued_ms;
    expect = s->pend_code;
    for (uint32_t i = 0; i < 32; i++) {
        dig[i] = s->pend_digest[i];
    }
    ready = s->aux == VSESS_AUX_MR_READY;
    drop_pending(s);
    s->last_activity_ms = now_ms;
    if (op != VSESS_OP_REPAIR || !ready || code != expect ||
        (uint32_t)(now_ms - issued) > VSESS_CONFIRM_TTL_MS) {
        rc = VSESS_ERR_CONFIRM;
        goto out;
    }
    if (s->formatting) {
        rc = VSESS_ERR_BUSY;
        goto out;
    }
    if (s->state != VSESS_LOCKED && s->state != VSESS_RECOVERY_REQUIRED) {
        rc = VSESS_ERR_STATE;
        goto out;
    }
    rc = verify_bind(s, VSESS_OP_REPAIR, 0, dig);   /* 304, no writes, on change */
    if (rc != VSESS_OK) {
        goto out;
    }
    rc = vr_apply(&s->be, &s->rp_meta, s->rp_desc_snap, &rep);
    s->last_repair_result = rc;
    switch (rc) {
    case VR_OK:               rc = VSESS_OK; break;
    case VR_ERR_BACKEND:      rc = VL_E_BACKEND; break;
    case VR_ERR_VERIFY:       rc = VAULT_STORE_ERR_VERIFY; break;
    case VR_ERR_INDETERMINATE: rc = VAULT_STORE_ERR_INDETERMINATE; break;
    case VR_ERR_DESC_CHANGED: rc = VSESS_ERR_CONFIRM; break;
    case VR_ERR_UNSUP:        rc = VSESS_ERR_STATE; break;
    default:                  rc = VSESS_ERR_INTERNAL; break;
    }
out:
    clear_aux(s);
    vl_secure_zero(dig, sizeof(dig));
    vl_secure_zero(&rep, sizeof(rep));
    if (rc == VSESS_OK || rc == VAULT_STORE_ERR_VERIFY ||
        rc == VAULT_STORE_ERR_INDETERMINATE) {
        (void)check_layout(s);                /* settle LOCKED / RECOVERY_REQUIRED */
    }
    return rc;
}

int vsess_repair_cancel(vsess_t *s, uint32_t now_ms)
{
    int had;
    int rc = begin_cmd_keep(s, now_ms, 1);
    if (rc != VSESS_OK) {
        return rc;
    }
    had = s->aux == VSESS_AUX_MR_BEGUN || s->aux == VSESS_AUX_MR_READY;
    clear_aux(s);
    return had ? VSESS_OK : VSESS_ERR_STATE;
}

/* ---------------- Batch 3A: FORMAT AUTH (Option A) ---------------- */

int vsess_fa_begin(vsess_t *s, uint32_t now_ms, const uint8_t *salt32)
{
    uint8_t d[32];
    int rc, keep;

    if (s == NULL) {
        return VSESS_ERR_ARG;
    }
    keep = s->aux == VSESS_AUX_FA_COLLECT && aux_fresh(s, now_ms);
    rc = begin_cmd_keep(s, now_ms, keep);
    if (rc != VSESS_OK) {
        return rc;
    }
    if (salt32 == NULL) {
        clear_aux(s);
        return VSESS_ERR_ARG;
    }
    if (s->formatting) {
        clear_aux(s);
        return VSESS_ERR_BUSY;
    }
    if (s->state != VSESS_LOCKED && s->state != VSESS_RECOVERY_REQUIRED) {
        clear_aux(s);
        return VSESS_ERR_STATE;
    }
    rc = keep ? check_layout_flow(s) : check_layout(s);
    if (rc == VL_E_BACKEND) {
        return rc;
    }
    if ((keep && s->aux != VSESS_AUX_FA_COLLECT) || !fa_layout_ok(s)) {
        clear_aux(s);
        return VSESS_ERR_STATE;
    }
    rc = bind_scan(s, VSESS_OP_NONE, 0, d);      /* state-only snapshot */
    if (rc != VSESS_OK) {
        goto out;
    }
    if (keep && !vl_equal(d, s->fa_start_digest, 32)) {
        clear_aux(s);                            /* state changed: proofs void */
        rc = VSESS_ERR_CONFIRM;
        goto out;
    }
    if (vp_has_unknown(&s->presence)) {
        clear_aux(s);
        rc = VSESS_ERR_AREA_UNKNOWN;
        goto out;
    }
    if (s->presence.n_v1 != 0) {
        clear_aux(s);
        rc = VSESS_ERR_UNPROVABLE;
        goto out;
    }
    if (!vp_has_data(&s->presence)) {
        clear_aux(s);
        rc = VSESS_ERR_STATE;                    /* nothing to prove: FORMAT REQUEST */
        goto out;
    }
    if (!keep) {
        clear_aux(s);
        for (uint32_t i = 0; i < 32; i++) {
            s->fa_start_digest[i] = d[i];
        }
    }
    for (uint32_t i = 0; i < 32; i++) {
        s->aux_salt[i] = salt32[i];
    }
    s->aux = VSESS_AUX_FA_BEGUN;
    s->aux_issued_ms = now_ms;
    rc = VSESS_OK;
out:
    vl_secure_zero(d, sizeof(d));
    return rc;
}

static int fid_proven(const vsess_t *s, const uint8_t *fid)
{
    for (uint32_t i = 0; i < s->fa_nproven; i++) {
        if (vl_equal(s->fa_proven[i], fid, 8)) {
            return 1;
        }
    }
    return 0;
}

int vsess_fa_secret(vsess_t *s, uint32_t now_ms, const uint8_t *master32,
                    uint32_t *proven, uint32_t *remaining, int *ready,
                    uint32_t *code)
{
    uint8_t verifier[32], d[32];
    uint32_t nf, newly = 0;
    int rc, found;

    vl_secure_zero(verifier, sizeof(verifier));
    vl_secure_zero(d, sizeof(d));
    if (proven != NULL) {
        *proven = 0;
    }
    if (remaining != NULL) {
        *remaining = 0;
    }
    if (ready != NULL) {
        *ready = 0;
    }
    if (code != NULL) {
        *code = 0;
    }
    rc = begin_cmd_keep(s, now_ms, 1);
    if (rc != VSESS_OK) {
        return rc;
    }
    if (master32 == NULL || proven == NULL || remaining == NULL ||
        ready == NULL || code == NULL) {
        return VSESS_ERR_ARG;
    }
    if (s->aux != VSESS_AUX_FA_BEGUN || !aux_fresh(s, now_ms)) {
        clear_aux(s);
        return VSESS_ERR_STATE;
    }
    if (backoff_active(s, now_ms)) {
        return VSESS_ERR_RETRY;
    }
    if (s->formatting) {
        clear_aux(s);
        return VSESS_ERR_BUSY;
    }
    rc = check_layout_flow(s);
    if (rc == VL_E_BACKEND) {
        return rc;
    }
    if (s->aux != VSESS_AUX_FA_BEGUN || !fa_layout_ok(s)) {
        clear_aux(s);
        return VSESS_ERR_STATE;
    }
    rc = bind_scan(s, VSESS_OP_NONE, 0, d);
    if (rc != VSESS_OK) {
        goto out;
    }
    if (!vl_equal(d, s->fa_start_digest, 32)) {
        clear_aux(s);
        rc = VSESS_ERR_CONFIRM;
        goto out;
    }
    nf = vp_distinct_fids(&s->presence, s->fa_list, VP_CELLS);
    rc = install_candidate(master32, s->aux_salt, verifier);
    if (rc != VSESS_OK) {
        clear_aux(s);
        goto out;
    }
    for (uint32_t i = 0; i < nf; i++) {
        if (fid_proven(s, s->fa_list[i])) {
            continue;
        }
        found = 0;
        rc = vault_store_proof_find(s->store, s->fa_list[i], &found);
        if (rc != VAULT_STORE_OK) {
            rc = rc == VAULT_STORE_ERR_BACKEND ? VL_E_BACKEND : VSESS_ERR_INTERNAL;
            clear_aux(s);
            goto out;
        }
        if (found) {
            for (uint32_t k = 0; k < 8; k++) {
                s->fa_proven[s->fa_nproven][k] = s->fa_list[i][k];
            }
            s->fa_nproven++;
            newly++;
        }
    }
    vault_keys_lock();
    vl_secure_zero(s->aux_salt, sizeof(s->aux_salt));
    *proven = s->fa_nproven;
    *remaining = nf - s->fa_nproven;
    s->aux_issued_ms = now_ms;
    if (newly == 0) {
        backoff_fail(s, now_ms);
        if (s->fa_nproven == 0) {
            clear_aux(s);
        } else {
            s->aux = VSESS_AUX_FA_COLLECT;     /* earlier proofs still stand */
        }
        rc = VSESS_ERR_PROOF;
        goto out;
    }
    backoff_reset(s);
    if (*remaining != 0) {
        s->aux = VSESS_AUX_FA_COLLECT;
        rc = VSESS_OK;
        goto out;
    }
    rc = bind_scan(s, VSESS_OP_FORMAT_AUTH, 0, d);
    if (rc == VSESS_OK) {
        rc = issue_with(s, now_ms, VSESS_OP_FORMAT_AUTH, 0, d, code);
    }
    if (rc == VSESS_OK) {
        s->aux = VSESS_AUX_FA_READY;
        *ready = 1;
    } else {
        clear_aux(s);
    }
out:
    vault_keys_lock();
    vault_store_clear_workspace(s->store);
    vl_secure_zero(verifier, sizeof(verifier));
    vl_secure_zero(d, sizeof(d));
    return rc;
}

int vsess_fa_cancel(vsess_t *s, uint32_t now_ms)
{
    int had;
    int rc = begin_cmd_keep(s, now_ms, 1);
    if (rc != VSESS_OK) {
        return rc;
    }
    had = s->aux == VSESS_AUX_FA_BEGUN || s->aux == VSESS_AUX_FA_COLLECT ||
          s->aux == VSESS_AUX_FA_READY;
    clear_aux(s);
    return had ? VSESS_OK : VSESS_ERR_STATE;
}