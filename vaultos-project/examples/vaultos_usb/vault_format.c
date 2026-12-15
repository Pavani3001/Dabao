/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS Batch 1 R2: transactional, resumable FORMAT. HOST/SOFTWARE ONLY.
 * See vault_format.h.
 */
#include "vault_format.h"
#include "vault_store.h"
#include "hardware/hkdf.h"
#include <stddef.h>

int vf_format_allowed(vm_layout_t s)
{
    return s == VM_L_UNFORMATTED || s == VM_L_FMT_CONFLICT ||
           s == VM_L_META_INVALID || s == VM_L_META_MISMATCH ||
           s == VM_L_META_CONFLICT;
}

static int fail(vault_format_t *vf, int rc)
{
    vf->phase = VF_FAILED;
    return rc;
}

static int write_unprovisioned_meta(vault_format_t *vf)
{
    vm_meta_t m;
    int rc;
    vl_secure_zero(&m, sizeof(m));
    m.provisioned = 0;
    m.kdf_ver = VM_KDF_VERSION;
    m.store_ver = VM_STORE_VERSION;
    m.seq = 1;
    for (uint32_t i = 0; i < 8; i++) {
        m.format_id[i] = vf->ip.format_id[i];
    }
    m.begin_seq = vf->ip.begin_seq;
    for (int c = 0; c < 2; c++) {
        rc = vm_meta_write(&vf->be, c, &m);
        if (rc != VL_OK) {
            return rc;
        }
    }
    return VL_OK;
}

static int derive_format_id(const uint8_t *prev, uint32_t new_seq,
                            vf_entropy_fn entropy, void *ctx, uint32_t now_ms,
                            uint8_t *fid)
{
    uint8_t key[12], msg[12], mac[32];
    uint32_t i;
    uint8_t any_nonzero = 0, any_not_ff = 0;
    int rc;

    if (entropy(ctx, msg, 8) != 0) {
        vl_secure_zero(msg, sizeof(msg));
        return VF_ERR_RANDOM;
    }
    for (i = 0; i < 8; i++) {
        key[i] = prev[i];
    }
    vl_put_be32(key + 8, new_seq);
    vl_put_be32(msg + 8, now_ms);
    rc = hmac_sha256(key, sizeof(key), msg, sizeof(msg), mac);
    vl_secure_zero(msg, sizeof(msg));
    if (rc != 0) {
        vl_secure_zero(mac, sizeof(mac));
        return VF_ERR_RANDOM;
    }
    for (i = 0; i < 8; i++) {
        fid[i] = mac[i];
        any_nonzero |= mac[i];
        any_not_ff |= (uint8_t)~mac[i];
    }
    vl_secure_zero(mac, sizeof(mac));
    if (any_nonzero == 0 || any_not_ff == 0 || vl_equal(fid, prev, 8)) {
        vl_secure_zero(fid, 8);
        return VF_ERR_RANDOM;
    }
    return VF_OK;
}

int vf_begin(vault_format_t *vf, const vault_backend_t *be,
             vf_entropy_fn entropy, void *entropy_ctx, uint32_t now_ms,
             int allow_healthy)
{
    vm_scan_t scan;
    uint8_t prev[8] = {0}, fid[8];
    uint32_t new_seq;
    int rc, copy, ok;

    if (vf == NULL || be == NULL || entropy == NULL) {
        return VF_ERR_ARG;
    }
    vl_secure_zero(vf, sizeof(*vf));
    vf->phase = VF_IDLE;
    vf->ip_copy = -1;
    vf->be = *be;
    rc = vm_scan(be, &scan);
    if (rc != VL_OK) {
        return VF_ERR_BACKEND;
    }
    ok = vf_format_allowed(scan.state);
    if (allow_healthy && (scan.state == VM_L_UNPROVISIONED ||
                          scan.state == VM_L_PROVISIONED ||
                          scan.state == VM_L_FORMAT_INCOMPLETE)) {
        ok = 1;
    }
    if (!ok || scan.max_seq >= VM_SEQ_LIMIT - 8u) {
        return VF_ERR_STATE;
    }
    if (scan.desc_copy >= 0) {
        for (uint32_t i = 0; i < 8; i++) {
            prev[i] = scan.desc.format_id[i];
        }
    }
    new_seq = scan.max_seq + 1u;
    rc = derive_format_id(prev, new_seq, entropy, entropy_ctx, now_ms, fid);
    if (rc != VF_OK) {
        return rc;
    }
    copy = scan.desc_copy >= 0 ? 1 - scan.desc_copy : 0;
    vf->ip.state = VM_DESC_IN_PROGRESS;
    vf->ip.seq = new_seq;
    vf->ip.begin_seq = new_seq;
    for (uint32_t i = 0; i < 8; i++) {
        vf->ip.format_id[i] = fid[i];
    }
    vf->ip_copy = copy;
    rc = vm_desc_write(&vf->be, copy, &vf->ip);
    if (rc != VL_OK) {
        return fail(vf, rc == VL_E_VERIFY ? VF_ERR_VERIFY : VF_ERR_BACKEND);
    }
    rc = write_unprovisioned_meta(vf);
    if (rc != VL_OK) {
        return fail(vf, rc == VL_E_VERIFY ? VF_ERR_VERIFY : VF_ERR_BACKEND);
    }
    vf->phase = VF_MARKERS;
    vf->cursor = 0;
    return VF_OK;
}

int vf_resume(vault_format_t *vf, const vault_backend_t *be)
{
    vm_scan_t scan;
    int rc;

    if (vf == NULL || be == NULL) {
        return VF_ERR_ARG;
    }
    vl_secure_zero(vf, sizeof(*vf));
    vf->phase = VF_IDLE;
    vf->ip_copy = -1;
    vf->be = *be;
    rc = vm_scan(be, &scan);
    if (rc != VL_OK) {
        return VF_ERR_BACKEND;
    }
    if (scan.state != VM_L_FORMAT_INCOMPLETE || scan.desc_copy < 0) {
        return VF_ERR_STATE;
    }
    vf->ip = scan.desc;
    vf->ip_copy = scan.desc_copy;
    rc = write_unprovisioned_meta(vf);     /* idempotent */
    if (rc != VL_OK) {
        return fail(vf, rc == VL_E_VERIFY ? VF_ERR_VERIFY : VF_ERR_BACKEND);
    }
    vf->phase = VF_MARKERS;
    vf->cursor = 0;
    return VF_OK;
}

static int commit(vault_format_t *vf)
{
    vm_desc_t done;
    vm_scan_t scan;
    int rc;

    done = vf->ip;
    done.state = VM_DESC_COMPLETE;
    done.seq = vf->ip.seq + 1u;
    rc = vm_desc_write(&vf->be, 1 - vf->ip_copy, &done);
    if (rc != VL_OK) {
        return fail(vf, VF_ERR_INDETERMINATE);
    }
    rc = vm_scan(&vf->be, &scan);
    if (rc != VL_OK || scan.state != VM_L_UNPROVISIONED ||
        scan.desc.state != VM_DESC_COMPLETE ||
        !vl_equal(scan.desc.format_id, vf->ip.format_id, 8) ||
        scan.desc.begin_seq != vf->ip.begin_seq) {
        return fail(vf, VF_ERR_INDETERMINATE);
    }
    vf->phase = VF_DONE;
    return 1;
}

int vf_step(vault_format_t *vf, uint32_t max_units)
{
    if (vf == NULL) {
        return VF_ERR_ARG;
    }
    if (vf->phase == VF_DONE) {
        return 1;
    }
    if (vf->phase != VF_MARKERS && vf->phase != VF_VERIFY) {
        return VF_ERR_STATE;
    }
    if (max_units == 0) {
        max_units = 1;
    }
    while (max_units > 0 && (vf->phase == VF_MARKERS || vf->phase == VF_VERIFY)) {
        uint32_t slot = vf->cursor / VL_CELLS_PER_SLOT;
        uint32_t cell = vf->cursor % VL_CELLS_PER_SLOT;
        uint32_t floor = 0;
        int rc = vault_store_marker_check(&vf->be, slot, cell, vf->ip.format_id,
                                          &floor);
        if (rc < 0) {
            return fail(vf, VF_ERR_BACKEND);
        }
        if (vf->phase == VF_MARKERS) {
            /* Skip only a marker verified as belonging to THIS format. */
            if (!(rc == 1 && floor == 0)) {
                rc = vault_store_marker_write(&vf->be, slot, cell,
                                              vf->ip.format_id, 0);
                if (rc != 0) {
                    return fail(vf, rc == VF_ERR_VERIFY ? VF_ERR_VERIFY
                                                         : VF_ERR_BACKEND);
                }
            }
        } else if (!(rc == 1 && floor == 0)) {
            return fail(vf, VF_ERR_VERIFY);
        }
        vf->cursor++;
        max_units--;
        if (vf->cursor == VL_REC_CELLS) {
            vf->cursor = 0;
            if (vf->phase == VF_MARKERS) {
                vf->phase = VF_VERIFY;
            } else {
                vm_scan_t scan;
                vl_secure_zero(&scan, sizeof(scan));
                scan.desc = vf->ip;
                scan.desc_copy = vf->ip_copy;
                rc = vm_scan_meta(&vf->be, &scan);
                if (rc != VL_OK) {
                    return fail(vf, VF_ERR_BACKEND);
                }
                if (scan.state != VM_L_UNPROVISIONED) {
                    return fail(vf, VF_ERR_VERIFY);
                }
                vf->phase = VF_COMMIT;
            }
        }
    }
    if (vf->phase == VF_COMMIT) {
        return commit(vf);
    }
    return 0;
}

uint32_t vf_progress(const vault_format_t *vf)
{
    return vf == NULL ? 0u : vf->cursor;
}
