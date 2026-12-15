/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS Batch 3A: META REPAIR raw-copy apply step. See vault_repair.h.
 */
#include "vault_repair.h"
#include <stddef.h>

static int desc_unchanged(const vault_backend_t *be, const uint8_t *snap,
                          int *same)
{
    uint8_t d[VL_PAGE];
    int rc;
    *same = 0;
    for (int c = 0; c < 2; c++) {
        rc = vm_desc_read_raw(be, c, d);
        if (rc != VL_OK) {
            vl_secure_zero(d, sizeof(d));
            return rc;
        }
        if (!vl_equal(d, snap + c * VL_PAGE, VL_PAGE)) {
            vl_secure_zero(d, sizeof(d));
            return VL_OK;
        }
    }
    vl_secure_zero(d, sizeof(d));
    *same = 1;
    return VL_OK;
}

int vr_apply(const vault_backend_t *be, const vm_meta_t *mprime,
             const uint8_t desc_snapshot[2 * VL_PAGE], vr_report_t *rep)
{
    uint8_t mb[VM_META_SIZE], raw[VM_META_SIZE];
    int exact[2], rc, same, result = VR_OK;
    vm_scan_t scan;

    if (rep != NULL) {
        vl_secure_zero(rep, sizeof(*rep));
    }
    if (be == NULL || mprime == NULL || desc_snapshot == NULL || rep == NULL ||
        mprime->seq != VR_REPAIR_SEQ || !mprime->provisioned) {
        return VR_ERR_ARG;
    }
    vm_meta_build_raw(mprime, mb);

    /* 1. Raw classification of both copies; no write before both are known. */
    for (int c = 0; c < 2; c++) {
        rc = vm_meta_read_raw(be, c, raw);
        if (rc != VL_OK) {
            result = VR_ERR_BACKEND;
            goto out;
        }
        if (vm_meta_raw_kind(raw) == VM_RAW_UNSUP) {
            result = VR_ERR_UNSUP;
            goto out;
        }
        exact[c] = vl_equal(raw, mb, VM_META_SIZE);
        rep->exact_before[c] = exact[c];
    }

    /* 2. Write only non-EXACT copies, copy 0 first. */
    for (int c = 0; c < 2; c++) {
        if (exact[c]) {
            continue;
        }
        rc = desc_unchanged(be, desc_snapshot, &same);
        if (rc != VL_OK) {
            result = rep->writes == 0 ? VR_ERR_BACKEND : VR_ERR_INDETERMINATE;
            goto out;
        }
        if (!same) {
            result = VR_ERR_DESC_CHANGED;
            goto out;
        }
        rep->writes++;
        rep->written[c] = 1;
        rc = vm_meta_write(be, c, mprime);
        if (rc == VL_E_VERIFY) {
            result = VR_ERR_VERIFY;
            goto out;
        }
        if (rc != VL_OK) {
            result = VR_ERR_INDETERMINATE;    /* the write may have landed */
            goto out;
        }
    }

    /* 3. Both copies must now be byte-identical to M'. */
    for (int c = 0; c < 2; c++) {
        rc = vm_meta_read_raw(be, c, raw);
        if (rc != VL_OK || !vl_equal(raw, mb, VM_META_SIZE)) {
            result = rep->writes == 0 && rc != VL_OK ? VR_ERR_BACKEND
                                                     : VR_ERR_INDETERMINATE;
            goto out;
        }
    }
    rc = vm_scan(be, &scan);
    if (rc != VL_OK || scan.state != VM_L_PROVISIONED || scan.meta_copy < 0) {
        result = VR_ERR_INDETERMINATE;
        goto out;
    }
    vm_meta_build_raw(&scan.meta, raw);
    if (!vl_equal(raw, mb, VM_META_SIZE)) {
        result = VR_ERR_INDETERMINATE;
    }
out:
    vl_secure_zero(mb, sizeof(mb));
    vl_secure_zero(raw, sizeof(raw));
    vl_secure_zero(&scan, sizeof(scan));
    return result;
}
