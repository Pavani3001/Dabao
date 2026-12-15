/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS Batch 3A: fail-closed data-presence classification. See
 * vault_presence.h. Header layouts:
 *   v2 (current): vault_store.h. v1 (legacy, Milestone 4A): magic "VOSC",
 *   version 1, flags 0, bytes 6-7 zero, slot u32 @8 (0..127), generation
 *   u32 @12 (1..0xFFFFFFFE), record_len u32 @16 (MIN..MAX), record_crc @20,
 *   bytes 24-27 zero, header CRC-32 over bytes 0..27 @28.
 */
#include "vault_presence.h"
#include "vault_store.h"
#include <stddef.h>

#define HDR_MAGIC     0x564F5343u   /* "VOSC" */
#define FLAG_EMPTY    0x01u
#define GEN_MAX_VALID 0xFFFFFFFEu
#define BODY_LEN      (VL_CELL - VAULT_STORE_HEADER_SIZE)

static int body_crc_ok(const vault_backend_t *be, uint32_t addr, uint32_t len,
                       uint32_t crc, uint8_t *work, int *ok)
{
    int rc = vl_read(be, addr + VAULT_STORE_HEADER_SIZE, work, len);
    if (rc != VL_OK) {
        return rc;
    }
    *ok = vl_crc32(work, len) == crc;
    return VL_OK;
}

/* v2 header. Returns the class; may read the body (read error -> *rc). */
static vp_class_t classify_v2(const vault_backend_t *be, const uint8_t *h,
                              uint32_t slot, uint32_t addr,
                              const uint8_t *cur_fid8, uint8_t *work,
                              int *rc)
{
    uint32_t flags = h[5], gen, len, rcrc;
    int ok = 0;

    if (vl_get_be32(h + 28) != vl_crc32(h, 28) || vl_get_be16(h + 14) != 0 ||
        (flags & ~FLAG_EMPTY) != 0 || vl_get_be16(h + 6) != slot) {
        return VP_MALFORMED;
    }
    gen = vl_get_be32(h + 8);
    len = vl_get_be16(h + 12);
    rcrc = vl_get_be32(h + 16);
    if ((flags & FLAG_EMPTY) != 0) {
        return (len == 0 && rcrc == 0 && gen <= GEN_MAX_VALID) ? VP_EMPTY
                                                              : VP_MALFORMED;
    }
    if (gen == 0 || gen > GEN_MAX_VALID || len < VAULT_STORE_MIN_RECORD ||
        len > VAULT_STORE_MAX_RECORD) {
        return VP_MALFORMED;
    }
    *rc = body_crc_ok(be, addr, len, rcrc, work, &ok);
    if (*rc != VL_OK) {
        return VP_NONE;
    }
    if (!ok) {
        return VP_PARTIAL;
    }
    if (cur_fid8 != NULL && vl_equal(h + 20, cur_fid8, 8)) {
        return VP_RECORD;
    }
    return VP_FOREIGN;
}

static vp_class_t classify_v1(const vault_backend_t *be, const uint8_t *h,
                              uint32_t addr, uint8_t *work, int *rc)
{
    uint32_t gen, len, rcrc;
    int ok = 0;

    if (vl_get_be32(h + 28) != vl_crc32(h, 28) || h[5] != 0 || h[6] != 0 ||
        h[7] != 0 || vl_get_be32(h + 24) != 0 || vl_get_be32(h + 8) > 127u) {
        return VP_MALFORMED;
    }
    gen = vl_get_be32(h + 12);
    len = vl_get_be32(h + 16);
    rcrc = vl_get_be32(h + 20);
    if (gen == 0 || gen > GEN_MAX_VALID || len < VAULT_STORE_MIN_RECORD ||
        len > VAULT_STORE_MAX_RECORD) {
        return VP_MALFORMED;
    }
    *rc = body_crc_ok(be, addr, len, rcrc, work, &ok);
    if (*rc != VL_OK) {
        return VP_NONE;
    }
    return ok ? VP_V1_RECORD : VP_PARTIAL;
}

static vp_class_t classify_other(const vault_backend_t *be, const uint8_t *h,
                                 uint32_t addr, uint8_t *work, int *rc)
{
#if defined(VAULTOS_SIM_ERASED_FF)
    /* HOST SIMULATOR ONLY: the simulator models erased RRAM as 0xFF. */
    uint8_t acc = 0xFF;
    for (uint32_t i = 0; i < VAULT_STORE_HEADER_SIZE; i++) {
        acc &= h[i];
    }
    if (acc == 0xFF) {
        *rc = vl_read(be, addr + VAULT_STORE_HEADER_SIZE, work, BODY_LEN);
        if (*rc != VL_OK) {
            return VP_NONE;
        }
        for (uint32_t i = 0; i < BODY_LEN; i++) {
            acc &= work[i];
        }
        if (acc == 0xFF) {
            return VP_SIM_ERASED;
        }
    }
#else
    (void)be;
    (void)h;
    (void)addr;
    (void)work;
    (void)rc;
#endif
    return VP_UNKNOWN;
}

int vp_scan(const vault_backend_t *be, const uint8_t *cur_fid8,
            uint8_t *work, uint32_t work_len, vp_scan_t *out)
{
    uint8_t h[VAULT_STORE_HEADER_SIZE];
    int rc = VL_OK;

    if (out == NULL) {
        return VL_E_ARG;
    }
    vl_secure_zero(out, sizeof(*out));
    if (be == NULL || work == NULL || work_len < BODY_LEN) {
        return VL_E_ARG;
    }
    for (uint32_t c = 0; c < VP_CELLS; c++) {
        uint32_t addr = vl_rec_cell_addr(c), slot = c / VL_CELLS_PER_SLOT;
        vp_class_t k;

        rc = vl_read(be, addr, h, sizeof(h));
        if (rc != VL_OK) {
            break;
        }
        if (vl_get_be32(h) == HDR_MAGIC && h[4] == 2u) {
            k = classify_v2(be, h, slot, addr, cur_fid8, work, &rc);
        } else if (vl_get_be32(h) == HDR_MAGIC && h[4] == 1u) {
            k = classify_v1(be, h, addr, work, &rc);
        } else if (vl_get_be32(h) == HDR_MAGIC) {
            k = VP_MALFORMED;              /* unknown version: maybe data */
        } else {
            k = classify_other(be, h, addr, work, &rc);
        }
        if (rc != VL_OK) {
            break;
        }
        out->cls[c] = (uint8_t)k;
        switch (k) {
        case VP_EMPTY:      out->n_empty++; break;
        case VP_SIM_ERASED: out->n_sim_erased++; break;
        case VP_RECORD:
        case VP_FOREIGN:
            for (uint32_t i = 0; i < 8; i++) {
                out->fid[c][i] = h[20 + i];
            }
            if (k == VP_RECORD) {
                out->n_record++;
            } else {
                out->n_foreign++;
            }
            break;
        case VP_V1_RECORD:  out->n_v1++; break;
        case VP_MALFORMED:  out->n_malformed++; break;
        case VP_PARTIAL:    out->n_partial++; break;
        default:            out->n_unknown++; break;
        }
    }
    vl_secure_zero(h, sizeof(h));
    vl_secure_zero(work, BODY_LEN);
    if (rc != VL_OK) {
        vl_secure_zero(out, sizeof(*out));
        return rc == VL_E_ARG ? VL_E_ARG : VL_E_BACKEND;
    }
    out->complete = 1;
    return VL_OK;
}

int vp_all_empty(const vp_scan_t *s)
{
    return s != NULL && s->complete &&
           s->n_empty + s->n_sim_erased == VP_CELLS;
}

int vp_has_unknown(const vp_scan_t *s)
{
    return s == NULL || !s->complete ||
           s->n_malformed + s->n_partial + s->n_unknown != 0;
}

int vp_has_data(const vp_scan_t *s)
{
    return s == NULL || !s->complete ||
           s->n_record + s->n_foreign + s->n_v1 != 0;
}

uint32_t vp_distinct_fids(const vp_scan_t *s, uint8_t (*out)[8], uint32_t max)
{
    uint32_t n = 0;
    if (s == NULL || out == NULL || !s->complete) {
        return 0;
    }
    for (uint32_t c = 0; c < VP_CELLS && n < max; c++) {
        int seen = 0;
        if (s->cls[c] != VP_RECORD && s->cls[c] != VP_FOREIGN) {
            continue;
        }
        for (uint32_t j = 0; j < n && !seen; j++) {
            seen = vl_equal(out[j], s->fid[c], 8);
        }
        if (!seen) {
            for (uint32_t i = 0; i < 8; i++) {
                out[n][i] = s->fid[c][i];
            }
            n++;
        }
    }
    return n;
}

uint32_t vp_count_fid(const vp_scan_t *s, const uint8_t *fid8)
{
    uint32_t n = 0;
    if (s == NULL || fid8 == NULL || !s->complete) {
        return 0;
    }
    for (uint32_t c = 0; c < VP_CELLS; c++) {
        if ((s->cls[c] == VP_RECORD || s->cls[c] == VP_FOREIGN) &&
            vl_equal(s->fid[c], fid8, 8)) {
            n++;
        }
    }
    return n;
}
