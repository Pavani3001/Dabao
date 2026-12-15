/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS Batch 1 R2: descriptor and metadata copies. HOST/SOFTWARE ONLY.
 * See vault_meta.h.
 *
 * Descriptor copy selection (both copies valid):
 *   - equal sequence: identical content is consistent, differing is CONFLICT
 *   - otherwise hi = higher sequence, lo = lower, and exactly one rule holds:
 *       (a) hi COMPLETE, lo IN_PROGRESS, same format_id, same begin_seq and
 *           hi.seq == lo.seq + 1                (normal completion)
 *       (b) hi IN_PROGRESS with begin_seq == seq (a re-format start)
 *     anything else is CONFLICT.
 *   - one valid copy: it is current (the other is damaged or never written).
 *   - no valid copy: UNFORMATTED. A copy with an unknown version, or a slot
 *     count other than 127, whose CRC is intact makes the layout UNSUPPORTED.
 *
 * Metadata copy selection, for copies bound to the current descriptor (same
 * format_id and begin_seq): one match is used; two matches must be identical
 * (same sequence) or an unprovisioned -> provisioned step with
 * hi.seq == lo.seq + 1; anything else is META_CONFLICT. Valid copies for a
 * different binding are ignored (META_MISMATCH when nothing else matches).
 */
#include "vault_meta.h"
#include <stddef.h>

#define DESC_MAGIC 0x564F5346u   /* "VOSF" */
#define META_MAGIC 0x564F5353u   /* "VOSS" */

enum { K_INVALID = 0, K_UNSUP, K_OK };

static uint32_t sb_base(int copy)
{
    return copy == 0 ? (uint32_t)VL_SB_A : (uint32_t)VL_SB_B;
}

static int desc_parse(const uint8_t *p, vm_desc_t *d)
{
    if (vl_get_be32(p) != DESC_MAGIC || vl_get_be32(p + 28) != vl_crc32(p, 28)) {
        return K_INVALID;
    }
    if (p[4] != VM_DESC_VERSION || vl_get_be16(p + 24) != VL_SLOTS) {
        return K_UNSUP;
    }
    if ((p[5] != VM_DESC_IN_PROGRESS && p[5] != VM_DESC_COMPLETE) ||
        p[6] != 0 || p[7] != 0 || p[26] != 0 || p[27] != 0) {
        return K_INVALID;
    }
    d->state = p[5];
    d->seq = vl_get_be32(p + 8);
    d->begin_seq = vl_get_be32(p + 12);
    for (uint32_t i = 0; i < 8; i++) {
        d->format_id[i] = p[16 + i];
    }
    if (d->seq == 0 || d->begin_seq == 0 || d->begin_seq > d->seq) {
        return K_INVALID;
    }
    return K_OK;
}

static void desc_build(uint8_t *p, const vm_desc_t *d)
{
    vl_secure_zero(p, VL_PAGE);
    vl_put_be32(p, DESC_MAGIC);
    p[4] = VM_DESC_VERSION;
    p[5] = d->state;
    vl_put_be32(p + 8, d->seq);
    vl_put_be32(p + 12, d->begin_seq);
    for (uint32_t i = 0; i < 8; i++) {
        p[16 + i] = d->format_id[i];
    }
    vl_put_be16(p + 24, VL_SLOTS);
    vl_put_be32(p + 28, vl_crc32(p, 28));
}

static int desc_same(const vm_desc_t *a, const vm_desc_t *b)
{
    return a->state == b->state && a->seq == b->seq &&
           a->begin_seq == b->begin_seq &&
           vl_equal(a->format_id, b->format_id, 8);
}

static uint32_t meta_crc(const uint8_t *m)
{
    uint32_t c = 0xFFFFFFFFu;
    c = vl_crc32_update(c, m, 28);
    c = vl_crc32_update(c, m + VL_PAGE, VM_META_SIZE - VL_PAGE);
    return ~c;
}

static int all_zero(const uint8_t *p, uint32_t n)
{
    uint8_t d = 0;
    while (n--) {
        d |= *p++;
    }
    return d == 0;
}

static int meta_parse(const uint8_t *m, vm_meta_t *out)
{
    uint32_t flags;
    if (vl_get_be32(m) != META_MAGIC || vl_get_be32(m + 28) != meta_crc(m)) {
        return K_INVALID;
    }
    if (m[4] != VM_META_VERSION || m[5] != VM_KDF_VERSION ||
        m[6] != VM_STORE_VERSION) {
        return K_UNSUP;
    }
    flags = m[7];
    if ((flags & ~1u) != 0 || !all_zero(m + 4 * VL_PAGE + 12, VL_PAGE - 12) ||
        !all_zero(m + 5 * VL_PAGE, VL_PAGE)) {
        return K_INVALID;
    }
    out->provisioned = (int)(flags & 1u);
    out->kdf_ver = m[5];
    out->store_ver = m[6];
    out->seq = vl_get_be32(m + 8);
    for (uint32_t i = 0; i < 16; i++) {
        out->vault_id[i] = m[12 + i];
    }
    for (uint32_t i = 0; i < 32; i++) {
        out->salt[i] = m[VL_PAGE + i];
        out->verifier[i] = m[2 * VL_PAGE + i];
        out->bind_tag[i] = m[3 * VL_PAGE + i];
    }
    for (uint32_t i = 0; i < 8; i++) {
        out->format_id[i] = m[4 * VL_PAGE + i];
    }
    out->begin_seq = vl_get_be32(m + 4 * VL_PAGE + 8);
    if (out->seq == 0 || out->begin_seq == 0) {
        return K_INVALID;
    }
    if (!out->provisioned &&
        !(all_zero(out->vault_id, 16) && all_zero(out->salt, 32) &&
          all_zero(out->verifier, 32) && all_zero(out->bind_tag, 32))) {
        return K_INVALID;
    }
    return K_OK;
}

static void meta_build(uint8_t *m, const vm_meta_t *s)
{
    vl_secure_zero(m, VM_META_SIZE);
    vl_put_be32(m, META_MAGIC);
    m[4] = VM_META_VERSION;
    m[5] = VM_KDF_VERSION;
    m[6] = VM_STORE_VERSION;
    m[7] = s->provisioned ? 1u : 0u;
    vl_put_be32(m + 8, s->seq);
    for (uint32_t i = 0; i < 16; i++) {
        m[12 + i] = s->vault_id[i];
    }
    for (uint32_t i = 0; i < 32; i++) {
        m[VL_PAGE + i] = s->salt[i];
        m[2 * VL_PAGE + i] = s->verifier[i];
        m[3 * VL_PAGE + i] = s->bind_tag[i];
    }
    for (uint32_t i = 0; i < 8; i++) {
        m[4 * VL_PAGE + i] = s->format_id[i];
    }
    vl_put_be32(m + 4 * VL_PAGE + 8, s->begin_seq);
    vl_put_be32(m + 28, meta_crc(m));
}

static int meta_same(const vm_meta_t *a, const vm_meta_t *b)
{
    uint8_t x[VM_META_SIZE], y[VM_META_SIZE];
    meta_build(x, a);
    meta_build(y, b);
    return vl_equal(x, y, VM_META_SIZE);
}

int vm_desc_write(const vault_backend_t *be, int copy, const vm_desc_t *d)
{
    uint8_t p[VL_PAGE], rb[VL_PAGE];
    int rc;
    if (be == NULL || d == NULL || (copy != 0 && copy != 1) ||
        (d->state != VM_DESC_IN_PROGRESS && d->state != VM_DESC_COMPLETE) ||
        d->seq == 0 || d->begin_seq == 0 || d->begin_seq > d->seq ||
        d->seq >= VM_SEQ_LIMIT) {
        return VL_E_ARG;
    }
    desc_build(p, d);
    rc = vl_write_page(be, sb_base(copy), p);
    if (rc != VL_OK) {
        return rc;
    }
    rc = vl_read(be, sb_base(copy), rb, sizeof(rb));
    if (rc != VL_OK) {
        return rc;
    }
    return vl_equal(p, rb, VL_PAGE) ? VL_OK : VL_E_VERIFY;
}

int vm_meta_write(const vault_backend_t *be, int copy, const vm_meta_t *m)
{
    uint8_t buf[VM_META_SIZE], rb[VM_META_SIZE];
    uint32_t base, i;
    int rc;
    if (be == NULL || m == NULL || (copy != 0 && copy != 1) || m->seq == 0 ||
        m->begin_seq == 0 || m->seq >= VM_SEQ_LIMIT) {
        return VL_E_ARG;
    }
    meta_build(buf, m);
    base = sb_base(copy) + VM_META_OFFSET;
    for (i = 1; i < VM_META_SIZE / VL_PAGE; i++) {      /* p1..p5 */
        rc = vl_write_page(be, base + i * VL_PAGE, buf + i * VL_PAGE);
        if (rc != VL_OK) {
            return rc;
        }
    }
    rc = vl_write_page(be, base, buf);                  /* p0 last */
    if (rc != VL_OK) {
        return rc;
    }
    rc = vl_read(be, base, rb, sizeof(rb));
    if (rc != VL_OK) {
        return rc;
    }
    return vl_equal(buf, rb, sizeof(buf)) ? VL_OK : VL_E_VERIFY;
}

uint32_t vm_binding_context(const vm_meta_t *m, uint8_t *buf, uint32_t cap)
{
    uint32_t n = 0;
    if (m == NULL || buf == NULL || cap < 99u) {
        return 0;
    }
    buf[n++] = 'V'; buf[n++] = 'O'; buf[n++] = 'S'; buf[n++] = 'M';
    buf[n++] = VM_META_VERSION;
    for (uint32_t i = 0; i < 8; i++)  buf[n++] = m->format_id[i];
    vl_put_be32(buf + n, m->begin_seq); n += 4;
    for (uint32_t i = 0; i < 16; i++) buf[n++] = m->vault_id[i];
    buf[n++] = m->kdf_ver;
    buf[n++] = m->store_ver;
    for (uint32_t i = 0; i < 32; i++) buf[n++] = m->salt[i];
    for (uint32_t i = 0; i < 32; i++) buf[n++] = m->verifier[i];
    return n;   /* 99 */
}

int vm_next_desc_copy(const vm_scan_t *scan)
{
    if (scan == NULL || scan->desc_copy < 0) {
        return 0;
    }
    return 1 - scan->desc_copy;
}

int vm_next_meta_copy(const vm_scan_t *scan)
{
    if (scan == NULL || scan->meta_copy < 0) {
        return 0;
    }
    return 1 - scan->meta_copy;
}

static int scan_desc(const vault_backend_t *be, vm_scan_t *out)
{
    vm_desc_t d[2], hi, lo;
    int kind[2], rc, hi_i;
    uint8_t p[VL_PAGE];

    for (int c = 0; c < 2; c++) {
        rc = vl_read(be, sb_base(c), p, sizeof(p));
        if (rc != VL_OK) {
            return rc;
        }
        kind[c] = desc_parse(p, &d[c]);
    }
    if (kind[0] == K_UNSUP || kind[1] == K_UNSUP) {
        out->state = VM_L_UNSUPPORTED;
        return VL_OK;
    }
    for (int c = 0; c < 2; c++) {
        if (kind[c] == K_OK && d[c].seq > out->max_seq) {
            out->max_seq = d[c].seq;
        }
    }
    if (kind[0] == K_INVALID && kind[1] == K_INVALID) {
        out->state = VM_L_UNFORMATTED;
        return VL_OK;
    }
    if (kind[0] == K_OK && kind[1] == K_OK) {
        if (d[0].seq == d[1].seq) {
            if (!desc_same(&d[0], &d[1])) {
                out->state = VM_L_FMT_CONFLICT;
                return VL_OK;
            }
            hi_i = 0;
        } else {
            hi_i = d[0].seq > d[1].seq ? 0 : 1;
            hi = d[hi_i];
            lo = d[1 - hi_i];
            if (hi.state == VM_DESC_COMPLETE && lo.state == VM_DESC_IN_PROGRESS &&
                vl_equal(hi.format_id, lo.format_id, 8) &&
                hi.begin_seq == lo.begin_seq && hi.seq == lo.seq + 1u) {
                /* (a) completion */
            } else if (hi.state == VM_DESC_IN_PROGRESS && hi.begin_seq == hi.seq) {
                /* (b) re-format start */
            } else {
                out->state = VM_L_FMT_CONFLICT;
                return VL_OK;
            }
        }
    } else {
        hi_i = kind[0] == K_OK ? 0 : 1;
    }
    out->desc = d[hi_i];
    out->desc_copy = hi_i;
    out->state = d[hi_i].state == VM_DESC_IN_PROGRESS ? VM_L_FORMAT_INCOMPLETE
                                                      : VM_L_UNPROVISIONED;
    return VL_OK;
}

static int scan_meta(const vault_backend_t *be, vm_scan_t *out)
{
    vm_meta_t m[2];
    int kind[2], match[2], rc, nmatch = 0, nvalid = 0;
    uint8_t buf[VM_META_SIZE];

    for (int c = 0; c < 2; c++) {
        rc = vl_read(be, sb_base(c) + VM_META_OFFSET, buf, sizeof(buf));
        if (rc != VL_OK) {
            return rc;
        }
        kind[c] = meta_parse(buf, &m[c]);
        match[c] = 0;
    }
    if (kind[0] == K_UNSUP || kind[1] == K_UNSUP) {
        out->state = VM_L_UNSUPPORTED;
        return VL_OK;
    }
    for (int c = 0; c < 2; c++) {
        if (kind[c] == K_OK) {
            nvalid++;
            if (m[c].begin_seq == out->desc.begin_seq &&
                vl_equal(m[c].format_id, out->desc.format_id, 8)) {
                match[c] = 1;
                nmatch++;
            }
        }
    }
    if (nvalid == 0) {
        out->state = VM_L_META_INVALID;
        return VL_OK;
    }
    if (nmatch == 0) {
        out->state = VM_L_META_MISMATCH;
        return VL_OK;
    }
    if (nmatch == 2) {
        int hi = m[0].seq >= m[1].seq ? 0 : 1;
        if (m[0].seq == m[1].seq) {
            if (!meta_same(&m[0], &m[1])) {
                out->state = VM_L_META_CONFLICT;
                return VL_OK;
            }
            hi = 0;
        } else if (!(m[hi].provisioned && !m[1 - hi].provisioned &&
                     m[hi].seq == m[1 - hi].seq + 1u)) {
            out->state = VM_L_META_CONFLICT;
            return VL_OK;
        }
        out->meta = m[hi];
        out->meta_copy = hi;
    } else {
        int c = match[0] ? 0 : 1;
        out->meta = m[c];
        out->meta_copy = c;
    }
    out->state = out->meta.provisioned ? VM_L_PROVISIONED : VM_L_UNPROVISIONED;
    return VL_OK;
}

int vm_scan(const vault_backend_t *be, vm_scan_t *out)
{
    int rc;
    if (be == NULL || out == NULL) {
        return VL_E_ARG;
    }
    vl_secure_zero(out, sizeof(*out));
    out->desc_copy = -1;
    out->meta_copy = -1;
    rc = scan_desc(be, out);
    if (rc != VL_OK) {
        vl_secure_zero(out, sizeof(*out));
        out->desc_copy = -1;
        out->meta_copy = -1;
        return rc;
    }
    if (out->desc_copy < 0 || out->state == VM_L_FORMAT_INCOMPLETE) {
        return VL_OK;   /* metadata is not consulted until COMPLETE */
    }
    rc = scan_meta(be, out);
    if (rc != VL_OK) {
        vl_secure_zero(out, sizeof(*out));
        out->desc_copy = -1;
        out->meta_copy = -1;
        return rc;
    }
    return VL_OK;
}

int vm_desc_read_raw(const vault_backend_t *be, int copy, uint8_t out[32])
{
    if (out == NULL || (copy != 0 && copy != 1)) {
        return VL_E_ARG;
    }
    return vl_read(be, sb_base(copy), out, VL_PAGE);
}

int vm_meta_read_raw(const vault_backend_t *be, int copy, uint8_t out[VM_META_SIZE])
{
    if (out == NULL || (copy != 0 && copy != 1)) {
        return VL_E_ARG;
    }
    return vl_read(be, sb_base(copy) + VM_META_OFFSET, out, VM_META_SIZE);
}

int vm_meta_raw_kind(const uint8_t raw[VM_META_SIZE])
{
    vm_meta_t m;
    int k;
    if (raw == NULL) {
        return VM_RAW_INVALID;
    }
    k = meta_parse(raw, &m);
    vl_secure_zero(&m, sizeof(m));
    return k == K_OK ? VM_RAW_OK : k == K_UNSUP ? VM_RAW_UNSUP : VM_RAW_INVALID;
}

void vm_meta_build_raw(const vm_meta_t *m, uint8_t out[VM_META_SIZE])
{
    if (m != NULL && out != NULL) {
        meta_build(out, m);
    }
}

int vm_scan_meta(const vault_backend_t *be, vm_scan_t *scan)
{
    if (be == NULL || scan == NULL || scan->desc_copy < 0) {
        return VL_E_ARG;
    }
    scan->meta_copy = -1;
    return scan_meta(be, scan);
}
