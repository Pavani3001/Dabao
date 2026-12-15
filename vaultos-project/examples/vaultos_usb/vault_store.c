/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS record storage, Batch 1 R1 (cell format v2). HOST/SOFTWARE ONLY.
 * See vault_store.h. No physical RRAM function is referenced here.
 */
#include "vault_store.h"
#include "vault_keys.h"
#include <stddef.h>

#define HDR_MAGIC      0x564F5343u   /* "VOSC" */
#define FLAG_EMPTY     0x01u
#define GEN_MAX_VALID  0xFFFFFFFEu

typedef struct {
    vault_cell_class_t cls;
    uint32_t gen;        /* V: generation; M: floor */
    uint32_t rec_len;
    uint32_t plen;       /* V: plaintext length incl. binding */
    uint32_t fp_crc;     /* V: content fingerprint (not a security value) */
    uint32_t fp_fnv;
} cinfo_t;

#if defined(VAULTOS_HOST_TEST)
/* HOST TEST ONLY instrumentation (never compiled into firmware). */
uint32_t vault_store_test_ci_clears;   /* cinfo_t clears performed */
uint32_t vault_store_test_fp_count;    /* plaintext fingerprints computed */
#endif

/* Zero cinfo_t locals (generation, length and plaintext fingerprints). */
static void ci_clear(cinfo_t *ci, uint32_t n)
{
    vl_secure_zero(ci, n * (uint32_t)sizeof(*ci));
#if defined(VAULTOS_HOST_TEST)
    vault_store_test_ci_clears++;
#endif
}
static void clear_workspace(vault_store_t *s)
{
    vl_secure_zero(s->record, sizeof(s->record));
    vl_secure_zero(s->verify, sizeof(s->verify));
    vl_secure_zero(s->payload, sizeof(s->payload));
}

int vault_store_init(vault_store_t *store, const vault_backend_t *backend)
{
    if (store == NULL || backend == NULL || backend->read == NULL ||
        backend->write_page == NULL) {
        return VAULT_STORE_ERR_ARG;
    }
    vl_secure_zero(store, sizeof(*store));
    store->backend = *backend;
    return VAULT_STORE_OK;
}

void vault_store_clear_workspace(vault_store_t *store)
{
    if (store != NULL) {
        clear_workspace(store);
    }
}

int vault_store_set_format(vault_store_t *store, const uint8_t *format_id8)
{
    if (store == NULL || format_id8 == NULL) {
        return VAULT_STORE_ERR_ARG;
    }
    for (uint32_t i = 0; i < VAULT_STORE_FORMAT_ID_SIZE; i++) {
        store->format_id[i] = format_id8[i];
    }
    store->format_set = 1;
    return VAULT_STORE_OK;
}

int vault_store_cell_address(uint32_t slot, uint32_t cell, uint32_t *addr)
{
    if (addr == NULL || cell >= VAULT_STORE_CELLS_PER_SLOT) {
        return VAULT_STORE_ERR_ARG;
    }
    *addr = 0;
    if (slot >= VAULT_STORE_MAX_SLOTS) {
        return VAULT_STORE_ERR_SLOT;
    }
    *addr = vl_rec_cell_addr(slot * VAULT_STORE_CELLS_PER_SLOT + cell);
    return VAULT_STORE_OK;
}

static int map_record_error(int rc)
{
    switch (rc) {
    case VAULT_RECORD_ERR_LOCKED: return VAULT_STORE_ERR_LOCKED;
    case VAULT_RECORD_ERR_RANDOM: return VAULT_STORE_ERR_RANDOM;
    default:                      return VAULT_STORE_ERR_CRYPTO;
    }
}

static void build_header(uint8_t *h, uint32_t flags, uint32_t slot,
                         uint32_t gen, uint32_t rlen, uint32_t rcrc,
                         const uint8_t *fmt)
{
    vl_secure_zero(h, VAULT_STORE_HEADER_SIZE);
    vl_put_be32(h, HDR_MAGIC);
    h[4] = VAULT_STORE_CELL_VERSION;
    h[5] = (uint8_t)flags;
    vl_put_be16(h + 6, slot);
    vl_put_be32(h + 8, gen);
    vl_put_be16(h + 12, rlen);
    vl_put_be32(h + 16, rcrc);
    for (uint32_t i = 0; i < VAULT_STORE_FORMAT_ID_SIZE; i++) {
        h[20 + i] = fmt[i];
    }
    vl_put_be32(h + 28, vl_crc32(h, 28));
}

/* Parsed header kinds. */
enum { H_BAD = 0, H_OTHER_FORMAT, H_MARKER, H_RECORD };

static int parse_header(const uint8_t *h, uint32_t slot, const uint8_t *fmt,
                        uint32_t *gen, uint32_t *rlen, uint32_t *rcrc)
{
    uint32_t flags;
    if (vl_get_be32(h) != HDR_MAGIC ||
        vl_get_be32(h + 28) != vl_crc32(h, 28) ||
        h[4] != VAULT_STORE_CELL_VERSION || vl_get_be16(h + 14) != 0) {
        return H_BAD;
    }
    flags = h[5];
    if ((flags & ~FLAG_EMPTY) != 0 || vl_get_be16(h + 6) != slot) {
        return H_BAD;
    }
    if (!vl_equal(h + 20, fmt, VAULT_STORE_FORMAT_ID_SIZE)) {
        return H_OTHER_FORMAT;
    }
    *gen = vl_get_be32(h + 8);
    *rlen = vl_get_be16(h + 12);
    *rcrc = vl_get_be32(h + 16);
    if ((flags & FLAG_EMPTY) != 0) {
        if (*rlen != 0 || *rcrc != 0 || *gen > GEN_MAX_VALID) {
            return H_BAD;
        }
        return H_MARKER;
    }
    if (*gen == 0 || *gen > GEN_MAX_VALID ||
        *rlen < VAULT_STORE_MIN_RECORD || *rlen > VAULT_STORE_MAX_RECORD) {
        return H_BAD;
    }
    return H_RECORD;
}

int vault_store_marker_write(const vault_backend_t *be, uint32_t slot,
                             uint32_t cell, const uint8_t *format_id8,
                             uint32_t floor)
{
    uint8_t h[VAULT_STORE_HEADER_SIZE], rb[VAULT_STORE_HEADER_SIZE];
    uint32_t addr;
    int rc;
    if (be == NULL || format_id8 == NULL || floor > GEN_MAX_VALID ||
        cell >= VAULT_STORE_CELLS_PER_SLOT) {
        return VAULT_STORE_ERR_ARG;
    }
    if (slot >= VAULT_STORE_MAX_SLOTS) {
        return VAULT_STORE_ERR_SLOT;
    }
    addr = vl_rec_cell_addr(slot * VAULT_STORE_CELLS_PER_SLOT + cell);
    build_header(h, FLAG_EMPTY, slot, floor, 0, 0, format_id8);
    rc = vl_write_page(be, addr, h);
    if (rc != VL_OK) {
        return rc;
    }
    rc = vl_read(be, addr, rb, sizeof(rb));
    if (rc != VL_OK) {
        return rc;
    }
    return vl_equal(h, rb, sizeof(h)) ? VAULT_STORE_OK : VAULT_STORE_ERR_VERIFY;
}

int vault_store_marker_check(const vault_backend_t *be, uint32_t slot,
                             uint32_t cell, const uint8_t *format_id8,
                             uint32_t *floor_out)
{
    uint8_t h[VAULT_STORE_HEADER_SIZE];
    uint32_t gen = 0, rlen = 0, rcrc = 0;
    int rc;
    if (floor_out != NULL) {
        *floor_out = 0;
    }
    if (be == NULL || format_id8 == NULL || cell >= VAULT_STORE_CELLS_PER_SLOT) {
        return VAULT_STORE_ERR_ARG;
    }
    if (slot >= VAULT_STORE_MAX_SLOTS) {
        return VAULT_STORE_ERR_SLOT;
    }
    rc = vl_read(be, vl_rec_cell_addr(slot * 2u + cell), h, sizeof(h));
    if (rc != VL_OK) {
        return rc;
    }
    if (parse_header(h, slot, format_id8, &gen, &rlen, &rcrc) != H_MARKER) {
        return 0;
    }
    if (floor_out != NULL) {
        *floor_out = gen;
    }
    return 1;
}

/* Classify one cell against format ID fid. keep != 0 leaves the decrypted
 * payload in s->payload. fingerprint == 0 (proof path) never computes the
 * plaintext CRC-32/FNV-1a fingerprints. */
static int classify(vault_store_t *s, uint32_t slot, uint32_t cell,
                    const uint8_t *fid, int keep, int fingerprint, cinfo_t *ci)
{
    uint8_t h[VAULT_STORE_HEADER_SIZE];
    uint32_t addr, gen = 0, rlen = 0, rcrc = 0, plen = 0;
    int rc, kind;

    ci->cls = VAULT_CLS_D;
    ci->gen = 0;
    ci->rec_len = 0;
    ci->plen = 0;
    ci->fp_crc = 0;
    ci->fp_fnv = 0;

    addr = vl_rec_cell_addr(slot * VAULT_STORE_CELLS_PER_SLOT + cell);
    rc = vl_read(&s->backend, addr, h, sizeof(h));
    if (rc != VL_OK) {
        return rc;
    }
    kind = parse_header(h, slot, fid, &gen, &rlen, &rcrc);
    if (kind == H_BAD) {
        return VAULT_STORE_OK;
    }
    if (kind == H_OTHER_FORMAT) {
        ci->cls = VAULT_CLS_R;
        return VAULT_STORE_OK;
    }
    if (kind == H_MARKER) {
        ci->cls = VAULT_CLS_M;
        ci->gen = gen;
        return VAULT_STORE_OK;
    }
    rc = vl_read(&s->backend, addr + VAULT_STORE_HEADER_SIZE, s->verify, rlen);
    if (rc != VL_OK) {
        clear_workspace(s);
        return rc;
    }
    if (vl_crc32(s->verify, rlen) != rcrc) {
        clear_workspace(s);
        return VAULT_STORE_OK;   /* D */
    }
    rc = vault_record_decrypt(s->verify, rlen, s->payload, sizeof(s->payload),
                              &plen);
    vl_secure_zero(s->verify, sizeof(s->verify));
    if (rc == VAULT_RECORD_ERR_AUTH) {
        ci->cls = VAULT_CLS_U;
        clear_workspace(s);
        return VAULT_STORE_OK;
    }
    if (rc == VAULT_RECORD_ERR_FORMAT || rc == VAULT_RECORD_ERR_VERSION) {
        clear_workspace(s);
        return VAULT_STORE_OK;   /* D */
    }
    if (rc != VAULT_RECORD_OK) {
        clear_workspace(s);
        return map_record_error(rc);
    }
    if (plen < VAULT_STORE_BINDING_SIZE || vl_get_be32(s->payload) != slot ||
        vl_get_be32(s->payload + 4) != gen) {
        ci->cls = VAULT_CLS_U;
        clear_workspace(s);
        return VAULT_STORE_OK;
    }
    ci->cls = VAULT_CLS_V;
    ci->gen = gen;
    ci->rec_len = rlen;
    ci->plen = plen;
    if (fingerprint) {
        volatile uint32_t f = 2166136261u;
#if defined(VAULTOS_HOST_TEST)
        vault_store_test_fp_count++;
#endif
        ci->fp_crc = vl_crc32(s->payload + VAULT_STORE_BINDING_SIZE,
                              plen - VAULT_STORE_BINDING_SIZE);
        for (uint32_t i = VAULT_STORE_BINDING_SIZE; i < plen; i++) {
            f = (f ^ s->payload[i]) * 16777619u;
        }
        ci->fp_fnv = f;
        f = 0;
    }
    if (!keep) {
        clear_workspace(s);
    }
    return VAULT_STORE_OK;
}

static int precheck(vault_store_t *s, uint32_t slot)
{
    if (s == NULL) {
        return VAULT_STORE_ERR_ARG;
    }
    if (slot >= VAULT_STORE_MAX_SLOTS) {
        return VAULT_STORE_ERR_SLOT;
    }
    if (!s->format_set) {
        return VAULT_STORE_ERR_NOT_FORMATTED;
    }
    return VAULT_STORE_OK;
}

static int analyse(vault_store_t *s, uint32_t slot, vault_slot_info_t *info,
                   cinfo_t *ci)
{
    int nv = 0, nu = 0, nd = 0;
    for (uint32_t c = 0; c < 2; c++) {
        int rc = classify(s, slot, c, s->format_id, 0, 1, &ci[c]);
        if (rc != VAULT_STORE_OK) {
            return rc;
        }
    }
    info->newest = -1;
    info->g_valid = 0;
    info->g_floor = 0;
    for (uint32_t c = 0; c < 2; c++) {
        info->cls[c] = ci[c].cls;
        info->gen[c] = (ci[c].cls == VAULT_CLS_V || ci[c].cls == VAULT_CLS_M)
                           ? ci[c].gen : 0;
        if (ci[c].cls == VAULT_CLS_V) {
            nv++;
            if (ci[c].gen > info->g_valid) {
                info->g_valid = ci[c].gen;
            }
        } else if (ci[c].cls == VAULT_CLS_M) {
            if (ci[c].gen > info->g_floor) {
                info->g_floor = ci[c].gen;
            }
        } else if (ci[c].cls == VAULT_CLS_U) {
            nu++;
        } else {
            nd++;
        }
    }
    if (nv == 2) {
        if (ci[0].gen != ci[1].gen) {
            info->state = VAULT_SLOT_REDUNDANT;
            info->newest = ci[0].gen > ci[1].gen ? 0 : 1;
        } else {
            info->newest = 0;
            info->state = (ci[0].plen == ci[1].plen &&
                           ci[0].fp_crc == ci[1].fp_crc &&
                           ci[0].fp_fnv == ci[1].fp_fnv)
                              ? VAULT_SLOT_DUP : VAULT_SLOT_CONFLICT;
        }
    } else if (nv == 1) {
        info->newest = ci[0].cls == VAULT_CLS_V ? 0 : 1;
        info->state = nu > 0 ? VAULT_SLOT_TAMPER
                    : nd > 0 ? VAULT_SLOT_DEGRADED : VAULT_SLOT_SINGLE;
    } else if (nu > 0) {
        info->state = VAULT_SLOT_AUTHFAIL;
    } else if (nd > 0) {
        info->state = VAULT_SLOT_CORRUPT;
    } else {
        info->state = VAULT_SLOT_BLANK;
    }
    return VAULT_STORE_OK;
}

static int slot_info_impl(vault_store_t *s, uint32_t slot,
                          vault_slot_info_t *info, cinfo_t *ci)
{
    int rc;
    if (info == NULL) {
        return VAULT_STORE_ERR_ARG;
    }
    vl_secure_zero(info, sizeof(*info));
    info->newest = -1;
    rc = precheck(s, slot);
    if (rc != VAULT_STORE_OK) {
        return rc;
    }
    if (!vault_keys_is_unlocked()) {
        return VAULT_STORE_ERR_LOCKED;
    }
    rc = analyse(s, slot, info, ci);
    clear_workspace(s);
    return rc;
}

static int get_impl(vault_store_t *s, uint32_t slot, uint8_t *out,
                    uint32_t capacity, uint32_t *len_out,
                    uint32_t *generation_out, uint32_t *flags_out,
                    cinfo_t *ci)
{
    vault_slot_info_t info;
    cinfo_t *chosen = &ci[2];
    uint32_t data_len;
    int rc;

    if (len_out != NULL) {
        *len_out = 0;
    }
    if (generation_out != NULL) {
        *generation_out = 0;
    }
    if (flags_out != NULL) {
        *flags_out = 0;
    }
    if (out != NULL) {
        vl_secure_zero(out, capacity);
    }
    if (s == NULL || len_out == NULL || (out == NULL && capacity != 0)) {
        return VAULT_STORE_ERR_ARG;
    }
    rc = precheck(s, slot);
    if (rc != VAULT_STORE_OK) {
        return rc;
    }
    if (!vault_keys_is_unlocked()) {
        return VAULT_STORE_ERR_LOCKED;
    }
    rc = analyse(s, slot, &info, ci);
    if (rc != VAULT_STORE_OK) {
        clear_workspace(s);
        return rc;
    }
    switch (info.state) {
    case VAULT_SLOT_BLANK:    return VAULT_STORE_ERR_NOT_FOUND;
    case VAULT_SLOT_CONFLICT: return VAULT_STORE_ERR_CONFLICT;
    case VAULT_SLOT_AUTHFAIL: return VAULT_STORE_ERR_AUTH;
    case VAULT_SLOT_CORRUPT:  return VAULT_STORE_ERR_CORRUPT;
    default: break;
    }
    /* Re-read the chosen cell so its payload is in the workspace. */
    rc = classify(s, slot, (uint32_t)info.newest, s->format_id, 1, 1, chosen);
    if (rc != VAULT_STORE_OK) {
        clear_workspace(s);
        return rc;
    }
    if (chosen->cls != VAULT_CLS_V || chosen->gen != info.g_valid) {
        clear_workspace(s);
        return VAULT_STORE_ERR_CORRUPT;
    }
    data_len = chosen->plen - VAULT_STORE_BINDING_SIZE;
    if (capacity < data_len) {
        clear_workspace(s);
        return VAULT_STORE_ERR_BUFFER;
    }
    for (uint32_t i = 0; i < data_len; i++) {
        out[i] = s->payload[VAULT_STORE_BINDING_SIZE + i];
    }
    *len_out = data_len;
    if (generation_out != NULL) {
        *generation_out = chosen->gen;
    }
    if (flags_out != NULL) {
        *flags_out = (info.state == VAULT_SLOT_DUP ? VAULT_STORE_F_DUP : 0u) |
                     (info.state == VAULT_SLOT_DEGRADED ? VAULT_STORE_F_DEGRADED : 0u) |
                     (info.state == VAULT_SLOT_TAMPER ? VAULT_STORE_F_TAMPER : 0u);
    }
    clear_workspace(s);
    return VAULT_STORE_OK;
}

static int put_impl(vault_store_t *s, uint32_t slot, const uint8_t *data,
                    uint32_t len, uint32_t *generation_out, cinfo_t *ci)
{
    vault_slot_info_t info;
    cinfo_t *fin = &ci[2];
    uint32_t base, new_gen, rlen = 0, padded, addr, target = 0;
    uint8_t header[VAULT_STORE_HEADER_SIZE], hb[VAULT_STORE_HEADER_SIZE];
    int rc, pre_marker = 0;

    if (generation_out != NULL) {
        *generation_out = 0;
    }
    if (s == NULL || (data == NULL && len != 0)) {
        return VAULT_STORE_ERR_ARG;
    }
    rc = precheck(s, slot);
    if (rc != VAULT_STORE_OK) {
        return rc;
    }
    if (len > VAULT_STORE_MAX_DATA) {
        return VAULT_STORE_ERR_TOO_LARGE;
    }
    if (!vault_keys_is_unlocked()) {
        return VAULT_STORE_ERR_LOCKED;
    }

    /* 1. Classify and choose the target. Only V cells and validated markers
     *    feed the generation. Nothing is written until a policy allows it. */
    rc = analyse(s, slot, &info, ci);
    clear_workspace(s);
    if (rc != VAULT_STORE_OK) {
        return rc;
    }
    switch (info.state) {
    case VAULT_SLOT_BLANK:
        target = 0;
        break;
    case VAULT_SLOT_SINGLE:
        target = info.newest == 0 ? 1u : 0u;
        break;
    case VAULT_SLOT_REDUNDANT:
        target = info.newest == 0 ? 1u : 0u;
        pre_marker = 1;
        break;
    case VAULT_SLOT_DUP:
        target = 1;
        pre_marker = 1;
        break;
    case VAULT_SLOT_CONFLICT: return VAULT_STORE_ERR_CONFLICT;
    case VAULT_SLOT_DEGRADED: return VAULT_STORE_ERR_DEGRADED;
    case VAULT_SLOT_TAMPER:
    case VAULT_SLOT_AUTHFAIL: return VAULT_STORE_ERR_AUTH;
    default:                  return VAULT_STORE_ERR_CORRUPT;
    }
    base = info.g_valid > info.g_floor ? info.g_valid : info.g_floor;
    if (base >= GEN_MAX_VALID) {
        return VAULT_STORE_ERR_FULL;
    }
    new_gen = base + 1u;

    /* 2. Encrypt before touching storage. */
    vl_put_be32(s->payload, slot);
    vl_put_be32(s->payload + 4, new_gen);
    for (uint32_t i = 0; i < len; i++) {
        s->payload[VAULT_STORE_BINDING_SIZE + i] = data[i];
    }
    rc = vault_record_encrypt(s->payload, VAULT_STORE_BINDING_SIZE + len,
                              s->record, sizeof(s->record), &rlen);
    vl_secure_zero(s->payload, sizeof(s->payload));
    if (rc != VAULT_RECORD_OK) {
        clear_workspace(s);
        return map_record_error(rc);
    }

    /* 3. Pre-marker: the cell being overwritten becomes M first. */
    if (pre_marker) {
        rc = vault_store_marker_write(&s->backend, slot, target, s->format_id,
                                      base);
        if (rc != VAULT_STORE_OK) {
            clear_workspace(s);
            return rc;
        }
    }

    /* 4. Record pages first. */
    addr = vl_rec_cell_addr(slot * VAULT_STORE_CELLS_PER_SLOT + target);
    padded = (rlen + VL_PAGE - 1u) & ~(VL_PAGE - 1u);
    for (uint32_t i = rlen; i < padded; i++) {
        s->record[i] = 0xFF;
    }
    for (uint32_t off = 0; off < padded; off += VL_PAGE) {
        rc = vl_write_page(&s->backend, addr + VAULT_STORE_HEADER_SIZE + off,
                           s->record + off);
        if (rc != VL_OK) {
            clear_workspace(s);
            return rc;
        }
    }

    /* 5. Read back and validate the complete record before committing. */
    rc = vl_read(&s->backend, addr + VAULT_STORE_HEADER_SIZE, s->verify, rlen);
    if (rc != VL_OK) {
        clear_workspace(s);
        return rc;
    }
    if (!vl_equal(s->verify, s->record, rlen)) {
        clear_workspace(s);
        return VAULT_STORE_ERR_VERIFY;
    }
    {
        uint32_t plen = 0;
        rc = vault_record_decrypt(s->verify, rlen, s->payload,
                                  sizeof(s->payload), &plen);
        if (rc != VAULT_RECORD_OK || plen != VAULT_STORE_BINDING_SIZE + len ||
            vl_get_be32(s->payload) != slot ||
            vl_get_be32(s->payload + 4) != new_gen) {
            clear_workspace(s);
            return rc != VAULT_RECORD_OK && rc != VAULT_RECORD_ERR_AUTH
                       ? map_record_error(rc) : VAULT_STORE_ERR_VERIFY;
        }
        vl_secure_zero(s->payload, sizeof(s->payload));
    }

    /* 6. Commit: header page last. From here every failure is INDETERMINATE. */
    build_header(header, 0, slot, new_gen, rlen, vl_crc32(s->record, rlen),
                 s->format_id);
    rc = vl_write_page(&s->backend, addr, header);
    if (rc != VL_OK) {
        clear_workspace(s);
        return VAULT_STORE_ERR_INDETERMINATE;
    }
    rc = vl_read(&s->backend, addr, hb, sizeof(hb));
    if (rc != VL_OK || !vl_equal(hb, header, sizeof(hb))) {
        clear_workspace(s);
        return VAULT_STORE_ERR_INDETERMINATE;
    }
    rc = classify(s, slot, target, s->format_id, 0, 1, fin);
    clear_workspace(s);
    if (rc != VAULT_STORE_OK || fin->cls != VAULT_CLS_V || fin->gen != new_gen ||
        fin->plen != VAULT_STORE_BINDING_SIZE + len) {
        return VAULT_STORE_ERR_INDETERMINATE;
    }
    if (generation_out != NULL) {
        *generation_out = new_gen;
    }
    return VAULT_STORE_OK;
}

static int wipe_slot_impl(vault_store_t *s, uint32_t slot, cinfo_t *ci)
{
    uint32_t floor = 0;
    int rc;
    rc = precheck(s, slot);
    if (rc != VAULT_STORE_OK) {
        return rc;
    }
    if (vault_keys_is_unlocked()) {
        vault_slot_info_t info;
        rc = analyse(s, slot, &info, ci);
        clear_workspace(s);
        if (rc != VAULT_STORE_OK) {
            return rc;
        }
        floor = info.g_valid > info.g_floor ? info.g_valid : info.g_floor;
    } else {
        for (uint32_t c = 0; c < 2; c++) {
            uint32_t f = 0;
            rc = vault_store_marker_check(&s->backend, slot, c, s->format_id, &f);
            if (rc < 0) {
                return rc;
            }
            if (rc == 1 && f > floor) {
                floor = f;
            }
        }
    }
    for (uint32_t c = 0; c < 2; c++) {
        rc = vault_store_marker_write(&s->backend, slot, c, s->format_id, floor);
        if (rc != VAULT_STORE_OK) {
            return rc;
        }
    }
    return VAULT_STORE_OK;
}

static int recover_discard_impl(vault_store_t *s, uint32_t slot, cinfo_t *ci)
{
    vault_slot_info_t info;
    uint32_t base;
    int rc = precheck(s, slot);
    if (rc != VAULT_STORE_OK) {
        return rc;
    }
    if (!vault_keys_is_unlocked()) {
        return VAULT_STORE_ERR_LOCKED;
    }
    rc = analyse(s, slot, &info, ci);
    clear_workspace(s);
    if (rc != VAULT_STORE_OK) {
        return rc;
    }
    if (info.state != VAULT_SLOT_DEGRADED && info.state != VAULT_SLOT_TAMPER &&
        info.state != VAULT_SLOT_AUTHFAIL && info.state != VAULT_SLOT_CORRUPT) {
        return VAULT_STORE_ERR_STATE;
    }
    base = info.g_valid > info.g_floor ? info.g_valid : info.g_floor;
    for (uint32_t c = 0; c < 2; c++) {
        if (info.cls[c] == VAULT_CLS_V || info.cls[c] == VAULT_CLS_M) {
            continue;
        }
        rc = vault_store_marker_write(&s->backend, slot, c, s->format_id, base);
        if (rc != VAULT_STORE_OK) {
            return rc;
        }
    }
    return VAULT_STORE_OK;
}

static int recover_keep_impl(vault_store_t *s, uint32_t slot,
                             uint32_t keep_cell, cinfo_t *ci)
{
    vault_slot_info_t info;
    int rc = precheck(s, slot);
    if (rc != VAULT_STORE_OK) {
        return rc;
    }
    if (keep_cell > 1u) {
        return VAULT_STORE_ERR_ARG;
    }
    if (!vault_keys_is_unlocked()) {
        return VAULT_STORE_ERR_LOCKED;
    }
    rc = analyse(s, slot, &info, ci);
    clear_workspace(s);
    if (rc != VAULT_STORE_OK) {
        return rc;
    }
    if (info.state != VAULT_SLOT_CONFLICT ||
        info.cls[keep_cell] != VAULT_CLS_V) {
        return VAULT_STORE_ERR_STATE;
    }
    return vault_store_marker_write(&s->backend, slot, 1u - keep_cell,
                                    s->format_id, info.g_valid);
}

/* ---------------- Batch 3A: single-exit wrappers ----------------
 * Every public classification entry point zeroes its cinfo_t locals
 * (generation, length and the plaintext CRC-32/FNV-1a fingerprints) on
 * every return path. Best effort: no compiler-resistant erasure is claimed. */
int vault_store_slot_info(vault_store_t *s, uint32_t slot,
                          vault_slot_info_t *info)
{
    cinfo_t ci[2];
    int rc = slot_info_impl(s, slot, info, ci);
    ci_clear(ci, (uint32_t)(sizeof(ci) / sizeof(ci[0])));
    return rc;
}

int vault_store_get(vault_store_t *s, uint32_t slot, uint8_t *out,
                    uint32_t capacity, uint32_t *len_out,
                    uint32_t *generation_out, uint32_t *flags_out)
{
    cinfo_t ci[3];
    int rc = get_impl(s, slot, out, capacity, len_out, generation_out,
                      flags_out, ci);
    ci_clear(ci, (uint32_t)(sizeof(ci) / sizeof(ci[0])));
    return rc;
}

int vault_store_put(vault_store_t *s, uint32_t slot, const uint8_t *data,
                    uint32_t len, uint32_t *generation_out)
{
    cinfo_t ci[3];
    int rc = put_impl(s, slot, data, len, generation_out, ci);
    ci_clear(ci, (uint32_t)(sizeof(ci) / sizeof(ci[0])));
    return rc;
}

int vault_store_wipe_slot(vault_store_t *s, uint32_t slot)
{
    cinfo_t ci[2];
    int rc = wipe_slot_impl(s, slot, ci);
    ci_clear(ci, (uint32_t)(sizeof(ci) / sizeof(ci[0])));
    return rc;
}

int vault_store_recover_discard(vault_store_t *s, uint32_t slot)
{
    cinfo_t ci[2];
    int rc = recover_discard_impl(s, slot, ci);
    ci_clear(ci, (uint32_t)(sizeof(ci) / sizeof(ci[0])));
    return rc;
}

int vault_store_recover_keep(vault_store_t *s, uint32_t slot,
                             uint32_t keep_cell)
{
    cinfo_t ci[2];
    int rc = recover_keep_impl(s, slot, keep_cell, ci);
    ci_clear(ci, (uint32_t)(sizeof(ci) / sizeof(ci[0])));
    return rc;
}

/*
 * Proof classifier (Batch 3A). Needs the candidate keys installed. Scans the
 * cells in fixed order and stops at the FIRST cell that classifies V under
 * format ID fid8. Header parsing, body CRC, record authentication and the
 * slot/generation binding are the same code as classify(); plaintext
 * fingerprints are never computed. Cells of other format IDs, markers and
 * damaged cells are never decrypted; vault_record_decrypt authenticates
 * before it decrypts, so a wrong key decrypts nothing. Exactly one record is
 * decrypted on success, inside the workspace, and zeroed before return.
 */
int vault_store_proof_find(vault_store_t *s, const uint8_t *fid8, int *found)
{
    cinfo_t ci;
    int rc = VAULT_STORE_OK;

    if (found != NULL) {
        *found = 0;
    }
    if (s == NULL || fid8 == NULL || found == NULL) {
        return VAULT_STORE_ERR_ARG;
    }
    if (!vault_keys_is_unlocked()) {
        return VAULT_STORE_ERR_LOCKED;
    }
    for (uint32_t slot = 0; slot < VAULT_STORE_MAX_SLOTS && !*found; slot++) {
        for (uint32_t c = 0; c < VAULT_STORE_CELLS_PER_SLOT; c++) {
            rc = classify(s, slot, c, fid8, 0, 0, &ci);
            if (rc != VAULT_STORE_OK) {
                break;
            }
            if (ci.cls == VAULT_CLS_V) {
                *found = 1;
                break;
            }
        }
        if (rc != VAULT_STORE_OK) {
            *found = 0;
            break;
        }
    }
    ci_clear(&ci, 1);
    clear_workspace(s);
    return rc;
}