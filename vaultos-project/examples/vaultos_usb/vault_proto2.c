/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VOSP/2 (Batch 1 R5). See vault_proto2.h. No libc formatting is used so the
 * module builds freestanding. Request bytes are never copied into a response.
 */
#include "vault_proto2.h"
#include <stddef.h>

typedef struct { const uint8_t *p; uint32_t n; } tok_t;

/* ---------------- response buffer ---------------- */

static void r_reset(vosp2_t *p)
{
    vl_secure_zero(p->resp, sizeof(p->resp));
    p->rlen = 0;
    p->overflow = 0;
}

static void r_str(vosp2_t *p, const char *s)
{
    while (*s != '\0') {
        if (p->rlen >= VOSP2_MAX_RESPONSE) {
            p->overflow = 1;
            return;
        }
        p->resp[p->rlen++] = *s++;
    }
}

static void r_u32(vosp2_t *p, uint32_t v)
{
    char d[11];
    int n = 0;
    do {
        d[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v != 0u);
    while (n > 0) {
        char c[2] = {d[--n], '\0'};
        r_str(p, c);
    }
}

static const char HEXD[] = "0123456789ABCDEF";

static void r_hex(vosp2_t *p, const uint8_t *b, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        char c[3] = {HEXD[b[i] >> 4], HEXD[b[i] & 15u], '\0'};
        r_str(p, c);
    }
}

static void r_hex32(vosp2_t *p, uint32_t v)
{
    uint8_t b[4];
    vl_put_be32(b, v);
    r_hex(p, b, 4);
}

static void r_eol(vosp2_t *p)
{
    r_str(p, "\r\n");
}

static int r_send(vosp2_t *p)
{
    int rc;
    if (p->overflow) {
        r_reset(p);
        r_str(p, "ERR 500 INTERNAL\r\n");
    }
    rc = p->write(p->wctx, (const uint8_t *)p->resp, p->rlen);
    r_reset(p);
    return rc == 0 ? 0 : -1;
}

static void r_err(vosp2_t *p, int code, const char *name)
{
    r_reset(p);
    r_str(p, "ERR ");
    r_u32(p, (uint32_t)code);
    r_str(p, " ");
    r_str(p, name);
    r_eol(p);
}

/* ---------------- error mapping ---------------- */

static void r_rc(vosp2_t *p, int rc)
{
    switch (rc) {
    case VSESS_ERR_UNLOCK:           r_err(p, 301, "UNLOCK_FAILED"); return;
    case VSESS_ERR_NOT_PROV:         r_err(p, 302, "NOT_PROVISIONED"); return;
    case VSESS_ERR_STATE:
    case VAULT_STORE_ERR_STATE:
    case VAULT_STORE_ERR_LOCKED:     r_err(p, 303, "WRONG_STATE"); return;
    case VSESS_ERR_CONFIRM:          r_err(p, 304, "CONFIRM"); return;
    case VSESS_ERR_BUSY:             r_err(p, 305, "BUSY"); return;
    case VSESS_ERR_RECOVERY:         r_err(p, 306, "RECOVERY_REQUIRED"); return;
    case VSESS_ERR_PROOF:            r_err(p, 307, "PROOF_FAILED"); return;
    case VSESS_ERR_AUTH_REQUIRED:
        r_reset(p);
        r_str(p, "# hint=data present: use META REPAIR or FORMAT AUTH\r\n");
        r_str(p, "ERR 309 AUTH_REQUIRED\r\n");
        return;
    case VSESS_ERR_RETRY:            r_err(p, 310, "RETRY_LATER"); return;
    case VSESS_ERR_AREA_UNKNOWN:     r_err(p, 311, "AREA_UNKNOWN"); return;
    case VSESS_ERR_DATA_PRESENT:
        r_reset(p);
        r_str(p, "# hint=data present: use META REPAIR\r\n");
        r_str(p, "ERR 312 DATA_PRESENT\r\n");
        return;
    case VSESS_ERR_UNPROVABLE:       r_err(p, 313, "UNPROVABLE_DATA"); return;
    case VAULT_STORE_ERR_NOT_FOUND:  r_err(p, 401, "NOT_FOUND"); return;
    case VAULT_STORE_ERR_CORRUPT:    r_err(p, 402, "CORRUPT"); return;
    case VAULT_STORE_ERR_AUTH:       r_err(p, 403, "AUTH"); return;
    case VAULT_STORE_ERR_CONFLICT:   r_err(p, 404, "CONFLICT"); return;
    case VAULT_STORE_ERR_DEGRADED:   r_err(p, 405, "DEGRADED"); return;
    case VAULT_STORE_ERR_FULL:       r_err(p, 406, "FULL"); return;
    case VAULT_STORE_ERR_INDETERMINATE: r_err(p, 407, "INDETERMINATE"); return;
    case VAULT_STORE_ERR_NOT_FORMATTED: r_err(p, 408, "NOT_FORMATTED"); return;
    case VAULT_STORE_ERR_TOO_LARGE:  r_err(p, 409, "TOO_LARGE"); return;
    case VAULT_STORE_ERR_BACKEND:    r_err(p, 410, "BACKEND"); return;
    case VAULT_STORE_ERR_VERIFY:     r_err(p, 411, "VERIFY"); return;
    case VAULT_STORE_ERR_SLOT:       r_err(p, 412, "SLOT_RANGE"); return;
    default:                         r_err(p, 500, "INTERNAL"); return;
    }
}

/* ---------------- names ---------------- */

static const char *state_name(vsess_state_t s)
{
    switch (s) {
    case VSESS_LOCKED:               return "LOCKED";
    case VSESS_PROVISIONING_PENDING: return "PROVISIONING_PENDING";
    case VSESS_UNLOCKED:             return "UNLOCKED";
    default:                         return "RECOVERY_REQUIRED";
    }
}

static const char *layout_name(vm_layout_t l)
{
    switch (l) {
    case VM_L_UNFORMATTED:       return "UNFORMATTED";
    case VM_L_FORMAT_INCOMPLETE: return "FORMAT_INCOMPLETE";
    case VM_L_FMT_CONFLICT:      return "FMT_CONFLICT";
    case VM_L_UNSUPPORTED:       return "UNSUPPORTED";
    case VM_L_META_INVALID:      return "META_INVALID";
    case VM_L_META_MISMATCH:     return "META_MISMATCH";
    case VM_L_META_CONFLICT:     return "META_CONFLICT";
    case VM_L_UNPROVISIONED:     return "UNPROVISIONED";
    default:                     return "PROVISIONED";
    }
}

static const char *slot_name(vault_slot_state_t s)
{
    switch (s) {
    case VAULT_SLOT_BLANK:     return "BLANK";
    case VAULT_SLOT_SINGLE:    return "SINGLE";
    case VAULT_SLOT_REDUNDANT: return "REDUNDANT";
    case VAULT_SLOT_DUP:       return "DUP";
    case VAULT_SLOT_CONFLICT:  return "CONFLICT";
    case VAULT_SLOT_DEGRADED:  return "DEGRADED";
    case VAULT_SLOT_TAMPER:    return "TAMPER";
    case VAULT_SLOT_AUTHFAIL:  return "AUTHFAIL";
    default:                   return "CORRUPT";
    }
}

static const char *cls_name(vault_cell_class_t c)
{
    switch (c) {
    case VAULT_CLS_M: return "M";
    case VAULT_CLS_V: return "V";
    case VAULT_CLS_U: return "U";
    case VAULT_CLS_R: return "R";
    default:          return "D";
    }
}

/* ---------------- argument parsing ---------------- */

static int kw(const tok_t *t, const char *w)
{
    uint32_t i = 0;
    for (; w[i] != '\0'; i++) {
        uint8_t c;
        if (i >= t->n) {
            return 0;
        }
        c = t->p[i];
        if (c >= 'a' && c <= 'z') {
            c = (uint8_t)(c - 32u);
        }
        if (c != (uint8_t)w[i]) {
            return 0;
        }
    }
    return i == t->n;
}

/* Canonical decimal <= 9 digits. 0 ok, -1 malformed. */
static int dec(const tok_t *t, uint32_t *v)
{
    uint32_t x = 0;
    if (t->n == 0 || t->n > 9 || (t->n > 1 && t->p[0] == '0')) {
        return -1;
    }
    for (uint32_t i = 0; i < t->n; i++) {
        if (t->p[i] < '0' || t->p[i] > '9') {
            return -1;
        }
        x = x * 10u + (uint32_t)(t->p[i] - '0');
    }
    *v = x;
    return 0;
}

static int hexval(uint8_t c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode hex into out (cap bytes). Returns byte count, or -1. */
static int hexdec(const tok_t *t, uint8_t *out, uint32_t cap)
{
    if (t->n == 0 || (t->n & 1u) != 0 || t->n / 2u > cap) {
        return -1;
    }
    for (uint32_t i = 0; i < t->n; i += 2) {
        int hi = hexval(t->p[i]), lo = hexval(t->p[i + 1]);
        if (hi < 0 || lo < 0) {
            vl_secure_zero(out, cap);
            return -1;
        }
        out[i / 2u] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(t->n / 2u);
}

static int hex_exact(const tok_t *t, uint8_t *out, uint32_t n)
{
    if (t->n != 2u * n) {
        return -1;
    }
    return hexdec(t, out, n) == (int)n ? 0 : -1;
}

static int code8(const tok_t *t, uint32_t *code)
{
    uint8_t b[4];
    if (hex_exact(t, b, 4) != 0) {
        return -1;
    }
    *code = vl_get_be32(b);
    return 0;
}

/* Slot: 107 if malformed, 412 if out of range, 0 ok. */
static int slot_arg(const tok_t *t, uint32_t *slot)
{
    if (dec(t, slot) != 0) {
        return 107;
    }
    return *slot < VAULT_STORE_MAX_SLOTS ? 0 : 412;
}

/* ---------------- command handlers ---------------- */

static void ok_line(vosp2_t *p, const char *s)
{
    r_str(p, "OK ");
    r_str(p, s);
    r_eol(p);
}

static void confirm_resp(vosp2_t *p, int rc, uint32_t code, const char *what)
{
    if (rc != VSESS_OK) {
        r_rc(p, rc);
        return;
    }
    r_str(p, "# confirm=");
    r_hex32(p, code);
    r_str(p, " ttl_s=60");
    r_eol(p);
    ok_line(p, what);
}

static void cmd_help(vosp2_t *p)
{
    r_str(p, "# HELP STATUS LOCK UNLOCK <m64>\r\n");
    r_str(p, "# PROV BEGIN <id32> <salt64> | PROV SECRET <m64> | PROV CANCEL\r\n");
    r_str(p, "# STORE <slot> <hex> | GET <slot> | LIST <page> | VERIFY [slot]\r\n");
    r_str(p, "# FORMAT REQUEST|RESUME | FORMAT CONFIRM <code>\r\n");
    r_str(p, "# WIPE REQUEST SLOT <slot>|VAULT | WIPE CONFIRM <code>\r\n");
    r_str(p, "# RECOVER REQUEST DISCARD|KEEP0|KEEP1 <slot> | RECOVER CONFIRM <code>\r\n");
    r_str(p, "# META REPAIR BEGIN <id32> <salt64>|SECRET <m64>|CONFIRM <c>|CANCEL\r\n");
    r_str(p, "# FORMAT AUTH BEGIN <salt64>|SECRET <m64>|CANCEL\r\n");
    ok_line(p, "HELP");
}

static void cmd_status(vosp2_t *p, uint32_t now)
{
    vsess_status_t st;
    int rc = vsess_status(p->sess, now, &st);
    if (rc != VSESS_OK) {
        r_rc(p, rc);
        return;
    }
    r_str(p, "# state=");
    r_str(p, state_name(st.state));
    r_str(p, " layout=");
    r_str(p, layout_name(st.layout));
    r_str(p, " formatting=");
    r_u32(p, (uint32_t)st.formatting);
    r_str(p, " progress=");
    r_u32(p, st.progress);
    r_str(p, " last_format_error=");
    r_str(p, st.last_format_error == 0 ? "none" : "yes");
    r_eol(p);
    r_str(p, "# backoff=");
    r_u32(p, (uint32_t)st.backoff_active);
    r_str(p, " hardware=unverified real_secrets=blocked");
    r_eol(p);
    ok_line(p, "STATUS proto=VOSP/2");
}

static void cmd_get(vosp2_t *p, uint32_t now, uint32_t slot)
{
    uint8_t out[VSESS_MAX_DATA];
    uint32_t len = 0, gen = 0, fl = 0;
    int rc = vsess_get(p->sess, now, slot, out, sizeof(out), &len, &gen, &fl);
    if (rc != VSESS_OK) {
        vl_secure_zero(out, sizeof(out));
        r_rc(p, rc);
        return;
    }
    r_str(p, "# data=");
    r_hex(p, out, len);
    r_eol(p);
    vl_secure_zero(out, sizeof(out));
    r_str(p, "# gen=");
    r_u32(p, gen);
    r_str(p, " flags=");
    if (fl == 0) {
        r_str(p, "none");
    } else {
        int first = 1;
        if (fl & VAULT_STORE_F_DUP) { r_str(p, "dup"); first = 0; }
        if (fl & VAULT_STORE_F_DEGRADED) { r_str(p, first ? "degraded" : ",degraded"); first = 0; }
        if (fl & VAULT_STORE_F_TAMPER) { r_str(p, first ? "tamper_suspected" : ",tamper_suspected"); }
    }
    r_eol(p);
    r_str(p, "OK GET len=");
    r_u32(p, len);
    r_eol(p);
}

static void cmd_list(vosp2_t *p, uint32_t now, uint32_t page)
{
    vsess_list_entry_t e[VSESS_LIST_PAGE_SLOTS];
    uint32_t n = 0;
    int rc = vsess_list(p->sess, now, page, e, &n);
    if (rc != VSESS_OK) {
        r_rc(p, rc);
        return;
    }
    for (uint32_t i = 0; i < n; i++) {
        r_str(p, "# slot=");
        r_u32(p, e[i].slot);
        r_str(p, " state=");
        r_str(p, slot_name(e[i].state));
        r_str(p, " gen=");
        r_u32(p, e[i].generation);
        r_eol(p);
    }
    r_str(p, "OK LIST page=");
    r_u32(p, page);
    r_eol(p);
}

static void cmd_verify(vosp2_t *p, uint32_t now, int has_slot, uint32_t slot)
{
    int rc;
    if (has_slot) {
        vault_slot_info_t in;
        rc = vsess_verify_slot(p->sess, now, slot, &in);
        if (rc != VSESS_OK) {
            r_rc(p, rc);
            return;
        }
        r_str(p, "# slot=");
        r_u32(p, slot);
        r_str(p, " state=");
        r_str(p, slot_name(in.state));
        r_str(p, " cell0=");
        r_str(p, cls_name(in.cls[0]));
        r_str(p, " cell1=");
        r_str(p, cls_name(in.cls[1]));
        r_str(p, " gen=");
        r_u32(p, in.g_valid);
        r_str(p, " floor=");
        r_u32(p, in.g_floor);
        r_eol(p);
    } else {
        vsess_verify_summary_t s;
        rc = vsess_verify_all(p->sess, now, &s);
        if (rc != VSESS_OK) {
            r_rc(p, rc);
            return;
        }
        r_str(p, "# checked=");
        r_u32(p, s.checked);
        r_str(p, " ok=");
        r_u32(p, s.ok);
        r_str(p, " problems=");
        r_u32(p, s.problems);
        if (s.problems > 0) {
            r_str(p, " first=");
            r_u32(p, s.first_problem_slot);
            r_str(p, " first_state=");
            r_str(p, slot_name(s.first_problem_state));
        }
        r_eol(p);
    }
    ok_line(p, "VERIFY");
}

/* Returns a protocol error (101..107) or 0 when a response was produced. */
static int dispatch(vosp2_t *p, tok_t *t, uint32_t n, uint32_t now)
{
    uint32_t slot = 0, code = 0, v = 0;
    int rc, e;

    if (kw(&t[0], "HELP")) {
        if (n != 1) return 106;
        (void)vsess_touch(p->sess, now);
        cmd_help(p);
        return 0;
    }
    if (kw(&t[0], "STATUS")) {
        if (n != 1) return 106;
        cmd_status(p, now);
        return 0;
    }
    if (kw(&t[0], "LOCK")) {
        if (n != 1) return 106;
        rc = vsess_lock(p->sess, now);
        if (rc != VSESS_OK) r_rc(p, rc); else ok_line(p, "LOCK");
        return 0;
    }
    if (kw(&t[0], "UNLOCK")) {
        uint8_t m[32];
        if (n != 2) return 106;
        if (hex_exact(&t[1], m, 32) != 0) return 107;
        rc = vsess_unlock(p->sess, now, m);
        vl_secure_zero(m, sizeof(m));
        if (rc != VSESS_OK) r_rc(p, rc); else ok_line(p, "UNLOCK");
        return 0;
    }
    if (kw(&t[0], "PROV")) {
        if (n < 2) return 106;
        if (kw(&t[1], "BEGIN")) {
            uint8_t id[16], salt[32];
            if (n != 4) return 106;
            if (hex_exact(&t[2], id, 16) != 0 || hex_exact(&t[3], salt, 32) != 0) {
                vl_secure_zero(id, sizeof(id));
                vl_secure_zero(salt, sizeof(salt));
                return 107;
            }
            rc = vsess_prov_begin(p->sess, now, id, salt);
            vl_secure_zero(id, sizeof(id));
            vl_secure_zero(salt, sizeof(salt));
            if (rc != VSESS_OK) r_rc(p, rc); else ok_line(p, "PROV BEGIN");
            return 0;
        }
        if (kw(&t[1], "SECRET")) {
            uint8_t m[32];
            if (n != 3) return 106;
            if (hex_exact(&t[2], m, 32) != 0) return 107;
            rc = vsess_prov_secret(p->sess, now, m);
            vl_secure_zero(m, sizeof(m));
            if (rc != VSESS_OK) r_rc(p, rc); else ok_line(p, "PROV DONE state=LOCKED");
            return 0;
        }
        if (kw(&t[1], "CANCEL")) {
            if (n != 2) return 106;
            rc = vsess_prov_cancel(p->sess, now);
            if (rc != VSESS_OK) r_rc(p, rc); else ok_line(p, "PROV CANCEL");
            return 0;
        }
        return 105;
    }
    if (kw(&t[0], "STORE")) {
        uint8_t d[VSESS_MAX_DATA];
        int dl;
        uint32_t gen = 0;
        if (n != 3) return 106;
        e = slot_arg(&t[1], &slot);
        if (e == 107) return 107;
        /* A token is at most 112 bytes (ERR 104 above), so the data is at most
         * 56 bytes here; hexdec still enforces the cap. */
        dl = hexdec(&t[2], d, sizeof(d));
        if (dl < 0) return 107;
        if (e != 0) {
            vl_secure_zero(d, sizeof(d));
            (void)vsess_touch(p->sess, now);
            r_err(p, 412, "SLOT_RANGE");
            return 0;
        }
        rc = vsess_store(p->sess, now, slot, d, (uint32_t)dl, &gen);
        vl_secure_zero(d, sizeof(d));
        if (rc != VSESS_OK) {
            r_rc(p, rc);
            return 0;
        }
        r_str(p, "OK STORE gen=");
        r_u32(p, gen);
        r_eol(p);
        return 0;
    }
    if (kw(&t[0], "GET")) {
        if (n != 2) return 106;
        e = slot_arg(&t[1], &slot);
        if (e == 107) return 107;
        if (e != 0) { (void)vsess_touch(p->sess, now); r_err(p, 412, "SLOT_RANGE"); return 0; }
        cmd_get(p, now, slot);
        return 0;
    }
    if (kw(&t[0], "LIST")) {
        if (n != 2) return 106;
        if (dec(&t[1], &v) != 0 || v >= VSESS_LIST_PAGES) return 107;
        cmd_list(p, now, v);
        return 0;
    }
    if (kw(&t[0], "VERIFY")) {
        if (n > 2) return 106;
        if (n == 2) {
            e = slot_arg(&t[1], &slot);
            if (e == 107) return 107;
            if (e != 0) { (void)vsess_touch(p->sess, now); r_err(p, 412, "SLOT_RANGE"); return 0; }
        }
        cmd_verify(p, now, n == 2, slot);
        return 0;
    }
    if (kw(&t[0], "FORMAT")) {
        if (n < 2) return 106;
        if (kw(&t[1], "REQUEST")) {
            if (n != 2) return 106;
            rc = vsess_format_request(p->sess, now, &code);
            confirm_resp(p, rc, code, "FORMAT REQUEST");
            return 0;
        }
        if (kw(&t[1], "RESUME")) {
            if (n != 2) return 106;
            rc = vsess_format_resume_request(p->sess, now, &code);
            confirm_resp(p, rc, code, "FORMAT RESUME");
            return 0;
        }
        if (kw(&t[1], "CONFIRM")) {
            if (n != 3) return 106;
            if (code8(&t[2], &code) != 0) {
                (void)vsess_touch(p->sess, now);    /* malformed code also invalidates */
                return 107;
            }
            rc = vsess_confirm(p->sess, now, VSESS_CONFIRM_FORMAT, code);
            if (rc != VSESS_OK) r_rc(p, rc); else ok_line(p, "FORMAT STARTED");
            return 0;
        }
        if (kw(&t[1], "AUTH")) {
            if (n < 3) return 106;
            if (kw(&t[2], "BEGIN")) {
                uint8_t salt[32];
                if (n != 4) return 106;
                if (hex_exact(&t[3], salt, 32) != 0) {
                    vl_secure_zero(salt, sizeof(salt));
                    return 107;
                }
                rc = vsess_fa_begin(p->sess, now, salt);
                vl_secure_zero(salt, sizeof(salt));
                if (rc != VSESS_OK) r_rc(p, rc); else ok_line(p, "FORMAT AUTH BEGIN");
                return 0;
            }
            if (kw(&t[2], "SECRET")) {
                uint8_t m[32];
                uint32_t pv = 0, rem = 0;
                int ready = 0;
                if (n != 4) return 106;
                if (hex_exact(&t[3], m, 32) != 0) {
                    vl_secure_zero(m, sizeof(m));
                    return 107;
                }
                rc = vsess_fa_secret(p->sess, now, m, &pv, &rem, &ready, &code);
                vl_secure_zero(m, sizeof(m));
                if (rc != VSESS_OK) {
                    r_rc(p, rc);
                    return 0;
                }
                r_str(p, "# proven=");
                r_u32(p, pv);
                r_str(p, " remaining=");
                r_u32(p, rem);
                r_eol(p);
                if (ready) {
                    r_str(p, "# confirm=");
                    r_hex32(p, code);
                    r_str(p, " ttl_s=60 (FORMAT CONFIRM <code> destroys all data)");
                    r_eol(p);
                }
                ok_line(p, "FORMAT AUTH SECRET");
                return 0;
            }
            if (kw(&t[2], "CANCEL")) {
                if (n != 3) return 106;
                rc = vsess_fa_cancel(p->sess, now);
                if (rc != VSESS_OK) r_rc(p, rc); else ok_line(p, "FORMAT AUTH CANCEL");
                return 0;
            }
            return 105;
        }
        return 105;
    }
    if (kw(&t[0], "META")) {
        if (n < 3) return 106;
        if (!kw(&t[1], "REPAIR")) return 105;
        if (kw(&t[2], "BEGIN")) {
            uint8_t id[16], salt[32];
            if (n != 5) return 106;
            if (hex_exact(&t[3], id, 16) != 0 || hex_exact(&t[4], salt, 32) != 0) {
                vl_secure_zero(id, sizeof(id));
                vl_secure_zero(salt, sizeof(salt));
                return 107;
            }
            rc = vsess_repair_begin(p->sess, now, id, salt);
            vl_secure_zero(id, sizeof(id));
            vl_secure_zero(salt, sizeof(salt));
            if (rc != VSESS_OK) r_rc(p, rc); else ok_line(p, "META REPAIR BEGIN");
            return 0;
        }
        if (kw(&t[2], "SECRET")) {
            uint8_t m[32];
            int noop = 0;
            if (n != 4) return 106;
            if (hex_exact(&t[3], m, 32) != 0) {
                vl_secure_zero(m, sizeof(m));
                return 107;
            }
            rc = vsess_repair_secret(p->sess, now, m, &noop, &code);
            vl_secure_zero(m, sizeof(m));
            if (rc != VSESS_OK) {
                r_rc(p, rc);
            } else if (noop) {
                ok_line(p, "META REPAIR NOOP");
            } else {
                r_str(p, "# proof=ok");
                r_eol(p);
                confirm_resp(p, VSESS_OK, code, "META REPAIR SECRET");
            }
            return 0;
        }
        if (kw(&t[2], "CONFIRM")) {
            if (n != 4) return 106;
            if (code8(&t[3], &code) != 0) {
                (void)vsess_touch(p->sess, now);
                return 107;
            }
            rc = vsess_repair_confirm(p->sess, now, code);
            if (rc != VSESS_OK) r_rc(p, rc); else ok_line(p, "META REPAIR DONE state=LOCKED");
            return 0;
        }
        if (kw(&t[2], "CANCEL")) {
            if (n != 3) return 106;
            rc = vsess_repair_cancel(p->sess, now);
            if (rc != VSESS_OK) r_rc(p, rc); else ok_line(p, "META REPAIR CANCEL");
            return 0;
        }
        return 105;
    }
    if (kw(&t[0], "WIPE")) {
        if (n < 2) return 106;
        if (kw(&t[1], "REQUEST")) {
            if (n < 3) return 106;
            if (kw(&t[2], "SLOT")) {
                if (n != 4) return 106;
                e = slot_arg(&t[3], &slot);
                if (e == 107) return 107;
                if (e != 0) { (void)vsess_touch(p->sess, now); r_err(p, 412, "SLOT_RANGE"); return 0; }
                rc = vsess_wipe_request_slot(p->sess, now, slot, &code);
                confirm_resp(p, rc, code, "WIPE REQUEST SLOT");
                return 0;
            }
            if (kw(&t[2], "VAULT")) {
                if (n != 3) return 106;
                rc = vsess_wipe_request_vault(p->sess, now, &code);
                confirm_resp(p, rc, code, "WIPE REQUEST VAULT");
                return 0;
            }
            return 105;
        }
        if (kw(&t[1], "CONFIRM")) {
            int fmt;
            if (n != 3) return 106;
            if (code8(&t[2], &code) != 0) {
                (void)vsess_touch(p->sess, now);
                return 107;
            }
            rc = vsess_confirm(p->sess, now, VSESS_CONFIRM_WIPE, code);
            fmt = p->sess->formatting;
            if (rc != VSESS_OK) r_rc(p, rc);
            else ok_line(p, fmt ? "WIPE VAULT STARTED" : "WIPE SLOT");
            return 0;
        }
        return 105;
    }
    if (kw(&t[0], "RECOVER")) {
        if (n < 2) return 106;
        if (kw(&t[1], "REQUEST")) {
            vsess_op_t op;
            if (n < 3) return 106;
            if (kw(&t[2], "DISCARD")) op = VSESS_OP_DISCARD;
            else if (kw(&t[2], "KEEP0")) op = VSESS_OP_KEEP0;
            else if (kw(&t[2], "KEEP1")) op = VSESS_OP_KEEP1;
            else return 105;
            if (n != 4) return 106;
            e = slot_arg(&t[3], &slot);
            if (e == 107) return 107;
            if (e != 0) { (void)vsess_touch(p->sess, now); r_err(p, 412, "SLOT_RANGE"); return 0; }
            rc = vsess_recover_request(p->sess, now, op, slot, &code);
            confirm_resp(p, rc, code, "RECOVER REQUEST");
            return 0;
        }
        if (kw(&t[1], "CONFIRM")) {
            if (n != 3) return 106;
            if (code8(&t[2], &code) != 0) {
                (void)vsess_touch(p->sess, now);
                return 107;
            }
            rc = vsess_confirm(p->sess, now, VSESS_CONFIRM_RECOVER, code);
            if (rc != VSESS_OK) r_rc(p, rc); else ok_line(p, "RECOVER");
            return 0;
        }
        return 105;
    }
    return 105;
}

static const char *proto_err_name(int e)
{
    switch (e) {
    case 100: return "EMPTY";
    case 101: return "LINE_TOO_LONG";
    case 102: return "BAD_CHAR";
    case 103: return "TOO_MANY_TOKENS";
    case 104: return "TOKEN_TOO_LONG";
    case 105: return "UNKNOWN_COMMAND";
    case 106: return "BAD_ARG_COUNT";
    default:  return "BAD_ARGUMENT";
    }
}

static int handle_line(vosp2_t *p)
{
    tok_t t[VOSP2_MAX_TOKENS];
    uint32_t n = 0, i = 0, now;
    int e = p->error;

    r_reset(p);
    now = p->now != NULL ? p->now(p->now_ctx) : 0u;
    if (e == 0) {
        while (i < p->len && e == 0) {
            uint32_t start;
            while (i < p->len && p->line[i] == ' ') {
                i++;
            }
            if (i >= p->len) {
                break;
            }
            start = i;
            while (i < p->len && p->line[i] != ' ') {
                i++;
            }
            if (n >= VOSP2_MAX_TOKENS) {
                e = 103;
            } else if (i - start > VOSP2_MAX_TOKEN_LEN) {
                e = 104;
            } else {
                t[n].p = p->line + start;
                t[n].n = i - start;
                n++;
            }
        }
        if (e == 0 && n == 0) {
            e = 100;
        }
        if (e == 0) {
            e = dispatch(p, t, n, now);
        }
    }
    if (e != 0) {
        /* Protocol errors still count as a command: they drop a pending confirm. */
        (void)vsess_touch(p->sess, now);
        r_err(p, e, proto_err_name(e));
    }
    vl_secure_zero(t, sizeof(t));
    vl_secure_zero(p->line, sizeof(p->line));
    p->len = 0;
    p->error = 0;
    return r_send(p);
}

int vosp2_init(vosp2_t *p, vsess_t *sess, vosp2_write_fn write, void *wctx,
               vosp2_now_fn now, void *now_ctx)
{
    if (p == NULL || sess == NULL || write == NULL) {
        return -1;
    }
    vl_secure_zero(p, sizeof(*p));
    p->sess = sess;
    p->write = write;
    p->wctx = wctx;
    p->now = now;
    p->now_ctx = now_ctx;
    return 0;
}

int vosp2_feed(vosp2_t *p, const uint8_t *data, uint32_t len)
{
    int rc = 0;
    if (p == NULL || p->write == NULL || (data == NULL && len != 0)) {
        return -1;
    }
    for (uint32_t k = 0; k < len; k++) {
        uint8_t b = data[k];
        if (b == '\n' && p->skip_lf) {
            p->skip_lf = 0;
            continue;
        }
        p->skip_lf = 0;
        if (b == '\r' || b == '\n') {
            p->skip_lf = (b == '\r');
            if (handle_line(p) != 0) {
                rc = -1;
            }
            continue;
        }
        if (p->error != 0) {
            continue;                       /* discard rest of a bad line */
        }
        if (b < 0x20u || b > 0x7Eu) {
            p->error = 102;
            continue;
        }
        if (p->len >= VOSP2_MAX_LINE) {
            p->error = 101;
            continue;
        }
        p->line[p->len++] = b;
    }
    return rc;
}

int vosp2_cdc_feed(void *pctx, const uint8_t *data, uint32_t len)
{
    return vosp2_feed((vosp2_t *)pctx, data, len);
}

void vosp2_cdc_reset(void *pctx, int (*write)(void *, const uint8_t *, uint32_t),
                     void *wctx)
{
    vosp2_t *p = (vosp2_t *)pctx;
    if (p == NULL) {
        return;
    }
    vl_secure_zero(p->line, sizeof(p->line));
    p->len = 0;
    p->error = 0;
    p->skip_lf = 0;
    r_reset(p);
    if (write != NULL) {
        p->write = write;
        p->wctx = wctx;
    }
    vsess_disconnect(p->sess);
}

void vosp2_tick(vosp2_t *p)
{
    if (p == NULL) {
        return;
    }
    vsess_tick(p->sess, p->now != NULL ? p->now(p->now_ctx) : 0u);
}
