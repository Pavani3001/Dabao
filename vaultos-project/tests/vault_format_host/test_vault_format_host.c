/*
 * HOST SIMULATION tests for vault_meta (descriptor + metadata copies) and
 * vault_format (transactional FORMAT). Byte-array RRAM simulation only. These
 * are NOT hardware tests: real RRAM page atomicity and power-loss behaviour
 * are unknown.
 */
#include "vault_format.h"
#include "vault_meta.h"
#include "vault_store.h"
#include "vault_keys.h"
#include "hmac_sha256_reference.h"
#include "sim_rram.h"
#include <stdio.h>
#include <string.h>
#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "    failure at line %d: %s\n", __LINE__, #c); return 0; } } while (0)

typedef struct { uint8_t seed; int fail; uint32_t calls; } ent_t;
static ent_t g_ent;
static vault_backend_t be;

static int ent_fn(void *ctx, uint8_t *o, uint32_t n)
{
    ent_t *e = (ent_t *)ctx;
    e->calls++;
    if (e->fail) return -1;
    for (uint32_t i = 0; i < n; i++) o[i] = (uint8_t)(e->seed * 17u + i * 3u + e->calls);
    return 0;
}
static uint32_t t_crc(const uint8_t *d, uint32_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    while (n--) { c ^= *d++; for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u))); }
    return ~c;
}
static void wbe(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static uint32_t rbe(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }

static void reset(void)
{
    hkdf_host_hmac_reset();
    sim_rram_reset();
    sim_rram_make_backend(&be);
    memset(&g_ent, 0, sizeof(g_ent));
    g_ent.seed = 1;
}
static vm_layout_t scan_state(vm_scan_t *s)
{
    vm_scan_t tmp;
    if (s == NULL) s = &tmp;
    if (vm_scan(&be, s) != 0) return (vm_layout_t)99;
    return s->state;
}
static int run(vault_format_t *vf)
{
    int r;
    do { r = vf_step(vf, VF_STEP_UNITS); } while (r == 0);
    return r;
}
static int full_format(int healthy)
{
    vault_format_t vf;
    if (vf_begin(&vf, &be, ent_fn, &g_ent, 1000, healthy) != 0) return 0;
    return run(&vf) == 1;
}
static int all_markers_ok(const uint8_t *fid)
{
    for (uint32_t c = 0; c < VL_REC_CELLS; c++) {
        uint32_t fl = 7;
        if (vault_store_marker_check(&be, c / 2, c % 2, fid, &fl) != 1 || fl != 0) return 0;
    }
    return 1;
}
static void t_desc(uint8_t *p, int ver, int state, uint32_t seq, uint32_t begin,
                   const uint8_t *fid, uint32_t slots)
{
    memset(p, 0, 32);
    memcpy(p, "VOSF", 4);
    p[4] = (uint8_t)ver; p[5] = (uint8_t)state;
    wbe(p + 8, seq); wbe(p + 12, begin);
    memcpy(p + 16, fid, 8);
    p[24] = (uint8_t)(slots >> 8); p[25] = (uint8_t)slots;
    wbe(p + 28, t_crc(p, 28));
}
static void put_desc_raw(int copy, int ver, int state, uint32_t seq, uint32_t begin,
                         const uint8_t *fid, uint32_t slots)
{
    uint8_t p[32];
    t_desc(p, ver, state, seq, begin, fid, slots);
    memcpy(sim_rram_raw(copy ? VL_SB_B : VL_SB_A), p, 32);
}
static const uint8_t F1[8] = {1, 2, 3, 4, 5, 6, 7, 8};
static const uint8_t F2[8] = {9, 2, 3, 4, 5, 6, 7, 8};
static void mk_meta(vm_meta_t *m, int prov, uint32_t seq, const uint8_t *fid, uint32_t begin)
{
    memset(m, 0, sizeof(*m));
    m->provisioned = prov; m->kdf_ver = 1; m->store_ver = 2; m->seq = seq;
    memcpy(m->format_id, fid, 8); m->begin_seq = begin;
    if (prov) {
        for (int i = 0; i < 16; i++) m->vault_id[i] = (uint8_t)(0x40 + i);
        for (int i = 0; i < 32; i++) { m->salt[i] = (uint8_t)(i + 1); m->verifier[i] = (uint8_t)(i + 9); m->bind_tag[i] = (uint8_t)(i + 33); }
    }
}

/* ---------------- descriptor tests ---------------- */
static int test_scan_unformatted(void)
{
    vm_scan_t s;
    reset();
    CHECK(scan_state(&s) == VM_L_UNFORMATTED && s.desc_copy == -1);
    memset(sim_rram_raw(VL_SB_A), 0, 4096);
    memset(sim_rram_raw(VL_SB_B), 0, 4096);
    CHECK(scan_state(NULL) == VM_L_UNFORMATTED);              /* all-zero is not valid */
    CHECK(sim_rram_write_calls() == 0);
    sim_rram_fail_read_call(1, -3);
    CHECK(vm_scan(&be, &s) == VL_E_BACKEND);
    return 1;
}
static int test_descriptor_selection(void)
{
    vm_scan_t s;
    /* single valid copies */
    reset();
    put_desc_raw(0, 1, 2, 5, 4, F1, 127);
    CHECK(scan_state(&s) == VM_L_META_INVALID && s.desc_copy == 0 && s.desc.seq == 5);
    reset();
    put_desc_raw(1, 1, 1, 3, 3, F1, 127);
    CHECK(scan_state(&s) == VM_L_FORMAT_INCOMPLETE && s.desc_copy == 1);
    /* rule (a): completion */
    reset();
    put_desc_raw(0, 1, 1, 1, 1, F1, 127); put_desc_raw(1, 1, 2, 2, 1, F1, 127);
    CHECK(scan_state(&s) == VM_L_META_INVALID && s.desc_copy == 1 && s.desc.state == 2);
    /* rule (b): re-format start over an old COMPLETE */
    reset();
    put_desc_raw(0, 1, 1, 3, 3, F2, 127); put_desc_raw(1, 1, 2, 2, 1, F1, 127);
    CHECK(scan_state(&s) == VM_L_FORMAT_INCOMPLETE && s.desc_copy == 0 && s.desc.seq == 3);
    /* conflicts */
    reset();   /* equal sequence, different content */
    put_desc_raw(0, 1, 2, 4, 3, F1, 127); put_desc_raw(1, 1, 2, 4, 3, F2, 127);
    CHECK(scan_state(&s) == VM_L_FMT_CONFLICT);
    reset();   /* two COMPLETE at different sequences */
    put_desc_raw(0, 1, 2, 4, 3, F1, 127); put_desc_raw(1, 1, 2, 6, 5, F2, 127);
    CHECK(scan_state(&s) == VM_L_FMT_CONFLICT);
    reset();   /* completion with a different format id */
    put_desc_raw(0, 1, 1, 3, 3, F1, 127); put_desc_raw(1, 1, 2, 4, 3, F2, 127);
    CHECK(scan_state(&s) == VM_L_FMT_CONFLICT);
    reset();   /* completion with a sequence gap */
    put_desc_raw(0, 1, 1, 3, 3, F1, 127); put_desc_raw(1, 1, 2, 5, 3, F1, 127);
    CHECK(scan_state(&s) == VM_L_FMT_CONFLICT);
    reset();   /* IN_PROGRESS hi that is not a start */
    put_desc_raw(0, 1, 2, 2, 1, F1, 127); put_desc_raw(1, 1, 1, 4, 3, F1, 127);
    CHECK(scan_state(&s) == VM_L_FMT_CONFLICT);
    return 1;
}
static int test_descriptor_damage_and_versions(void)
{
    vm_scan_t s;
    uint8_t p[32];
    /* torn/corrupt copy next to a valid one: the valid one wins */
    reset();
    put_desc_raw(0, 1, 2, 2, 1, F1, 127);
    t_desc(p, 1, 2, 9, 8, F2, 127); p[10] ^= 1;      /* bad CRC */
    memcpy(sim_rram_raw(VL_SB_B), p, 32);
    CHECK(scan_state(&s) == VM_L_META_INVALID && s.desc_copy == 0 && s.desc.seq == 2);
    /* unsupported versions and slot counts */
    reset();
    put_desc_raw(0, 1, 2, 2, 1, F1, 127); put_desc_raw(1, 2, 2, 3, 1, F1, 127);
    CHECK(scan_state(&s) == VM_L_UNSUPPORTED);
    reset();
    put_desc_raw(0, 1, 2, 2, 1, F1, 128);
    CHECK(scan_state(&s) == VM_L_UNSUPPORTED);
    /* invalid fields with valid CRC are INVALID, not accepted */
    reset();
    put_desc_raw(0, 1, 3, 2, 1, F1, 127);       /* state 3 */
    CHECK(scan_state(NULL) == VM_L_UNFORMATTED);
    reset();
    put_desc_raw(0, 1, 2, 2, 3, F1, 127);       /* begin_seq > seq */
    CHECK(scan_state(NULL) == VM_L_UNFORMATTED);
    reset();
    put_desc_raw(0, 1, 2, 0, 0, F1, 127);       /* seq 0 */
    CHECK(scan_state(NULL) == VM_L_UNFORMATTED);
    reset();
    t_desc(p, 1, 2, 2, 1, F1, 127); p[6] = 1; wbe(p + 28, t_crc(p, 28));   /* reserved */
    memcpy(sim_rram_raw(VL_SB_A), p, 32);
    CHECK(scan_state(NULL) == VM_L_UNFORMATTED);
    /* write API argument checks */
    {
        vm_desc_t d = {2, 2, 1, {1, 2, 3, 4, 5, 6, 7, 8}};
        reset();
        CHECK(vm_desc_write(&be, 2, &d) == VL_E_ARG);
        d.begin_seq = 3; CHECK(vm_desc_write(&be, 0, &d) == VL_E_ARG);
        d.begin_seq = 1; d.seq = VM_SEQ_LIMIT; CHECK(vm_desc_write(&be, 0, &d) == VL_E_ARG);
        d.seq = 2;
        CHECK(vm_desc_write(&be, 0, &d) == 0 && scan_state(NULL) == VM_L_META_INVALID);
        CHECK(memcmp(sim_rram_raw(VL_SB_A) + 16, F1, 8) == 0);     /* full 64-bit id */
        sim_rram_verify_fail_call(1, 2);
        CHECK(vm_desc_write(&be, 1, &d) == VL_E_VERIFY);
    }
    return 1;
}
/* ---------------- metadata tests ---------------- */
static void base_complete(const uint8_t *fid, uint32_t begin)
{
    put_desc_raw(0, 1, 1, begin, begin, fid, 127);
    put_desc_raw(1, 1, 2, begin + 1, begin, fid, 127);
}
static int test_metadata_selection(void)
{
    vm_scan_t s;
    vm_meta_t m0, m1, a, b;
    reset(); base_complete(F1, 1);
    CHECK(scan_state(&s) == VM_L_META_INVALID);
    mk_meta(&m0, 0, 1, F1, 1);
    CHECK(vm_meta_write(&be, 0, &m0) == 0);
    CHECK(scan_state(&s) == VM_L_UNPROVISIONED && s.meta_copy == 0);
    CHECK(vm_meta_write(&be, 1, &m0) == 0);
    CHECK(scan_state(&s) == VM_L_UNPROVISIONED);
    /* provisioned step: A seq 1 unprovisioned, B seq 2 provisioned */
    mk_meta(&m1, 1, 2, F1, 1);
    CHECK(vm_meta_write(&be, 1, &m1) == 0);
    CHECK(scan_state(&s) == VM_L_PROVISIONED && s.meta_copy == 1 && s.meta.seq == 2);
    CHECK(memcmp(s.meta.salt, m1.salt, 32) == 0 && memcmp(s.meta.format_id, F1, 8) == 0);
    /* torn provisioned copy: falls back to the unprovisioned copy */
    memset(sim_rram_raw(VL_SB_B + 64), 0xFF, 32);
    CHECK(scan_state(&s) == VM_L_UNPROVISIONED && s.meta_copy == 0);
    CHECK(vm_next_meta_copy(&s) == 1);
    /* corrupted payload page (CRC covers p1..p5) */
    CHECK(vm_meta_write(&be, 1, &m1) == 0);
    sim_rram_raw(VL_SB_B + 64 + 96)[3] ^= 1;
    CHECK(scan_state(&s) == VM_L_UNPROVISIONED && s.meta_copy == 0);
    /* equal sequence, different content: CONFLICT */
    mk_meta(&a, 1, 2, F1, 1); mk_meta(&b, 1, 2, F1, 1); b.salt[0] ^= 1;
    CHECK(vm_meta_write(&be, 0, &a) == 0 && vm_meta_write(&be, 1, &b) == 0);
    CHECK(scan_state(&s) == VM_L_META_CONFLICT);
    /* provisioned -> unprovisioned regression is a conflict */
    mk_meta(&a, 1, 2, F1, 1); mk_meta(&b, 0, 3, F1, 1);
    CHECK(vm_meta_write(&be, 0, &a) == 0 && vm_meta_write(&be, 1, &b) == 0);
    CHECK(scan_state(&s) == VM_L_META_CONFLICT);
    /* two provisioned with different sequences: conflict */
    mk_meta(&a, 1, 2, F1, 1); mk_meta(&b, 1, 3, F1, 1);
    CHECK(vm_meta_write(&be, 0, &a) == 0 && vm_meta_write(&be, 1, &b) == 0);
    CHECK(scan_state(&s) == VM_L_META_CONFLICT);
    /* sequence gap on the provisioning step: conflict */
    mk_meta(&a, 0, 1, F1, 1); mk_meta(&b, 1, 3, F1, 1);
    CHECK(vm_meta_write(&be, 0, &a) == 0 && vm_meta_write(&be, 1, &b) == 0);
    CHECK(scan_state(&s) == VM_L_META_CONFLICT);
    return 1;
}
static int test_metadata_binding_and_versions(void)
{
    vm_scan_t s;
    vm_meta_t m;
    uint8_t buf[VM_META_SIZE];
    /* valid metadata for ANOTHER format instance is ignored: MISMATCH */
    reset(); base_complete(F1, 1);
    mk_meta(&m, 1, 2, F2, 1);
    CHECK(vm_meta_write(&be, 0, &m) == 0 && vm_meta_write(&be, 1, &m) == 0);
    CHECK(scan_state(&s) == VM_L_META_MISMATCH);
    mk_meta(&m, 1, 2, F1, 7);                    /* same id, other begin_seq */
    CHECK(vm_meta_write(&be, 0, &m) == 0 && vm_meta_write(&be, 1, &m) == 0);
    CHECK(scan_state(&s) == VM_L_META_MISMATCH);
    /* one matching copy among mismatching: the match is used */
    mk_meta(&m, 0, 1, F1, 1);
    CHECK(vm_meta_write(&be, 1, &m) == 0);
    CHECK(scan_state(&s) == VM_L_UNPROVISIONED && s.meta_copy == 1);
    /* unsupported metadata version with intact CRC */
    reset(); base_complete(F1, 1);
    mk_meta(&m, 0, 1, F1, 1);
    CHECK(vm_meta_write(&be, 0, &m) == 0 && vm_meta_write(&be, 1, &m) == 0);
    memcpy(buf, sim_rram_raw(VL_SB_A + 64), VM_META_SIZE);
    buf[4] = 2;
    {   /* recompute CRC over p0[0..27] || p1..p5 independently */
        uint32_t c = 0xFFFFFFFFu;
        uint8_t tmp[28 + 160];
        memcpy(tmp, buf, 28); memcpy(tmp + 28, buf + 32, 160);
        c = t_crc(tmp, sizeof(tmp));
        wbe(buf + 28, c);
        (void)c;
    }
    memcpy(sim_rram_raw(VL_SB_A + 64), buf, VM_META_SIZE);
    CHECK(scan_state(&s) == VM_L_UNSUPPORTED);
    /* unprovisioned with secret material present is invalid */
    reset(); base_complete(F1, 1);
    mk_meta(&m, 0, 1, F1, 1);
    CHECK(vm_meta_write(&be, 0, &m) == 0 && vm_meta_write(&be, 1, &m) == 0);
    m.salt[3] = 9;
    CHECK(vm_meta_write(&be, 0, &m) == 0 && vm_meta_write(&be, 1, &m) == 0);
    CHECK(scan_state(&s) == VM_L_META_INVALID);
    /* layout: page order, p0 written last */
    reset();
    mk_meta(&m, 0, 1, F1, 1);
    CHECK(vm_meta_write(&be, 0, &m) == 0);
    CHECK(sim_rram_write_calls() == 6 && sim_rram_lowest_write() == VL_SB_A + 64 &&
          sim_rram_highest_write_end() == VL_SB_A + 64 + 192);
    CHECK(memcmp(sim_rram_raw(VL_SB_A + 64), "VOSS", 4) == 0);
    CHECK(memcmp(sim_rram_raw(VL_SB_A + 64 + 128), F1, 8) == 0 &&
          rbe(sim_rram_raw(VL_SB_A + 64 + 128 + 8)) == 1);
    /* torn p0 write: previous copy unaffected, this copy invalid */
    reset(); base_complete(F1, 1);
    mk_meta(&m, 0, 1, F1, 1);
    CHECK(vm_meta_write(&be, 1, &m) == 0);
    sim_rram_power_cut_after(5, 16);       /* p1..p5 land, p0 torn */
    CHECK(vm_meta_write(&be, 0, &m) != 0);
    sim_rram_power_restore();
    CHECK(scan_state(&s) == VM_L_UNPROVISIONED && s.meta_copy == 1);
    return 1;
}
static int test_binding_context_and_keyed_binding(void)
{
    uint8_t c0[VM_BIND_CTX_MAX], c1[VM_BIND_CTX_MAX];
    vm_meta_t m, x;
    uint8_t master[32], salt[32], ver[32], tag[32];
    uint32_t n0, n1;
    mk_meta(&m, 1, 2, F1, 1);
    n0 = vm_binding_context(&m, c0, sizeof(c0));
    CHECK(n0 == 99 && memcmp(c0, "VOSM", 4) == 0);
    CHECK(vm_binding_context(&m, c0, 98) == 0);
    /* every bound field changes the context */
    x = m; x.format_id[7] ^= 1;  n1 = vm_binding_context(&x, c1, sizeof(c1)); CHECK(n1 == n0 && memcmp(c0, c1, n0) != 0);
    x = m; x.begin_seq ^= 1;     vm_binding_context(&x, c1, sizeof(c1)); CHECK(memcmp(c0, c1, n0) != 0);
    x = m; x.vault_id[0] ^= 1;   vm_binding_context(&x, c1, sizeof(c1)); CHECK(memcmp(c0, c1, n0) != 0);
    x = m; x.salt[31] ^= 1;      vm_binding_context(&x, c1, sizeof(c1)); CHECK(memcmp(c0, c1, n0) != 0);
    x = m; x.verifier[0] ^= 1;   vm_binding_context(&x, c1, sizeof(c1)); CHECK(memcmp(c0, c1, n0) != 0);
    x = m; x.kdf_ver ^= 1;       vm_binding_context(&x, c1, sizeof(c1)); CHECK(memcmp(c0, c1, n0) != 0);
    x = m; x.store_ver ^= 1;     vm_binding_context(&x, c1, sizeof(c1)); CHECK(memcmp(c0, c1, n0) != 0);
    /* keyed binding: a copy from another format instance fails verification */
    hkdf_host_hmac_reset();
    for (int i = 0; i < 32; i++) { master[i] = (uint8_t)(i + 5); salt[i] = (uint8_t)(i + 1); }
    vault_keys_lock();
    CHECK(vault_keys_create_verifier(master, 32, salt, 32, ver, 32) == 0);
    CHECK(vault_keys_unlock(master, 32, salt, 32, ver, 32) == 0);
    memcpy(m.salt, salt, 32); memcpy(m.verifier, ver, 32);
    n0 = vm_binding_context(&m, c0, sizeof(c0));
    CHECK(vault_keys_create_binding(c0, n0, tag, 32) == 0);
    CHECK(vault_keys_verify_binding(c0, n0, tag, 32) == 0);
    x = m; memcpy(x.format_id, F2, 8);
    n1 = vm_binding_context(&x, c1, sizeof(c1));
    CHECK(vault_keys_verify_binding(c1, n1, tag, 32) == VAULT_KEYS_ERR_VERIFY);
    x = m; x.begin_seq = 9;
    n1 = vm_binding_context(&x, c1, sizeof(c1));
    CHECK(vault_keys_verify_binding(c1, n1, tag, 32) == VAULT_KEYS_ERR_VERIFY);
    vault_keys_lock();
    return 1;
}
/* ---------------- FORMAT tests ---------------- */
static int test_format_happy_path(void)
{
    vault_format_t vf;
    vm_scan_t s;
    uint32_t before, steps = 0, w;
    int r;
    reset();
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 1000, 0) == 0);
    CHECK(sim_rram_write_calls() == 1 + 12);      /* IP descriptor + 2 x 6 metadata pages */
    do {
        before = sim_rram_write_calls();
        r = vf_step(&vf, VF_STEP_UNITS);
        w = sim_rram_write_calls() - before;
        CHECK(w <= VF_STEP_UNITS + 1u);           /* bounded step (+ the commit write) */
        steps++;
        CHECK(steps < 200);
    } while (r == 0);
    CHECK(r == 1);
    CHECK(sim_rram_write_calls() == 1 + 12 + 254 + 1);
    CHECK(scan_state(&s) == VM_L_UNPROVISIONED);
    CHECK(s.desc.state == 2 && s.desc.seq == 2 && s.desc.begin_seq == 1 && s.desc_copy == 1);
    CHECK(s.meta.seq == 1 && !s.meta.provisioned && s.meta.begin_seq == 1);
    CHECK(memcmp(s.meta.format_id, s.desc.format_id, 8) == 0);
    CHECK(all_markers_ok(s.desc.format_id));
    CHECK(sim_rram_lowest_write() >= VL_BASE && sim_rram_highest_write_end() <= VL_END);
    CHECK(vf_step(&vf, 8) == 1);                  /* done stays done */
    /* healthy layouts are refused without explicit wipe permission */
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 1000, 0) == VF_ERR_STATE);
    {
        uint32_t wc = sim_rram_write_calls();
        CHECK(vf_resume(&vf, &be) == VF_ERR_STATE && sim_rram_write_calls() == wc);
    }
    return 1;
}
static int test_format_refusals(void)
{
    vault_format_t vf;
    reset();
    put_desc_raw(0, 2, 2, 2, 1, F1, 127);          /* unsupported */
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 1, 0) == VF_ERR_STATE);
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 1, 1) == VF_ERR_STATE);   /* never, even forced */
    CHECK(sim_rram_write_calls() == 0);
    reset();
    put_desc_raw(0, 1, 1, 3, 3, F1, 127);          /* incomplete */
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 1, 0) == VF_ERR_STATE);   /* needs RESUME */
    CHECK(sim_rram_write_calls() == 0);
    CHECK(vf_begin(NULL, &be, ent_fn, &g_ent, 1, 0) == VF_ERR_ARG);
    CHECK(vf_begin(&vf, NULL, ent_fn, &g_ent, 1, 0) == VF_ERR_ARG);
    CHECK(vf_begin(&vf, &be, NULL, &g_ent, 1, 0) == VF_ERR_ARG);
    CHECK(vf_step(&vf, 8) == VF_ERR_STATE);
    /* preflight read error: no write */
    reset();
    sim_rram_fail_read_call(2, -3);
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 1, 0) == VF_ERR_BACKEND && sim_rram_write_calls() == 0);
    /* sequence exhaustion */
    reset();
    put_desc_raw(0, 1, 2, VM_SEQ_LIMIT - 4, 1, F1, 127);
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 1, 1) == VF_ERR_STATE);
    /* META_* states are formattable */
    reset(); base_complete(F1, 1);
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 1, 0) == 0);
    CHECK(run(&vf) == 1);
    CHECK(scan_state(NULL) == VM_L_UNPROVISIONED);
    /* descriptor conflict is formattable and resolved */
    reset();
    put_desc_raw(0, 1, 2, 4, 3, F1, 127); put_desc_raw(1, 1, 2, 4, 3, F2, 127);
    CHECK(scan_state(NULL) == VM_L_FMT_CONFLICT);
    CHECK(full_format(0));
    CHECK(scan_state(NULL) == VM_L_UNPROVISIONED);
    return 1;
}
static int test_format_entropy(void)
{
    vault_format_t vf;
    vm_scan_t s;
    uint8_t first[8];
    reset();
    g_ent.fail = 1;
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 1, 0) == VF_ERR_RANDOM && sim_rram_write_calls() == 0);
    reset();
    hkdf_host_hmac_fail_next(HKDF_HOST_HMAC_FINAL, -9);
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 1, 0) == VF_ERR_RANDOM && sim_rram_write_calls() == 0);
    hkdf_host_hmac_reset();
    /* identical entropy and time still give a different id (sequence + previous id) */
    reset();
    CHECK(full_format(0));
    CHECK(scan_state(&s) == VM_L_UNPROVISIONED);
    memcpy(first, s.desc.format_id, 8);
    g_ent.calls = 0;
    CHECK(full_format(1));
    CHECK(scan_state(&s) == VM_L_UNPROVISIONED);
    CHECK(memcmp(first, s.desc.format_id, 8) != 0);
    CHECK(s.desc.seq == 4 && s.desc.begin_seq == 3);
    CHECK(all_markers_ok(s.desc.format_id));
    CHECK(!all_markers_ok(first));
    return 1;
}
/* After an interruption: finish by resume or fresh begin; check the result. */
static int finish_and_check(int had_old, const uint8_t *old_fid)
{
    vault_format_t vf;
    vm_scan_t s;
    vm_layout_t st = scan_state(&s);
    if (st == VM_L_FORMAT_INCOMPLETE) {
        uint32_t w0 = sim_rram_write_calls();
        if (vf_resume(&vf, &be) != 0 || run(&vf) != 1) return 0;
        (void)w0;
    } else if (st == VM_L_UNFORMATTED) {
        if (!had_old && !full_format(0)) return 0;
    } else if (st == VM_L_UNPROVISIONED) {
        if (had_old && memcmp(s.desc.format_id, old_fid, 8) == 0) {
            if (!full_format(1)) return 0;     /* cut before the new descriptor landed */
        }
    } else {
        fprintf(stderr, "    unexpected layout state %d\n", (int)st);
        return 0;
    }
    st = scan_state(&s);
    if (st != VM_L_UNPROVISIONED || s.desc.state != 2) return 0;
    if (had_old && memcmp(s.desc.format_id, old_fid, 8) == 0) return 0;
    return all_markers_ok(s.desc.format_id);
}
static int test_format_power_cut_everywhere(void)
{
    for (uint32_t torn = 0; torn <= 16; torn += 16) {
        for (uint32_t k = 0; k <= 270; k++) {
            vault_format_t vf;
            reset();
            sim_rram_power_cut_after(k, torn);
            if (vf_begin(&vf, &be, ent_fn, &g_ent, 5, 0) == 0) {
                (void)run(&vf);
            }
            sim_rram_power_restore();
            if (!finish_and_check(0, NULL)) {
                fprintf(stderr, "    first format failed at cut %u torn %u\n", k, torn);
                return 0;
            }
        }
    }
    return 1;
}
static int test_reformat_power_cut_everywhere(void)
{
    vm_scan_t s;
    uint8_t old_fid[8];
    for (uint32_t torn = 0; torn <= 16; torn += 16) {
        for (uint32_t k = 0; k <= 270; k++) {
            vault_format_t vf;
            reset();
            CHECK(full_format(0));
            CHECK(scan_state(&s) == VM_L_UNPROVISIONED);
            memcpy(old_fid, s.desc.format_id, 8);
            g_ent.seed = 9;
            sim_rram_power_cut_after(k, torn);
            if (vf_begin(&vf, &be, ent_fn, &g_ent, 6, 1) == 0) {
                (void)run(&vf);
            }
            sim_rram_power_restore();
            if (!finish_and_check(1, old_fid)) {
                fprintf(stderr, "    reformat failed at cut %u torn %u\n", k, torn);
                return 0;
            }
        }
    }
    return 1;
}
static int test_resume_skips_only_same_format_markers(void)
{
    vault_format_t vf;
    vm_scan_t s;
    uint32_t w0;
    uint8_t other[8];
    reset();
    sim_rram_power_cut_after(13 + 100, 0);        /* IP + meta + 100 markers */
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 5, 0) == 0);
    CHECK(run(&vf) < 0);
    sim_rram_power_restore();
    CHECK(scan_state(&s) == VM_L_FORMAT_INCOMPLETE);
    /* cell 3 carries a valid marker of ANOTHER format: it must be rewritten */
    memcpy(other, s.desc.format_id, 8); other[0] ^= 0x40;
    CHECK(vault_store_marker_write(&be, 1, 1, other, 0) == 0);
    /* cell 4 carries a marker of this format but a non-zero floor: rewritten */
    CHECK(vault_store_marker_write(&be, 2, 0, s.desc.format_id, 5) == 0);
    w0 = sim_rram_write_calls();
    CHECK(vf_resume(&vf, &be) == 0);
    CHECK(run(&vf) == 1);
    CHECK(sim_rram_write_calls() - w0 < 12 + 254);              /* skipped finished ones */
    CHECK(scan_state(&s) == VM_L_UNPROVISIONED && all_markers_ok(s.desc.format_id));
    return 1;
}
static int test_format_write_failures(void)
{
    vault_format_t vf;
    vm_scan_t s;
    /* backend failure mid-markers: FAILED, layout INCOMPLETE, resume works */
    reset();
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 5, 0) == 0);
    sim_rram_fail_write_call(3, -3);
    CHECK(run(&vf) == VF_ERR_BACKEND);
    CHECK(vf_step(&vf, 8) == VF_ERR_STATE);
    CHECK(scan_state(&s) == VM_L_FORMAT_INCOMPLETE);
    CHECK(vf_resume(&vf, &be) == 0 && run(&vf) == 1);
    /* verify failure of a marker write */
    reset();
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 5, 0) == 0);
    sim_rram_verify_fail_call(2, 2);
    CHECK(run(&vf) == VF_ERR_VERIFY);
    /* silently corrupted marker is caught by the read-back */
    reset();
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 5, 0) == 0);
    sim_rram_silent_corrupt_call(4, 0x01);
    CHECK(run(&vf) == VF_ERR_VERIFY);
    CHECK(scan_state(&s) == VM_L_FORMAT_INCOMPLETE);
    /* commit write failure: INDETERMINATE, rescan decides */
    reset();
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 5, 0) == 0);
    sim_rram_fail_write_call(254 + 1, -3);        /* the commit descriptor */
    CHECK(run(&vf) == VF_ERR_INDETERMINATE);
    CHECK(scan_state(&s) == VM_L_FORMAT_INCOMPLETE);
    /* initial descriptor write failure */
    reset();
    sim_rram_fail_write_call(1, -3);
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 5, 0) == VF_ERR_BACKEND);
    CHECK(scan_state(&s) == VM_L_UNFORMATTED);
    /* a marker damaged after it was written is caught by the verify pass */
    reset();
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 5, 0) == 0);
    CHECK(vf_step(&vf, 254) == 0);                 /* all markers written, verify pending */
    sim_rram_raw(vl_rec_cell_addr(7))[9] ^= 0x01;
    CHECK(run(&vf) == VF_ERR_VERIFY);
    CHECK(scan_state(&s) == VM_L_FORMAT_INCOMPLETE);
    CHECK(vf_resume(&vf, &be) == 0 && run(&vf) == 1);
    return 1;
}
static int test_stale_marker_blocks_verify(void)
{
    /* Markers of an older format in the area are not accepted by verify. */
    vault_format_t vf;
    vm_scan_t s;
    reset();
    CHECK(full_format(0));
    CHECK(scan_state(&s) == VM_L_UNPROVISIONED);
    CHECK(all_markers_ok(s.desc.format_id));
    {
        uint8_t other[8];
        memcpy(other, s.desc.format_id, 8); other[3] ^= 0x10;
        CHECK(!all_markers_ok(other));
        CHECK(vault_store_marker_check(&be, 5, 1, other, NULL) == 0);
    }
    CHECK(vf_begin(&vf, &be, ent_fn, &g_ent, 5, 1) == 0);
    CHECK(run(&vf) == 1);                          /* old markers were rewritten */
    return 1;
}

static int runt(const char *name, int (*fn)(void))
{
    int ok = fn();
    printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
    return ok;
}
int main(void)
{
    int p = 0, n = 0;
#define T(name, fn) do { n++; p += runt(name, fn); } while (0)
    printf("HOST SIMULATION tests (not hardware validation)\n");
    T("scan: unformatted, all-zero, read error", test_scan_unformatted);
    T("descriptor copy selection and conflicts", test_descriptor_selection);
    T("descriptor damage, versions, writes", test_descriptor_damage_and_versions);
    T("metadata copy selection and conflicts", test_metadata_selection);
    T("metadata binding, versions, torn write", test_metadata_binding_and_versions);
    T("binding context and keyed binding", test_binding_context_and_keyed_binding);
    T("FORMAT happy path (268 writes, bounded steps)", test_format_happy_path);
    T("FORMAT refusals and preflight", test_format_refusals);
    T("format id: entropy and HMAC failure, uniqueness", test_format_entropy);
    T("FORMAT power cut at every write (first format)", test_format_power_cut_everywhere);
    T("FORMAT power cut at every write (re-format)", test_reformat_power_cut_everywhere);
    T("resume skips only same-format markers", test_resume_skips_only_same_format_markers);
    T("FORMAT write failures", test_format_write_failures);
    T("stale markers are rewritten", test_stale_marker_blocks_verify);
    printf("%d/%d tests passed\n", p, n);
    return p == n ? 0 : 1;
}
