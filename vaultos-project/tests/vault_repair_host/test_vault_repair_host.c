/*
 * HOST SIMULATION tests for VaultOS Batch 3A: data presence, META REPAIR,
 * FORMAT AUTH (Option A), proof classifier and cleanup, confirmation
 * binding, back-off, PROV/WIPE authorization. Byte-array RRAM simulation and
 * software AES/HMAC/TRNG/SHA-256 stand-ins only. NOT hardware validation.
 * Built twice: with VAULTOS_SIM_ERASED_FF (simulator erased pattern) and
 * without it (firmware behaviour: all-0xFF is UNKNOWN).
 */
#include "vault_session.h"
#include "vault_repair.h"
#include "vault_presence.h"
#include "vault_keys.h"
#include "vault_record.h"
#include "aes_reference.h"
#include "trng_reference.h"
#include "hmac_sha256_reference.h"
#include "hardware/sha.h"
#include "sim_rram.h"
#include <stdio.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "    failure at line %d: %s\n", __LINE__, #c); return 0; } } while (0)

extern uint32_t vault_store_test_ci_clears;
extern uint32_t vault_store_test_fp_count;

static vault_backend_t be;
static vault_store_t ST;
static vsess_t S;
static uint32_t T;
static uint8_t g_seed;
/* SYNTHETIC test values only. */
static uint8_t MA[32], SA[32], IDA[16], MB[32], SB[32], IDB[16], MX[32];
static uint8_t SNAP_A[2 * VL_PAGE + VL_REC_CELLS * VL_CELL];
static uint8_t BCELLS[4][VL_CELL];
static uint8_t FID_B[8];

static int ent(void *c, uint8_t *o, uint32_t n)
{
    (void)c;
    g_seed++;
    for (uint32_t i = 0; i < n; i++) o[i] = (uint8_t)(g_seed * 37u + i * 11u + 5u);
    return 0;
}
static void synth(void)
{
    for (int i = 0; i < 32; i++) {
        MA[i] = (uint8_t)(0x10 + i); SA[i] = (uint8_t)(0x90 - i);
        MB[i] = (uint8_t)(0x60 + i); SB[i] = (uint8_t)(0xE0 - i);
        MX[i] = (uint8_t)(0xA5 ^ i);
    }
    for (int i = 0; i < 16; i++) { IDA[i] = (uint8_t)(0x40 + i); IDB[i] = (uint8_t)(0x70 + i); }
}
static int is_zero(const uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) if (p[i]) return 0; return 1; }
static uint32_t t_crc_upd(uint32_t c, const uint8_t *d, uint32_t n)
{
    while (n--) { c ^= *d++; for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u))); }
    return c;
}
static uint32_t t_crc(const uint8_t *d, uint32_t n) { return ~t_crc_upd(0xFFFFFFFFu, d, n); }
static void wbe(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static uint8_t *cell_raw(uint32_t idx) { return sim_rram_raw(vl_rec_cell_addr(idx)); }
static uint8_t *meta_raw(int c) { return sim_rram_raw((c ? VL_SB_B : VL_SB_A) + VM_META_OFFSET); }
static uint8_t *desc_raw(int c) { return sim_rram_raw(c ? VL_SB_B : VL_SB_A); }
static void fix_meta_crc(uint8_t *m)
{
    uint32_t c = t_crc_upd(0xFFFFFFFFu, m, 28);
    c = t_crc_upd(c, m + 32, VM_META_SIZE - 32);
    wbe(m + 28, ~c);
}

/* ---------------- fixture ---------------- */
static void env_reset(void)
{
    vault_keys_lock();
    hkdf_host_hmac_reset(); aes_host_reset(); trng_host_reset();
    sim_rram_reset();
    sim_rram_make_backend(&be);
    T = 1000;
}
static int engine_format(void)
{
    vault_format_t vf;
    int r;
    if (vf_begin(&vf, &be, ent, NULL, T, 1) != 0) return 0;
    do { r = vf_step(&vf, 64); } while (r == 0);
    return r == 1;
}
static int sess(int reliable) { return vsess_init(&S, &ST, &be, ent, NULL, reliable, T) == 0; }
static int provision(const uint8_t *id, const uint8_t *salt, const uint8_t *m)
{
    return vsess_prov_begin(&S, T, id, salt) == 0 && vsess_prov_secret(&S, T, m) == 0;
}
static int put(uint32_t slot, uint8_t seed, uint32_t len)
{
    uint8_t d[56]; uint32_t g;
    for (uint32_t i = 0; i < len; i++) d[i] = (uint8_t)(seed + i * 3u + 1u);
    return vsess_store(&S, T, slot, d, len, &g) == 0;
}
static int get_ok(uint32_t slot, uint8_t seed, uint32_t len)
{
    uint8_t d[56], e[56]; uint32_t l = 0, g, f;
    for (uint32_t i = 0; i < len; i++) e[i] = (uint8_t)(seed + i * 3u + 1u);
    return vsess_get(&S, T, slot, d, sizeof(d), &l, &g, &f) == 0 && l == len && memcmp(d, e, len) == 0;
}
/* Vault A: formatted, provisioned (IDA, SA, MA), records in slots 0, 1 (twice), 2. Locked. */
static int vault_a(int reliable)
{
    synth();
    env_reset();
    g_seed = 1;
    if (!engine_format() || !sess(reliable) || !provision(IDA, SA, MA)) return 0;
    if (vsess_unlock(&S, T, MA) != 0) return 0;
    if (!put(0, 1, 16) || !put(1, 2, 16) || !put(1, 3, 16) || !put(2, 4, 16)) return 0;
    return vsess_lock(&S, T) == 0;
}
/* Build vault B elsewhere, keep its slot 10/11 cells (fid B, master MB, salt SB). */
static int capture_b(void)
{
    vm_scan_t sc;
    synth();
    env_reset();
    g_seed = 77;
    if (!engine_format() || !sess(0) || !provision(IDB, SB, MB)) return 0;
    if (vsess_unlock(&S, T, MB) != 0 || !put(10, 9, 16) || !put(11, 8, 16)) return 0;
    if (vm_scan(&be, &sc) != 0) return 0;
    memcpy(FID_B, sc.desc.format_id, 8);
    for (int i = 0; i < 4; i++) memcpy(BCELLS[i], cell_raw(20 + (uint32_t)i), VL_CELL);
    return vsess_lock(&S, T) == 0;
}
static void paste_b(void) { for (int i = 0; i < 4; i++) memcpy(cell_raw(20 + (uint32_t)i), BCELLS[i], VL_CELL); }
static void snap_area(uint8_t *b)
{
    memcpy(b, desc_raw(0), VL_PAGE); memcpy(b + VL_PAGE, desc_raw(1), VL_PAGE);
    memcpy(b + 2 * VL_PAGE, cell_raw(0), (size_t)VL_REC_CELLS * VL_CELL);
}
static int area_same(const uint8_t *b)
{
    return memcmp(b, desc_raw(0), VL_PAGE) == 0 && memcmp(b + VL_PAGE, desc_raw(1), VL_PAGE) == 0 &&
           memcmp(b + 2 * VL_PAGE, cell_raw(0), (size_t)VL_REC_CELLS * VL_CELL) == 0;
}
static int forge_meta(void)
{
    vm_scan_t sc; vm_meta_t f;
    if (vm_scan(&be, &sc) != 0 || sc.state != VM_L_PROVISIONED) return 0;
    f = sc.meta; f.salt[0] ^= 0x5A; f.verifier[1] ^= 0x33;
    return vm_meta_write(&be, 0, &f) == 0 && vm_meta_write(&be, 1, &f) == 0;
}
static int pump(void) { for (int i = 0; i < 400 && S.formatting; i++) vsess_tick(&S, T); return !S.formatting; }
static vm_layout_t layout(void) { vm_scan_t sc; return vm_scan(&be, &sc) == 0 ? sc.state : (vm_layout_t)99; }
static uint32_t crypt_calls(void) { return aes_host_calls(AES_HOST_CRYPT); }
static int ws_zero(void) { return is_zero(ST.record, sizeof(ST.record)) && is_zero(ST.verify, sizeof(ST.verify)) && is_zero(ST.payload, sizeof(ST.payload)); }

/* ================= SHA-256 host reference ================= */
static int test_sha256_reference(void)
{
    static const uint8_t abc[32] = {0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
                                    0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    static const uint8_t v448[32] = {0x24,0x8d,0x6a,0x61,0xd2,0x06,0x38,0xb8,0xe5,0xc0,0x26,0x93,0x0c,0x3e,0x60,0x39,
                                     0xa3,0x3c,0xe4,0x59,0x64,0xff,0x21,0x67,0xf6,0xec,0xed,0xd4,0x19,0xdb,0x06,0xc1};
    const char *m2 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    sha256_ctx_t c; uint8_t d[32];
    CHECK(sha256_stream_init(&c) == 0 && sha256_stream_update(&c, (const uint8_t *)"abc", 3) == 0 &&
          sha256_stream_final(&c, d) == 0 && memcmp(d, abc, 32) == 0);
    CHECK(sha256_stream_init(&c) == 0);
    for (size_t i = 0; i < strlen(m2); i++) CHECK(sha256_stream_update(&c, (const uint8_t *)m2 + i, 1) == 0);
    CHECK(sha256_stream_final(&c, d) == 0 && memcmp(d, v448, 32) == 0);
    return 1;
}

/* ================= DATA PRESENCE ================= */
static int scan(vp_scan_t *r, const uint8_t *fid)
{
    static uint8_t work[VL_CELL];
    return vp_scan(&be, fid, work, sizeof(work), r) == 0 && r->complete;
}
static int test_presence_markers_and_records(void)
{
    vp_scan_t r; vm_scan_t sc;
    synth(); env_reset(); g_seed = 1;
    CHECK(engine_format());
    CHECK(scan(&r, NULL) && r.n_empty == 254 && vp_all_empty(&r) && !vp_has_unknown(&r) && !vp_has_data(&r));
    CHECK(vault_a(0));
    CHECK(vm_scan(&be, &sc) == 0);
    CHECK(scan(&r, sc.desc.format_id));
    CHECK(r.n_record == 4 && r.n_foreign == 0 && r.n_empty == 250 && vp_has_data(&r) && !vp_all_empty(&r));
    CHECK(r.cls[0] == VP_RECORD && memcmp(r.fid[0], sc.desc.format_id, 8) == 0);
    CHECK(scan(&r, NULL) && r.n_foreign == 4 && r.n_record == 0);      /* no current ID */
    /* a foreign-format MARKER is still EMPTY, never a record */
    {
        uint8_t *h = cell_raw(100);
        h[20] ^= 0x01; wbe(h + 28, t_crc(h, 28));
        CHECK(scan(&r, sc.desc.format_id) && r.cls[100] == VP_EMPTY);
    }
    CHECK(capture_b() && vault_a(0));
    paste_b();
    CHECK(vm_scan(&be, &sc) == 0 && scan(&r, sc.desc.format_id));
    CHECK(r.n_foreign == 2 && r.n_record == 4 && r.cls[20] == VP_FOREIGN && memcmp(r.fid[20], FID_B, 8) == 0);
    {
        uint8_t f[8][8];
        CHECK(vp_distinct_fids(&r, f, 8) == 2 && vp_count_fid(&r, FID_B) == 2 && vp_count_fid(&r, sc.desc.format_id) == 4);
    }
    return 1;
}
static int test_presence_v1_malformed_partial_unknown(void)
{
    vp_scan_t r; vm_scan_t sc; uint8_t *h, *body;
    CHECK(vault_a(0));
    CHECK(vm_scan(&be, &sc) == 0);
    /* v1 legacy record in cell 30 */
    h = cell_raw(30); body = h + 32;
    memset(h, 0, VL_CELL);
    for (int i = 0; i < 80; i++) body[i] = (uint8_t)(i * 7 + 3);
    wbe(h, 0x564F5343u); h[4] = 1; wbe(h + 8, 3); wbe(h + 12, 1); wbe(h + 16, 80);
    wbe(h + 20, t_crc(body, 80)); wbe(h + 28, t_crc(h, 28));
    CHECK(scan(&r, sc.desc.format_id) && r.cls[30] == VP_V1_RECORD && r.n_v1 == 1 && vp_has_data(&r));
    body[5] ^= 1;
    CHECK(scan(&r, sc.desc.format_id) && r.cls[30] == VP_PARTIAL);
    h[9] ^= 1;                                          /* header changed, CRC stale */
    CHECK(scan(&r, sc.desc.format_id) && r.cls[30] == VP_MALFORMED);
    /* v2: bad CRC, unknown version, wrong slot, reserved, bad marker, body CRC */
    memcpy(cell_raw(31), cell_raw(0), VL_CELL);          /* slot 0 record into slot 15 cell 1 */
    CHECK(scan(&r, sc.desc.format_id) && r.cls[31] == VP_MALFORMED);
    memcpy(cell_raw(31), cell_raw(0), VL_CELL);
    cell_raw(31)[3] ^= 0; cell_raw(31)[4] = 3; wbe(cell_raw(31) + 28, t_crc(cell_raw(31), 28));
    CHECK(scan(&r, sc.desc.format_id) && r.cls[31] == VP_MALFORMED);
    memcpy(cell_raw(1), cell_raw(0), 32); cell_raw(1)[7] = 0;   /* slot 0 cell 1 header copy */
    memcpy(cell_raw(1) + 32, cell_raw(0) + 32, VL_CELL - 32);
    cell_raw(1)[14] = 1; wbe(cell_raw(1) + 28, t_crc(cell_raw(1), 28));
    CHECK(scan(&r, sc.desc.format_id) && r.cls[1] == VP_MALFORMED);
    h = cell_raw(40); h[12] = 0; h[13] = 4; wbe(h + 28, t_crc(h, 28));   /* marker with len */
    CHECK(scan(&r, sc.desc.format_id) && r.cls[40] == VP_MALFORMED);
    cell_raw(0)[32 + 9] ^= 0x10;                                          /* torn body */
    CHECK(scan(&r, sc.desc.format_id) && r.cls[0] == VP_PARTIAL);
    memset(cell_raw(50), 0x00, VL_CELL);
    for (uint32_t i = 0; i < VL_CELL; i++) cell_raw(51)[i] = (uint8_t)(i * 131u + 17u);
    cell_raw(51)[0] = 0x12;
    memset(cell_raw(52), 0xFF, VL_CELL);
    CHECK(scan(&r, sc.desc.format_id));
    CHECK(r.cls[50] == VP_UNKNOWN && r.cls[51] == VP_UNKNOWN);
#if defined(VAULTOS_SIM_ERASED_FF)
    CHECK(r.cls[52] == VP_SIM_ERASED);
#else
    CHECK(r.cls[52] == VP_UNKNOWN);                      /* firmware: never "erased" */
#endif
    CHECK(vp_has_unknown(&r) && !vp_all_empty(&r));
    /* fresh simulator area */
    env_reset();
    CHECK(scan(&r, NULL));
#if defined(VAULTOS_SIM_ERASED_FF)
    CHECK(r.n_sim_erased == 254 && vp_all_empty(&r));
#else
    CHECK(r.n_unknown == 254 && !vp_all_empty(&r) && vp_has_unknown(&r));
#endif
    return 1;
}
static int test_presence_read_error_every_read(void)
{
    vp_scan_t r; vm_scan_t sc; uint32_t r0, reads;
    static uint8_t work[VL_CELL];
    CHECK(vault_a(0));
    CHECK(vm_scan(&be, &sc) == 0);
    r0 = sim_rram_read_calls();
    CHECK(scan(&r, sc.desc.format_id));
    reads = sim_rram_read_calls() - r0;
    CHECK(reads >= 254);
    for (uint32_t k = 1; k <= reads; k++) {
        uint32_t w = sim_rram_write_calls();
        sim_rram_fail_read_call(k, -3);
        CHECK(vp_scan(&be, sc.desc.format_id, work, sizeof(work), &r) == VL_E_BACKEND);
        CHECK(!r.complete && r.n_record == 0 && r.n_empty == 0 && is_zero(work, sizeof(work)));
        CHECK(!vp_all_empty(&r) && vp_has_unknown(&r));                   /* incomplete = unsafe */
        CHECK(sim_rram_write_calls() == w);
    }
    return 1;
}
static int test_presence_blocks_destruction(void)
{
    uint32_t code = 0, w;
    /* UNFORMATTED descriptor with records still present: never "empty" */
    CHECK(vault_a(0));
    memset(desc_raw(0), 0xFF, VL_PAGE); memset(desc_raw(1), 0xFF, VL_PAGE);
    CHECK(sess(0) && layout() == VM_L_UNFORMATTED);
    w = sim_rram_write_calls();
    CHECK(vsess_format_request(&S, T, &code) == VSESS_ERR_AUTH_REQUIRED && code == 0);
    CHECK(sim_rram_write_calls() == w && S.pend_op == VSESS_OP_NONE);
    /* one unknown cell among markers */
    synth(); env_reset(); g_seed = 1;
    CHECK(engine_format());
    memset(meta_raw(0), 0, VM_META_SIZE); memset(meta_raw(1), 0, VM_META_SIZE);   /* META_INVALID */
    CHECK(sess(0) && layout() == VM_L_META_INVALID);
    CHECK(vsess_format_request(&S, T, &code) == 0);                               /* all EMPTY */
    memset(cell_raw(253), 0x00, VL_CELL);                                          /* last cell */
    w = sim_rram_write_calls();
    CHECK(vsess_format_request(&S, T, &code) == VSESS_ERR_AREA_UNKNOWN);
    CHECK(sim_rram_write_calls() == w);
    /* read error during the presence scan: 410, nothing issued */
    memcpy(cell_raw(253), cell_raw(252), 32);
    cell_raw(253)[7] = (uint8_t)(253 / 2); wbe(cell_raw(253) + 28, t_crc(cell_raw(253), 28));
    CHECK(vsess_format_request(&S, T, &code) == 0);
    sim_rram_fail_read_call(8, -3);
    CHECK(vsess_format_request(&S, T, &code) == VL_E_BACKEND && S.pend_op == VSESS_OP_NONE);
    /* first install on the fresh simulator area */
    env_reset();
    CHECK(sess(0));
#if defined(VAULTOS_SIM_ERASED_FF)
    CHECK(vsess_format_request(&S, T, &code) == 0);
#else
    CHECK(vsess_format_request(&S, T, &code) == VSESS_ERR_AREA_UNKNOWN);     /* blocked until characterised */
#endif
    return 1;
}

/* ================= META REPAIR: vr_apply ================= */
static void mk_mprime(vm_meta_t *m)
{
    vm_scan_t sc;
    vm_scan(&be, &sc);
    memset(m, 0, sizeof(*m));
    m->provisioned = 1; m->kdf_ver = VM_KDF_VERSION; m->store_ver = VM_STORE_VERSION; m->seq = VR_REPAIR_SEQ;
    memcpy(m->vault_id, IDA, 16); memcpy(m->salt, SA, 32);
    for (int i = 0; i < 32; i++) { m->verifier[i] = (uint8_t)(i + 1); m->bind_tag[i] = (uint8_t)(i + 2); }
    memcpy(m->format_id, sc.desc.format_id, 8); m->begin_seq = sc.desc.begin_seq;
}
static void put_raw_meta(int c, const vm_meta_t *m, uint32_t seq, int unprov)
{
    vm_meta_t x = *m;
    uint8_t raw[VM_META_SIZE];
    x.seq = seq;
    if (unprov) { x.provisioned = 0; memset(x.vault_id, 0, 16); memset(x.salt, 0, 32); memset(x.verifier, 0, 32); memset(x.bind_tag, 0, 32); }
    vm_meta_build_raw(&x, raw);
    memcpy(meta_raw(c), raw, VM_META_SIZE);
}
static void forged_of(const vm_meta_t *mp, vm_meta_t *f, uint8_t tweak) { *f = *mp; f->salt[3] ^= tweak; f->verifier[7] ^= tweak; }
static int both_exact(const vm_meta_t *mp)
{
    uint8_t mb[VM_META_SIZE];
    vm_meta_build_raw(mp, mb);
    return memcmp(meta_raw(0), mb, VM_META_SIZE) == 0 && memcmp(meta_raw(1), mb, VM_META_SIZE) == 0;
}
static int test_repair_apply_copy_cases(void)
{
    vm_meta_t mp, f1, f2; vr_report_t rep; uint8_t ds[2 * VL_PAGE];
    uint32_t w;
    for (int caseno = 0; caseno < 3; caseno++) {
        CHECK(vault_a(0));
        mk_mprime(&mp);
        forged_of(&mp, &f1, 0x11);
        memcpy(ds, desc_raw(0), VL_PAGE); memcpy(ds + VL_PAGE, desc_raw(1), VL_PAGE);
        if (caseno == 0) { CHECK(vm_meta_write(&be, 0, &mp) == 0); CHECK(vm_meta_write(&be, 1, &f1) == 0); }
        if (caseno == 1) { CHECK(vm_meta_write(&be, 0, &f1) == 0); CHECK(vm_meta_write(&be, 1, &mp) == 0); }
        if (caseno == 2) { CHECK(vm_meta_write(&be, 0, &mp) == 0); CHECK(vm_meta_write(&be, 1, &mp) == 0); }
        snap_area(SNAP_A);
        w = sim_rram_write_calls();
        CHECK(vr_apply(&be, &mp, ds, &rep) == VR_OK);
        CHECK(both_exact(&mp) && area_same(SNAP_A) && layout() == VM_L_PROVISIONED);
        if (caseno == 0) CHECK(rep.exact_before[0] && !rep.exact_before[1] && rep.writes == 1 && !rep.written[0] && rep.written[1]);
        if (caseno == 1) CHECK(!rep.exact_before[0] && rep.exact_before[1] && rep.writes == 1 && rep.written[0] && !rep.written[1]);
        if (caseno == 2) CHECK(rep.writes == 0 && sim_rram_write_calls() == w);
        if (caseno != 2) CHECK(sim_rram_write_calls() == w + 6);
    }
    /* two different forged copies, every forged sequence value */
    {
        static const uint32_t seqs[] = {0, 1, 2, 3, 0xFFFFFFF0u};
        for (int a = 0; a < 5; a++) for (int b = 0; b < 5; b++) for (int up = 0; up < 2; up++) {
            CHECK(vault_a(0));
            mk_mprime(&mp);
            forged_of(&mp, &f1, 0x21); forged_of(&mp, &f2, 0x42);
            put_raw_meta(0, &f1, seqs[a], up); put_raw_meta(1, &f2, seqs[b], 0);
            memcpy(ds, desc_raw(0), VL_PAGE); memcpy(ds + VL_PAGE, desc_raw(1), VL_PAGE);
            snap_area(SNAP_A);
            CHECK(vr_apply(&be, &mp, ds, &rep) == VR_OK && rep.writes == 2);
            CHECK(both_exact(&mp) && area_same(SNAP_A) && layout() == VM_L_PROVISIONED);
        }
    }
    return 1;
}
static int test_repair_apply_refusals(void)
{
    vm_meta_t mp, f1; vr_report_t rep; uint8_t ds[2 * VL_PAGE]; uint32_t w;
    /* UNSUP copy: refused, nothing written */
    for (int c = 0; c < 2; c++) {
        CHECK(vault_a(0));
        mk_mprime(&mp); forged_of(&mp, &f1, 0x31);
        CHECK(vm_meta_write(&be, 0, &f1) == 0 && vm_meta_write(&be, 1, &f1) == 0);
        meta_raw(c)[4] = 2; fix_meta_crc(meta_raw(c));
        CHECK(layout() == VM_L_UNSUPPORTED);
        memcpy(ds, desc_raw(0), VL_PAGE); memcpy(ds + VL_PAGE, desc_raw(1), VL_PAGE);
        w = sim_rram_write_calls();
        CHECK(vr_apply(&be, &mp, ds, &rep) == VR_ERR_UNSUP && rep.writes == 0 && sim_rram_write_calls() == w);
    }
    /* read errors before any write: BACKEND, nothing written */
    for (uint32_t k = 1; k <= 4; k++) {
        CHECK(vault_a(0));
        mk_mprime(&mp); forged_of(&mp, &f1, 0x32);
        CHECK(vm_meta_write(&be, 0, &f1) == 0 && vm_meta_write(&be, 1, &f1) == 0);
        memcpy(ds, desc_raw(0), VL_PAGE); memcpy(ds + VL_PAGE, desc_raw(1), VL_PAGE);
        w = sim_rram_write_calls();
        sim_rram_fail_read_call(k, -3);
        CHECK(vr_apply(&be, &mp, ds, &rep) == VR_ERR_BACKEND && rep.writes == 0 && sim_rram_write_calls() == w);
    }
    /* descriptor snapshot differs: no write */
    CHECK(vault_a(0));
    mk_mprime(&mp); forged_of(&mp, &f1, 0x33);
    CHECK(vm_meta_write(&be, 0, &f1) == 0 && vm_meta_write(&be, 1, &f1) == 0);
    memcpy(ds, desc_raw(0), VL_PAGE); memcpy(ds + VL_PAGE, desc_raw(1), VL_PAGE);
    ds[VL_PAGE + 9] ^= 1;
    w = sim_rram_write_calls();
    CHECK(vr_apply(&be, &mp, ds, &rep) == VR_ERR_DESC_CHANGED && rep.writes == 0 && sim_rram_write_calls() == w);
    /* wrong arguments */
    mp.seq = 3;
    CHECK(vr_apply(&be, &mp, ds, &rep) == VR_ERR_ARG);
    return 1;
}
static int g_wrap_writes, g_wrap_mutate_at;
static vault_backend_t g_inner;
static int wrap_write(void *ctx, uint32_t a, const uint8_t *pg)
{
    int rc = g_inner.write_page(ctx, a, pg);
    if (++g_wrap_writes == g_wrap_mutate_at) desc_raw(1)[11] ^= 0x01;     /* descriptor changes */
    return rc;
}
static int test_repair_apply_desc_mutation_midway(void)
{
    vm_meta_t mp, f1; vr_report_t rep; uint8_t ds[2 * VL_PAGE]; vault_backend_t wb;
    CHECK(vault_a(0));
    mk_mprime(&mp); forged_of(&mp, &f1, 0x34);
    CHECK(vm_meta_write(&be, 0, &f1) == 0 && vm_meta_write(&be, 1, &f1) == 0);
    memcpy(ds, desc_raw(0), VL_PAGE); memcpy(ds + VL_PAGE, desc_raw(1), VL_PAGE);
    g_inner = be; wb = be; wb.write_page = wrap_write; g_wrap_writes = 0; g_wrap_mutate_at = 6;
    CHECK(vr_apply(&wb, &mp, ds, &rep) == VR_ERR_DESC_CHANGED && rep.writes == 1 && rep.written[0] && !rep.written[1]);
    return 1;
}
static int test_repair_apply_power_cuts(void)
{
    vm_meta_t mp, f1; vr_report_t rep; uint8_t ds[2 * VL_PAGE], mb[VM_META_SIZE];
    for (uint32_t torn = 0; torn <= 16; torn += 16) {
        for (uint32_t k = 0; k < 12; k++) {
            vm_scan_t sc; int e0, e1;
            CHECK(vault_a(0));
            mk_mprime(&mp); forged_of(&mp, &f1, 0x35);
            CHECK(vm_meta_write(&be, 0, &f1) == 0 && vm_meta_write(&be, 1, &f1) == 0);
            memcpy(ds, desc_raw(0), VL_PAGE); memcpy(ds + VL_PAGE, desc_raw(1), VL_PAGE);
            snap_area(SNAP_A);
            sim_rram_power_cut_after(k, torn);
            CHECK(vr_apply(&be, &mp, ds, &rep) != VR_OK);
            sim_rram_power_restore();
            CHECK(area_same(SNAP_A));                                   /* desc + cells untouched */
            vm_meta_build_raw(&mp, mb);
            e0 = memcmp(meta_raw(0), mb, VM_META_SIZE) == 0;
            e1 = memcmp(meta_raw(1), mb, VM_META_SIZE) == 0;
            CHECK(vm_scan(&be, &sc) == 0);
            if (e0 || e1) {                 /* a forged copy is never chosen over M' */
                uint8_t sel[VM_META_SIZE];
                if (sc.state == VM_L_PROVISIONED) {
                    vm_meta_build_raw(&sc.meta, sel);
                    CHECK(memcmp(sel, mb, VM_META_SIZE) == 0);
                } else {
                    CHECK(sc.state == VM_L_META_CONFLICT);
                }
            }
            CHECK(vr_apply(&be, &mp, ds, &rep) == VR_OK);              /* retry completes */
            CHECK(rep.writes == (uint32_t)(2 - e0 - e1));
            CHECK(both_exact(&mp) && area_same(SNAP_A));
        }
    }
    return 1;
}
static int test_repair_apply_readback_failures(void)
{
    vm_meta_t mp, f1; vr_report_t rep; uint8_t ds[2 * VL_PAGE];
    /* read-back read failure after the first write: INDETERMINATE, no retry */
    CHECK(vault_a(0));
    mk_mprime(&mp); forged_of(&mp, &f1, 0x36);
    CHECK(vm_meta_write(&be, 0, &f1) == 0 && vm_meta_write(&be, 1, &f1) == 0);
    memcpy(ds, desc_raw(0), VL_PAGE); memcpy(ds + VL_PAGE, desc_raw(1), VL_PAGE);
    sim_rram_fail_read_call(5, -3);                  /* 2 raw + 2 desc + readback */
    CHECK(vr_apply(&be, &mp, ds, &rep) == VR_ERR_INDETERMINATE && rep.writes == 1);
    CHECK(vr_apply(&be, &mp, ds, &rep) == VR_OK && rep.writes == 1 && both_exact(&mp));
    /* verify failure on a page write */
    CHECK(vault_a(0));
    mk_mprime(&mp); forged_of(&mp, &f1, 0x37);
    CHECK(vm_meta_write(&be, 0, &f1) == 0 && vm_meta_write(&be, 1, &f1) == 0);
    memcpy(ds, desc_raw(0), VL_PAGE); memcpy(ds + VL_PAGE, desc_raw(1), VL_PAGE);
    sim_rram_verify_fail_call(1, 2);
    CHECK(vr_apply(&be, &mp, ds, &rep) == VR_ERR_VERIFY);
    CHECK(vr_apply(&be, &mp, ds, &rep) == VR_OK && both_exact(&mp));
    /* silent corruption is caught by the 192-byte read-back */
    CHECK(vault_a(0));
    mk_mprime(&mp); forged_of(&mp, &f1, 0x38);
    CHECK(vm_meta_write(&be, 0, &f1) == 0 && vm_meta_write(&be, 1, &f1) == 0);
    memcpy(ds, desc_raw(0), VL_PAGE); memcpy(ds + VL_PAGE, desc_raw(1), VL_PAGE);
    sim_rram_silent_corrupt_call(2, 0x01);
    CHECK(vr_apply(&be, &mp, ds, &rep) == VR_ERR_VERIFY);
    CHECK(vr_apply(&be, &mp, ds, &rep) == VR_OK && both_exact(&mp));
    return 1;
}

/* ================= META REPAIR: session ================= */
static int test_repair_session_flow(void)
{
    int noop = 7; uint32_t code = 0, c0, w;
    vsess_status_t st;
    CHECK(vault_a(0));
    CHECK(forge_meta() && layout() == VM_L_PROVISIONED);
    CHECK(vsess_unlock(&S, T, MA) == VSESS_ERR_UNLOCK);                 /* dead end before 3A */
    snap_area(SNAP_A);
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0 && S.aux == VSESS_AUX_MR_BEGUN);
    c0 = crypt_calls();
    CHECK(vsess_repair_secret(&S, T, MA, &noop, &code) == 0 && noop == 0 && code != 0);
    CHECK(crypt_calls() > c0 && !vault_keys_is_unlocked() && ws_zero() && S.aux == VSESS_AUX_MR_READY);
    CHECK(is_zero(S.aux_salt, 32) == 0);                                  /* salt (not secret) held */
    w = sim_rram_write_calls();
    CHECK(vsess_repair_confirm(&S, T, code) == 0);
    CHECK(sim_rram_write_calls() == w + 12 && area_same(SNAP_A));        /* metadata only */
    CHECK(S.state == VSESS_LOCKED && S.aux == VSESS_AUX_NONE && layout() == VM_L_PROVISIONED);
    CHECK(vsess_unlock(&S, T, MA) == 0 && get_ok(0, 1, 16) && get_ok(1, 3, 16) && get_ok(2, 4, 16));
    CHECK(vsess_status(&S, T, &st) == 0 && st.state == VSESS_UNLOCKED);
    /* repair is refused while UNLOCKED */
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == VSESS_ERR_STATE);
    CHECK(vsess_lock(&S, T) == 0);
    /* healthy metadata: NOOP, nothing written */
    w = sim_rram_write_calls();
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0);
    CHECK(vsess_repair_secret(&S, T, MA, &noop, &code) == 0 && noop == 1 && code == 0);
    CHECK(sim_rram_write_calls() == w && S.aux == VSESS_AUX_NONE && !vault_keys_is_unlocked());
    return 1;
}
static int test_repair_session_failures(void)
{
    int noop; uint32_t code, c0, fp0, w;
    CHECK(vault_a(0));
    CHECK(forge_meta());
    /* wrong secret: generic 307, nothing decrypted, nothing written */
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0);
    c0 = crypt_calls(); fp0 = vault_store_test_fp_count; w = sim_rram_write_calls();
    CHECK(vsess_repair_secret(&S, T, MX, &noop, &code) == VSESS_ERR_PROOF && code == 0);
    CHECK(crypt_calls() == c0 && vault_store_test_fp_count == fp0 && sim_rram_write_calls() == w);
    CHECK(!vault_keys_is_unlocked() && ws_zero() && S.aux == VSESS_AUX_NONE);
    /* right master, wrong salt: also nothing authenticates */
    CHECK(vsess_repair_begin(&S, T, IDA, SB) == 0);
    CHECK(vsess_repair_secret(&S, T, MA, &noop, &code) == VSESS_ERR_PROOF);
    /* secret without begin, intervening command, TTL */
    CHECK(vsess_repair_secret(&S, T, MA, &noop, &code) == VSESS_ERR_STATE);
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0 && vsess_touch(&S, T) == 0);
    CHECK(vsess_repair_secret(&S, T, MA, &noop, &code) == VSESS_ERR_STATE);
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0);
    CHECK(vsess_repair_secret(&S, T + VSESS_CONFIRM_TTL_MS + 1u, MA, &noop, &code) == VSESS_ERR_STATE);
    /* empty vault: nothing to prove (generic) */
    synth(); env_reset(); g_seed = 1;
    CHECK(engine_format() && sess(0) && provision(IDA, SA, MA) && forge_meta());
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0);
    CHECK(vsess_repair_secret(&S, T, MA, &noop, &code) == VSESS_ERR_PROOF);
    /* ineligible layouts */
    CHECK(vault_a(0));
    memset(desc_raw(0), 0xFF, VL_PAGE); memset(desc_raw(1), 0xFF, VL_PAGE);
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == VSESS_ERR_STATE);             /* UNFORMATTED */
    CHECK(vault_a(0));
    meta_raw(1)[4] = 2; fix_meta_crc(meta_raw(1));
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == VSESS_ERR_STATE);             /* UNSUPPORTED */
    /* read error during the proof scan is transient: 410, flow kept, not counted */
    CHECK(vault_a(1));
    CHECK(forge_meta());
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0);
    sim_rram_fail_read_call(7, -3);                   /* 4 layout + 2 raw meta, then cell 0 */
    {
        int rc = vsess_repair_secret(&S, T, MA, &noop, &code);
        CHECK(rc == VL_E_BACKEND && !vault_keys_is_unlocked() && S.bo_active == 0);
    }
    return 1;
}
static int test_repair_from_meta_states(void)
{
    int noop; uint32_t code;
    vm_scan_t sc; vm_meta_t u;
    /* META_INVALID: both copies destroyed */
    CHECK(vault_a(0));
    memset(meta_raw(0), 0, VM_META_SIZE); memset(meta_raw(1), 0, VM_META_SIZE);
    CHECK(sess(0) && layout() == VM_L_META_INVALID && S.state == VSESS_RECOVERY_REQUIRED);
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0 && vsess_repair_secret(&S, T, MA, &noop, &code) == 0);
    CHECK(vsess_repair_confirm(&S, T, code) == 0 && S.state == VSESS_LOCKED);
    CHECK(vsess_unlock(&S, T, MA) == 0 && get_ok(2, 4, 16));
    /* UNPROVISIONED with data present: PROV refused, REPAIR works */
    CHECK(vault_a(0));
    CHECK(vm_scan(&be, &sc) == 0);
    memset(&u, 0, sizeof(u)); u.kdf_ver = 1; u.store_ver = 2; u.seq = 1;
    memcpy(u.format_id, sc.desc.format_id, 8); u.begin_seq = sc.desc.begin_seq;
    CHECK(vm_meta_write(&be, 0, &u) == 0 && vm_meta_write(&be, 1, &u) == 0);
    CHECK(sess(0) && layout() == VM_L_UNPROVISIONED);
    CHECK(vsess_prov_begin(&S, T, IDA, SA) == VSESS_ERR_DATA_PRESENT);
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0 && vsess_repair_secret(&S, T, MA, &noop, &code) == 0);
    CHECK(vsess_repair_confirm(&S, T, code) == 0 && layout() == VM_L_PROVISIONED);
    CHECK(vsess_unlock(&S, T, MA) == 0 && get_ok(0, 1, 16));
    /* META_CONFLICT left by an interrupted repair: rerun completes */
    CHECK(vault_a(0));
    CHECK(forge_meta());
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0 && vsess_repair_secret(&S, T, MA, &noop, &code) == 0);
    sim_rram_power_cut_after(6, 0);                    /* copy 0 done, copy 1 not */
    CHECK(vsess_repair_confirm(&S, T, code) != 0);
    sim_rram_power_restore();
    CHECK(layout() == VM_L_META_CONFLICT || layout() == VM_L_PROVISIONED);
    CHECK(sess(0));
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0 && vsess_repair_secret(&S, T, MA, &noop, &code) == 0);
    CHECK(vsess_repair_confirm(&S, T, code) == 0 && vsess_unlock(&S, T, MA) == 0);
    return 1;
}

/* ================= PROOF CLASSIFIER AND CLEANUP ================= */
static int test_proof_decrypt_counts(void)
{
    int noop; uint32_t code, one, three, fp0, c0;
    /* exactly one record */
    synth(); env_reset(); g_seed = 1;
    CHECK(engine_format() && sess(0) && provision(IDA, SA, MA) && vsess_unlock(&S, T, MA) == 0);
    CHECK(put(5, 1, 16) && vsess_lock(&S, T) == 0 && forge_meta());
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0);
    c0 = crypt_calls(); fp0 = vault_store_test_fp_count;
    CHECK(vsess_repair_secret(&S, T, MA, &noop, &code) == 0);
    one = crypt_calls() - c0;
    CHECK(one > 0 && vault_store_test_fp_count == fp0);                 /* no fingerprints */
    /* several records: still exactly one decryption (first V stops the scan) */
    CHECK(vault_a(0) && forge_meta());
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0);
    c0 = crypt_calls(); fp0 = vault_store_test_fp_count;
    CHECK(vsess_repair_secret(&S, T, MA, &noop, &code) == 0);
    three = crypt_calls() - c0;
    CHECK(three == one && vault_store_test_fp_count == fp0 && ws_zero() && !vault_keys_is_unlocked());
    /* the normal classification path does compute fingerprints (white-box sanity) */
    CHECK(vsess_repair_confirm(&S, T, code) == 0 && vsess_unlock(&S, T, MA) == 0);
    fp0 = vault_store_test_fp_count;
    CHECK(get_ok(0, 1, 16) && vault_store_test_fp_count > fp0);
    return 1;
}
static int test_cinfo_cleared_every_path(void)
{
    vault_slot_info_t in; uint8_t out[64]; uint32_t len, gen, fl, c0; int found;
    vm_scan_t sc;
    CHECK(vault_a(0) && vsess_unlock(&S, T, MA) == 0);
#define ONE_CLEAR(expr) do { c0 = vault_store_test_ci_clears; (void)(expr); CHECK(vault_store_test_ci_clears == c0 + 1u); CHECK(ws_zero()); } while (0)
    ONE_CLEAR(vault_store_slot_info(&ST, 0, &in));
    ONE_CLEAR(vault_store_slot_info(&ST, 200, &in));                          /* early return */
    ONE_CLEAR(vault_store_get(&ST, 0, out, sizeof(out), &len, &gen, &fl));  /* success */
    ONE_CLEAR(vault_store_get(&ST, 9, out, sizeof(out), &len, &gen, &fl));  /* not found */
    ONE_CLEAR(vault_store_get(&ST, 0, out, 4, &len, &gen, &fl));            /* buffer too small */
    sim_rram_fail_read_call(1, -3);
    ONE_CLEAR(vault_store_get(&ST, 0, out, sizeof(out), &len, &gen, &fl));  /* read error */
    ONE_CLEAR(vault_store_put(&ST, 7, out, 8, &gen));                      /* success */
    sim_rram_fail_write_call(1, -3);
    ONE_CLEAR(vault_store_put(&ST, 7, out, 8, &gen));                      /* write failure */
    ONE_CLEAR(vault_store_put(&ST, 7, out, 9999, &gen));                   /* too large */
    ONE_CLEAR(vault_store_wipe_slot(&ST, 7));
    ONE_CLEAR(vault_store_recover_discard(&ST, 0));                        /* STATE path */
    ONE_CLEAR(vault_store_recover_keep(&ST, 0, 0));                        /* STATE path */
    memset(cell_raw(2 * 3), 0x00, VL_CELL);
    ONE_CLEAR(vault_store_recover_discard(&ST, 3));                        /* real discard */
    CHECK(vm_scan(&be, &sc) == 0);
    ONE_CLEAR(vault_store_proof_find(&ST, sc.desc.format_id, &found));
    sim_rram_fail_read_call(1, -3);                                        /* first cell header */
    ONE_CLEAR(vault_store_proof_find(&ST, sc.desc.format_id, &found));     /* read error */
    CHECK(found == 0);
    vault_keys_lock();
    ONE_CLEAR(vault_store_get(&ST, 0, out, sizeof(out), &len, &gen, &fl)); /* locked */
#undef ONE_CLEAR
    return 1;
}

/* ================= FORMAT AUTH ================= */
static int fa_round(const uint8_t *salt, const uint8_t *m, uint32_t *pv, uint32_t *rem, int *ready, uint32_t *code)
{
    int rc = vsess_fa_begin(&S, T, salt);
    if (rc != 0) return rc;
    return vsess_fa_secret(&S, T, m, pv, rem, ready, code);
}
static int test_fa_two_ids(void)
{
    uint32_t pv, rem, code; int ready; vm_scan_t before, after; vp_scan_t r;
    CHECK(capture_b() && vault_a(0));
    paste_b();
    CHECK(sess(0) && layout() == VM_L_PROVISIONED);
    CHECK(vm_scan(&be, &before) == 0);
    /* unauthenticated FORMAT refused: data present */
    CHECK(vsess_format_request(&S, T, &code) == VSESS_ERR_STATE);              /* healthy layout */
    CHECK(fa_round(SA, MA, &pv, &rem, &ready, &code) == 0 && pv == 1 && rem == 1 && !ready && code == 0);
    CHECK(S.aux == VSESS_AUX_FA_COLLECT && !vault_keys_is_unlocked() && ws_zero());
    /* proof for A does not prove B */
    CHECK(fa_round(SA, MA, &pv, &rem, &ready, &code) == VSESS_ERR_PROOF);
    CHECK(S.aux == VSESS_AUX_FA_COLLECT && S.fa_nproven == 1);
    CHECK(fa_round(SB, MB, &pv, &rem, &ready, &code) == 0 && pv == 2 && rem == 0 && ready && code != 0);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, code) == 0 && pump());
    CHECK(vm_scan(&be, &after) == 0 && after.state == VM_L_UNPROVISIONED);
    CHECK(memcmp(after.desc.format_id, before.desc.format_id, 8) != 0);
    CHECK(scan(&r, after.desc.format_id) && r.n_empty == 254);
    return 1;
}
static int test_fa_refusals(void)
{
    uint32_t pv, rem, code; int ready; uint32_t c0;
    /* one ID unproven: no code, unauthenticated FORMAT still refused */
    CHECK(capture_b() && vault_a(0));
    paste_b();
    memset(meta_raw(0), 0, VM_META_SIZE); memset(meta_raw(1), 0, VM_META_SIZE);
    CHECK(sess(0) && layout() == VM_L_META_INVALID);
    CHECK(fa_round(SA, MA, &pv, &rem, &ready, &code) == 0 && rem == 1 && !ready);
    CHECK(vsess_format_request(&S, T, &code) == VSESS_ERR_AUTH_REQUIRED && S.aux == VSESS_AUX_NONE);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, 0x12345678u) == VSESS_ERR_CONFIRM);
    /* wrong secret: nothing decrypted */
    c0 = crypt_calls();
    CHECK(fa_round(SA, MX, &pv, &rem, &ready, &code) == VSESS_ERR_PROOF && crypt_calls() == c0);
    /* U-only ID: B cells whose MAC fails (body tampered, CRCs fixed) */
    CHECK(capture_b() && vault_a(0));
    paste_b();
    for (uint32_t i = 20; i < 24; i++) {
        uint8_t *h = cell_raw(i);
        if (!(h[5] & 1u)) {
            uint32_t rl = ((uint32_t)h[12] << 8) | h[13];
            h[32 + 25] ^= 0x40; wbe(h + 16, t_crc(h + 32, rl)); wbe(h + 28, t_crc(h, 28));
        }
    }
    CHECK(sess(0));
    CHECK(fa_round(SA, MA, &pv, &rem, &ready, &code) == 0 && rem == 1);
    CHECK(fa_round(SB, MB, &pv, &rem, &ready, &code) == VSESS_ERR_PROOF && !ready);
    /* malformed cell: 311; legacy v1: 313; empty vault: nothing to prove */
    CHECK(vault_a(0));
    cell_raw(60)[0] = 'V'; cell_raw(60)[1] = 'O'; cell_raw(60)[2] = 'S'; cell_raw(60)[3] = 'C'; cell_raw(60)[28] ^= 1;
    CHECK(sess(0) && vsess_fa_begin(&S, T, SA) == VSESS_ERR_AREA_UNKNOWN);
    CHECK(vault_a(0));
    {
        uint8_t *h = cell_raw(61), *b = h + 32;
        memset(h, 0, VL_CELL);
        for (int i = 0; i < 80; i++) b[i] = (uint8_t)i;
        wbe(h, 0x564F5343u); h[4] = 1; wbe(h + 8, 1); wbe(h + 12, 1); wbe(h + 16, 80);
        wbe(h + 20, t_crc(b, 80)); wbe(h + 28, t_crc(h, 28));
    }
    CHECK(sess(0) && vsess_fa_begin(&S, T, SA) == VSESS_ERR_UNPROVABLE);
    synth(); env_reset(); g_seed = 1;
    CHECK(engine_format() && sess(0) && vsess_fa_begin(&S, T, SA) == VSESS_ERR_STATE);
    /* never in FORMAT_INCOMPLETE or UNLOCKED */
    CHECK(vault_a(0) && vsess_unlock(&S, T, MA) == 0 && vsess_fa_begin(&S, T, SA) == VSESS_ERR_STATE);
    return 1;
}
static int test_fa_conflict_multi_and_state_change(void)
{
    uint32_t pv, rem, code; int ready;
    static uint8_t snap[VL_CELL];
    vm_scan_t sc;
    /* conflicting records (equal generation, different content) still prove the ID */
    CHECK(vault_a(0) && vsess_unlock(&S, T, MA) == 0);
    CHECK(vm_scan(&be, &sc) == 0);
    CHECK(put(9, 1, 16));
    memcpy(snap, cell_raw(18), VL_CELL);
    CHECK(vault_store_marker_write(&be, 9, 0, sc.desc.format_id, 0) == 0);
    CHECK(put(9, 2, 16));
    memcpy(cell_raw(19), snap, VL_CELL);
    {
        vault_slot_info_t in;
        CHECK(vsess_verify_slot(&S, T, 9, &in) == 0 && in.state == VAULT_SLOT_CONFLICT);
    }
    CHECK(vsess_lock(&S, T) == 0);
    CHECK(fa_round(SA, MA, &pv, &rem, &ready, &code) == 0 && ready && pv == 1);
    /* state change between proofs: proofs are void */
    CHECK(capture_b() && vault_a(0));
    paste_b();
    CHECK(sess(0) && fa_round(SA, MA, &pv, &rem, &ready, &code) == 0 && rem == 1);
    memset(cell_raw(100), 0x00, 32);                                       /* a cell changes class */
    CHECK(vsess_fa_begin(&S, T, SB) == VSESS_ERR_CONFIRM && S.aux == VSESS_AUX_NONE);
    /* UNFORMATTED descriptor with data: still requires proof of every ID */
    CHECK(vault_a(0));
    memset(desc_raw(0), 0xFF, VL_PAGE); memset(desc_raw(1), 0xFF, VL_PAGE);
    CHECK(sess(0) && vsess_format_request(&S, T, &code) == VSESS_ERR_AUTH_REQUIRED);
    CHECK(fa_round(SA, MA, &pv, &rem, &ready, &code) == 0 && ready && pv == 1);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, code) == 0 && pump() && layout() == VM_L_UNPROVISIONED);
    return 1;
}

/* ================= CONFIRMATION BINDING ================= */
static int ready_format_request(uint32_t *code)
{
    synth(); env_reset(); g_seed = 1;
    if (!engine_format()) return 0;
    memset(meta_raw(0), 0, VM_META_SIZE); memset(meta_raw(1), 0, VM_META_SIZE);
    if (!sess(0) || layout() != VM_L_META_INVALID) return 0;
    return vsess_format_request(&S, T, code) == 0;
}
static int test_binding_mutations(void)
{
    uint32_t code, w;
    for (int mut = 0; mut < 7; mut++) {
        CHECK(ready_format_request(&code));
        if (mut == 0) desc_raw(0)[26] ^= 1;
        if (mut == 1) desc_raw(1)[26] ^= 1;
        if (mut == 2) meta_raw(0)[50] ^= 1;
        if (mut == 3) meta_raw(1)[50] ^= 1;
        if (mut == 4) memset(cell_raw(77), 0x00, 32);                     /* class change */
        if (mut == 5) { uint8_t *h = cell_raw(78); h[9] ^= 1; wbe(h + 28, t_crc(h, 28)); } /* floor: same class, raw only */
        if (mut == 6) {                                                     /* new format ID */
            vm_scan_t sc; vm_desc_t d;
            CHECK(vm_scan(&be, &sc) == 0);
            d = sc.desc; d.format_id[0] ^= 0x80;
            CHECK(vm_desc_write(&be, sc.desc_copy, &d) == 0);
        }
        w = sim_rram_write_calls();
        if (mut == 5) {
            /* marker floor change keeps every classification and raw superblocks: allowed */
            CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, code) == 0);
        } else {
            CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, code) == VSESS_ERR_CONFIRM);
            CHECK(sim_rram_write_calls() == w && !S.formatting);
        }
    }
    return 1;
}
static int test_binding_invalidation(void)
{
    uint32_t code, w;
    for (int how = 0; how < 6; how++) {
        CHECK(ready_format_request(&code));
        if (how == 0) T += VSESS_CONFIRM_TTL_MS + 1u;
        if (how == 1) code ^= 1u;
        if (how == 2) CHECK(vsess_lock(&S, T) == 0);
        if (how == 3) vsess_disconnect(&S);
        if (how == 4) { vsess_status_t st; CHECK(vsess_status(&S, T, &st) == 0); }
        if (how == 5) CHECK(sess(0));                                       /* reboot */
        w = sim_rram_write_calls();
        CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, code) == VSESS_ERR_CONFIRM);
        CHECK(sim_rram_write_calls() == w);
    }
    /* REPAIR binding: metadata copy changes between SECRET and CONFIRM */
    {
        int noop; uint32_t c;
        CHECK(vault_a(0) && forge_meta());
        CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0 && vsess_repair_secret(&S, T, MA, &noop, &c) == 0);
        meta_raw(0)[100] ^= 1;
        w = sim_rram_write_calls();
        CHECK(vsess_repair_confirm(&S, T, c) == VSESS_ERR_CONFIRM && sim_rram_write_calls() == w);
        CHECK(S.aux == VSESS_AUX_NONE);
        /* a cell class change also voids it */
        CHECK(vault_a(0) && forge_meta());
        CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0 && vsess_repair_secret(&S, T, MA, &noop, &c) == 0);
        memset(cell_raw(200), 0x00, 32);
        w = sim_rram_write_calls();
        CHECK(vsess_repair_confirm(&S, T, c) == VSESS_ERR_CONFIRM && sim_rram_write_calls() == w);
    }
    return 1;
}

/* ================= BACK-OFF ================= */
static int test_backoff_progression(void)
{
    static const uint32_t dur[] = {1000, 2000, 4000, 8000, 8000};
    vsess_status_t st;
    CHECK(vault_a(1));
    for (int i = 0; i < 5; i++) {
        CHECK(vsess_unlock(&S, T, MX) == VSESS_ERR_UNLOCK);
        CHECK(S.bo_dur_ms == dur[i]);
        CHECK(vsess_unlock(&S, T, MA) == VSESS_ERR_RETRY);                 /* not tested */
        CHECK(vsess_unlock(&S, T + dur[i] - 1u, MA) == VSESS_ERR_RETRY);
        CHECK(vsess_status(&S, T, &st) == 0 && st.backoff_active == 1);    /* STATUS available */
        CHECK(vsess_touch(&S, T) == 0 && vsess_lock(&S, T) == 0);          /* HELP / LOCK */
        T += dur[i];
    }
    CHECK(vsess_unlock(&S, T, MA) == 0 && S.bo_level == 0 && S.bo_active == 0);   /* success resets */
    return 1;
}
static int test_backoff_rules(void)
{
    uint32_t code; int noop;
    /* read errors do not count */
    CHECK(vault_a(1));
    sim_rram_fail_read_call(1, -3);
    CHECK(vsess_unlock(&S, T, MA) == VL_E_BACKEND && S.bo_active == 0);
    /* disconnect and reboot reset */
    CHECK(vsess_unlock(&S, T, MX) == VSESS_ERR_UNLOCK);
    vsess_disconnect(&S);
    CHECK(vsess_unlock(&S, T, MA) == 0);
    CHECK(vsess_lock(&S, T) == 0 && vsess_unlock(&S, T, MX) == VSESS_ERR_UNLOCK);
    CHECK(sess(1) && vsess_unlock(&S, T, MA) == 0);
    /* clock wrap */
    CHECK(vsess_lock(&S, T) == 0);
    T = 0xFFFFFE00u;
    CHECK(vsess_unlock(&S, T, MX) == VSESS_ERR_UNLOCK);
    CHECK(vsess_unlock(&S, T + 999u, MA) == VSESS_ERR_RETRY);           /* wraps past 0 */
    CHECK(vsess_unlock(&S, T + 1000u, MA) == 0);
    /* unreliable clock: no back-off at all */
    CHECK(vault_a(0));
    CHECK(vsess_unlock(&S, T, MX) == VSESS_ERR_UNLOCK && S.bo_active == 0);
    CHECK(vsess_unlock(&S, T, MA) == 0);
    /* failed proofs count; PROV SECRET is refused during back-off */
    CHECK(vault_a(1) && forge_meta());
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0 && vsess_repair_secret(&S, T, MX, &noop, &code) == VSESS_ERR_PROOF);
    CHECK(vsess_repair_begin(&S, T, IDA, SA) == 0 && vsess_repair_secret(&S, T, MA, &noop, &code) == VSESS_ERR_RETRY);
    CHECK(vsess_repair_secret(&S, T + 1000u, MA, &noop, &code) == 0);
    return 1;
}

/* ================= PROV / WIPE ================= */
static int test_prov_rules(void)
{
    /* unknown cell blocks PROV, read error is transient */
    synth(); env_reset(); g_seed = 1;
    CHECK(engine_format() && sess(0));
    memset(cell_raw(90), 0x00, VL_CELL);
    CHECK(vsess_prov_begin(&S, T, IDA, SA) == VSESS_ERR_AREA_UNKNOWN && S.state != VSESS_PROVISIONING_PENDING);
    synth(); env_reset(); g_seed = 1;
    CHECK(engine_format() && sess(0));
    sim_rram_fail_read_call(5, -3);                       /* first presence read */
    CHECK(vsess_prov_begin(&S, T, IDA, SA) == VL_E_BACKEND);
    CHECK(vsess_prov_begin(&S, T, IDA, SA) == 0);
    /* data appearing between BEGIN and SECRET: refused, ends LOCKED */
    memset(cell_raw(91), 0x00, 32);
    CHECK(vsess_prov_secret(&S, T, MA) == VSESS_ERR_AREA_UNKNOWN && S.state == VSESS_LOCKED && !vault_keys_is_unlocked());
    return 1;
}
static int test_wipe_vault_rules(void)
{
    uint32_t code;
    CHECK(vault_a(0) && vsess_unlock(&S, T, MA) == 0);
    CHECK(vsess_wipe_request_vault(&S, T, &code) == 0);
    CHECK(capture_b() && vault_a(0));
    paste_b();
    CHECK(vsess_unlock(&S, T, MA) == 0 && vsess_wipe_request_vault(&S, T, &code) == VSESS_ERR_AUTH_REQUIRED);
    CHECK(vault_a(0) && vsess_unlock(&S, T, MA) == 0);
    memset(cell_raw(150), 0x00, VL_CELL);
    CHECK(vsess_wipe_request_vault(&S, T, &code) == VSESS_ERR_AREA_UNKNOWN);
    CHECK(vault_a(0) && vsess_unlock(&S, T, MA) == 0);
    {
        uint8_t *h = cell_raw(151), *b = h + 32;
        memset(h, 0, VL_CELL);
        for (int i = 0; i < 80; i++) b[i] = (uint8_t)i;
        wbe(h, 0x564F5343u); h[4] = 1; wbe(h + 8, 2); wbe(h + 12, 1); wbe(h + 16, 80);
        wbe(h + 20, t_crc(b, 80)); wbe(h + 28, t_crc(h, 28));
    }
    CHECK(vsess_wipe_request_vault(&S, T, &code) == VSESS_ERR_UNPROVABLE);
    /* locked: never */
    CHECK(vsess_lock(&S, T) == 0 && vsess_wipe_request_vault(&S, T, &code) == VSESS_ERR_STATE);
    /* slot-level wipe unchanged */
    CHECK(vault_a(0) && vsess_unlock(&S, T, MA) == 0 && vsess_wipe_request_slot(&S, T, 0, &code) == 0);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_WIPE, code) == 0);
    return 1;
}

static int runt(const char *name, int (*fn)(void))
{
    int ok = fn();
    vault_keys_lock();
    printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
    return ok;
}
int main(void)
{
    int p = 0, n = 0;
#define T_(name, fn) do { n++; p += runt(name, fn); } while (0)
#if defined(VAULTOS_SIM_ERASED_FF)
    printf("HOST SIMULATION tests, simulator erased pattern ENABLED (not hardware validation)\n");
#else
    printf("HOST SIMULATION tests, firmware presence rules (erased pattern DISABLED)\n");
#endif
    T_("sha256 host reference vectors", test_sha256_reference);
    T_("presence: markers, records, foreign IDs, foreign markers", test_presence_markers_and_records);
    T_("presence: v1, malformed, partial, unknown, erased", test_presence_v1_malformed_partial_unknown);
    T_("presence: read error at every read aborts", test_presence_read_error_every_read);
    T_("presence: blocks destruction, zero writes", test_presence_blocks_destruction);
    T_("repair apply: M' in copy 0 / copy 1 / both, forged copies and sequences", test_repair_apply_copy_cases);
    T_("repair apply: UNSUP, read errors, descriptor snapshot", test_repair_apply_refusals);
    T_("repair apply: descriptor changes mid-way", test_repair_apply_desc_mutation_midway);
    T_("repair apply: every R1/R2 power cut, 0/16-byte tears, retry", test_repair_apply_power_cuts);
    T_("repair apply: read-back failure, verify failure, silent corruption", test_repair_apply_readback_failures);
    T_("repair session: forged binding recovered, NOOP, unlocked refused", test_repair_session_flow);
    T_("repair session: wrong secret, flow rules, ineligible layouts", test_repair_session_failures);
    T_("repair session: META_INVALID, UNPROVISIONED with data, interrupted", test_repair_from_meta_states);
    T_("proof: decrypt counts, no fingerprints", test_proof_decrypt_counts);
    T_("cinfo_t cleared on every path", test_cinfo_cleared_every_path);
    T_("FORMAT AUTH: two IDs, both proven", test_fa_two_ids);
    T_("FORMAT AUTH: unproven, wrong secret, U-only, malformed, v1, empty", test_fa_refusals);
    T_("FORMAT AUTH: conflicting records, state change, UNFORMATTED", test_fa_conflict_multi_and_state_change);
    T_("binding: every snapshot mutation", test_binding_mutations);
    T_("binding: expiry, wrong code, LOCK, disconnect, command, reboot", test_binding_invalidation);
    T_("back-off: 1/2/4/8 s, STATUS/LOCK/HELP available", test_backoff_progression);
    T_("back-off: read errors, resets, wrap, unreliable clock, proofs", test_backoff_rules);
    T_("PROV rules", test_prov_rules);
    T_("WIPE VAULT rules", test_wipe_vault_rules);
    printf("%d/%d tests passed\n", p, n);
    return p == n ? 0 : 1;
}
