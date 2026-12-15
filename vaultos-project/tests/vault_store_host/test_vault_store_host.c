/*
 * HOST SIMULATION tests for vault_store (Batch 1 R1, cell format v2).
 * Byte-array RRAM simulation plus software AES/HMAC/TRNG stand-ins. NOT
 * hardware validation: real RRAM power-loss behaviour, page atomicity,
 * timing and endurance are unknown and untested here.
 */
#include "vault_store.c"
#include "vault_record.h"
#include "vault_keys.h"
#include "hardware/aes.h"
#include "aes_reference.h"
#include "trng_reference.h"
#include "hmac_sha256_reference.h"
#include "sim_rram.h"
#include <stdio.h>
#include <string.h>
#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "    failure at line %d: %s\n", __LINE__, #c); return 0; } } while (0)

static uint8_t master[32], master2[32], salt[32], verifier[32], verifier2[32];
static const uint8_t FMT[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
static vault_store_t st;
static uint8_t g_data[8192], g_exp[8192], g_out[8192];

static uint32_t t_crc(const uint8_t *d, uint32_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    while (n--) {
        c ^= *d++;
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return ~c;
}
static uint32_t be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void wbe(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static int is_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) if (p[i]) return 0;
    return 1;
}
static void fill(uint8_t *p, uint32_t n, uint8_t seed)
{
    for (uint32_t i = 0; i < n; i++) p[i] = (uint8_t)(seed * 31u + i * 7u + 1u);
}
static uint32_t cell(uint32_t slot, uint32_t c)
{
    uint32_t a = 0;
    vault_store_cell_address(slot, c, &a);
    return a;
}
/* Independent header builder (does not use the module's). */
static void t_hdr(uint8_t *h, int ver, int flags, uint32_t slot, uint32_t gen,
                  uint32_t rlen, uint32_t rcrc, const uint8_t *fmt)
{
    memset(h, 0, 32);
    memcpy(h, "VOSC", 4);
    h[4] = (uint8_t)ver;
    h[5] = (uint8_t)flags;
    h[6] = (uint8_t)(slot >> 8); h[7] = (uint8_t)slot;
    wbe(h + 8, gen);
    h[12] = (uint8_t)(rlen >> 8); h[13] = (uint8_t)rlen;
    wbe(h + 16, rcrc);
    memcpy(h + 20, fmt, 8);
    wbe(h + 28, t_crc(h, 28));
}
static void put_marker_raw(uint32_t slot, uint32_t c, uint32_t floor)
{
    uint8_t h[32];
    t_hdr(h, 2, 1, slot, floor, 0, 0, FMT);
    memcpy(sim_rram_raw(cell(slot, c)), h, 32);
}
/* After editing a record or header, refix the record CRC and header CRC. */
static void fix_hdr(uint32_t addr)
{
    uint8_t *h = sim_rram_raw(addr);
    uint32_t rl = ((uint32_t)h[12] << 8) | h[13];
    wbe(h + 16, t_crc(sim_rram_raw(addr + 32), rl));
    wbe(h + 28, t_crc(h, 28));
}
static void format_sim(void)
{
    for (uint32_t s = 0; s < VAULT_STORE_MAX_SLOTS; s++) {
        put_marker_raw(s, 0, 0);
        put_marker_raw(s, 1, 0);
    }
}
static int setup(void)
{
    vault_backend_t be_;
    for (int i = 0; i < 32; i++) {
        master[i] = (uint8_t)(0x31 + i);
        master2[i] = (uint8_t)(0x91 + i);
        salt[i] = (uint8_t)(0xA7 - i);
    }
    vault_keys_lock();
    hkdf_host_hmac_reset();
    aes_host_reset();
    trng_host_reset();
    sim_rram_reset();
    format_sim();
    if (vault_keys_create_verifier(master, 32, salt, 32, verifier, 32) != 0) return 0;
    if (vault_keys_create_verifier(master2, 32, salt, 32, verifier2, 32) != 0) return 0;
    if (vault_keys_unlock(master, 32, salt, 32, verifier, 32) != 0) return 0;
    sim_rram_make_backend(&be_);
    if (vault_store_init(&st, &be_) != VAULT_STORE_OK) return 0;
    return vault_store_set_format(&st, FMT) == VAULT_STORE_OK;
}
static int put(uint32_t slot, uint32_t len, uint8_t seed, uint32_t *gen)
{
    fill(g_data, len, seed);
    return vault_store_put(&st, slot, g_data, len, gen);
}
static int expect_ok(uint32_t slot, uint32_t len, uint8_t seed, uint32_t gen)
{
    uint32_t olen = 99, ogen = 99, fl = 99;
    int rc;
    fill(g_exp, len, seed);
    memset(g_out, 0xCC, sizeof(g_out));
    rc = vault_store_get(&st, slot, g_out, sizeof(g_out), &olen, &ogen, &fl);
    if (rc != VAULT_STORE_OK || olen != len || ogen != gen ||
        memcmp(g_out, g_exp, len) != 0) {
        fprintf(stderr, "    expect_ok: rc=%d len=%u gen=%u\n", rc, olen, ogen);
        return 0;
    }
    return 1;
}
static int expect_fail(uint32_t slot, int want)
{
    uint32_t olen = 99, ogen = 99, fl = 99;
    int rc;
    memset(g_out, 0xCC, 256);
    rc = vault_store_get(&st, slot, g_out, 256, &olen, &ogen, &fl);
    if (rc != want || olen != 0 || ogen != 0 || !is_zero(g_out, 256)) {
        fprintf(stderr, "    expect_fail: rc=%d want=%d len=%u\n", rc, want, olen);
        return 0;
    }
    return 1;
}
static vault_slot_state_t state_of(uint32_t slot)
{
    vault_slot_info_t i;
    if (vault_store_slot_info(&st, slot, &i) != 0) return (vault_slot_state_t)99;
    return i.state;
}
/* Flip one byte in the record body of a cell and make CRCs consistent: the
 * result is class U (structurally valid, MAC fails). */
static void make_u(uint32_t slot, uint32_t c)
{
    uint8_t *r = sim_rram_raw(cell(slot, c) + 32);
    r[30] ^= 0x5A;
    fix_hdr(cell(slot, c));
}

/* ================= tests ================= */
static int test_blank_and_init(void)
{
    vault_store_t t;
    vault_backend_t b;
    sim_rram_make_backend(&b);
    CHECK(vault_store_init(NULL, &b) == VAULT_STORE_ERR_ARG);
    CHECK(vault_store_init(&t, NULL) == VAULT_STORE_ERR_ARG);
    CHECK(vault_store_init(&t, &b) == 0);
    CHECK(setup());
    CHECK(state_of(0) == VAULT_SLOT_BLANK && state_of(126) == VAULT_SLOT_BLANK);
    CHECK(expect_fail(0, VAULT_STORE_ERR_NOT_FOUND));
    CHECK(expect_fail(126, VAULT_STORE_ERR_NOT_FOUND));
    CHECK(sim_rram_write_calls() == 0);
    /* format must be set */
    CHECK(vault_store_init(&t, &b) == 0);
    CHECK(vault_store_put(&t, 0, g_data, 1, NULL) == VAULT_STORE_ERR_NOT_FORMATTED);
    CHECK(vault_store_get(&t, 0, g_out, 8, &(uint32_t){0}, NULL, NULL) == VAULT_STORE_ERR_NOT_FORMATTED);
    return 1;
}
static int test_addresses_and_constants(void)
{
    uint32_t a;
    CHECK(VAULT_STORE_MAX_SLOTS == 127u);
    CHECK(vault_store_cell_address(0, 0, &a) == 0 && a == 0x60212000UL);
    CHECK(vault_store_cell_address(0, 1, &a) == 0 && a == 0x60213000UL);
    CHECK(vault_store_cell_address(126, 1, &a) == 0 && a == 0x6030F000UL);
    CHECK(a + 4096u == 0x60310000UL);
    CHECK(vault_store_cell_address(127, 0, &a) == VAULT_STORE_ERR_SLOT && a == 0);
    CHECK(vault_store_cell_address(0, 2, &a) == VAULT_STORE_ERR_ARG);
    CHECK(vault_store_cell_address(0, 0, NULL) == VAULT_STORE_ERR_ARG);
    CHECK(VL_SB_A == 0x60210000UL && VL_SB_B == 0x60211000UL);
    return 1;
}
static int test_roundtrip_and_header_v2(void)
{
    static const uint32_t lens[] = {0, 1, 31, 32, 33, 56, 1000, VAULT_STORE_MAX_DATA};
    for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
        uint32_t gen = 0;
        CHECK(setup());
        CHECK(put(5, lens[i], (uint8_t)(i + 1), &gen) == 0 && gen == 1);
        CHECK(expect_ok(5, lens[i], (uint8_t)(i + 1), 1));
    }
    CHECK(setup());
    CHECK(put(9, 40, 4, NULL) == 0);
    {
        const uint8_t *h = sim_rram_raw(cell(9, 0));
        CHECK(memcmp(h, "VOSC", 4) == 0 && h[4] == 2 && h[5] == 0);
        CHECK(h[6] == 0 && h[7] == 9 && be(h + 8) == 1);
        CHECK(memcmp(h + 20, FMT, 8) == 0);          /* full 64-bit id */
        CHECK(be(h + 28) == t_crc(h, 28));
        CHECK(h[14] == 0 && h[15] == 0);
        CHECK((((uint32_t)h[12] << 8) | h[13]) == 8 + 40 + VAULT_RECORD_OVERHEAD);
    }
    /* user data does not appear in clear */
    CHECK(setup());
    fill(g_data, 32, 9);
    memcpy(g_exp, g_data, 32);
    CHECK(vault_store_put(&st, 2, g_data, 32, NULL) == 0);
    for (uint32_t i = 0; i + 32 <= 4096; i++)
        CHECK(memcmp(sim_rram_raw(cell(2, 0)) + i, g_exp, 32) != 0);
    return 1;
}
static int test_updates_and_slot_table(void)
{
    uint32_t gen;
    CHECK(setup());
    CHECK(put(1, 50, 1, &gen) == 0 && gen == 1);
    CHECK(state_of(1) == VAULT_SLOT_SINGLE);
    CHECK(put(1, 60, 2, &gen) == 0 && gen == 2);
    CHECK(state_of(1) == VAULT_SLOT_REDUNDANT);
    CHECK(expect_ok(1, 60, 2, 2));
    CHECK(be(sim_rram_raw(cell(1, 0)) + 8) == 1 && be(sim_rram_raw(cell(1, 1)) + 8) == 2);
    CHECK(put(1, 70, 3, &gen) == 0 && gen == 3);   /* overwrites cell 0 */
    CHECK(be(sim_rram_raw(cell(1, 0)) + 8) == 3);
    CHECK(expect_ok(1, 70, 3, 3));
    CHECK(put(1, 80, 4, &gen) == 0 && gen == 4 && expect_ok(1, 80, 4, 4));
    /* other slot untouched */
    CHECK(expect_fail(2, VAULT_STORE_ERR_NOT_FOUND));
    return 1;
}
static int test_erased_and_zero_cells_are_not_blank(void)
{
    uint32_t i;
    CHECK(setup());
    memset(sim_rram_raw(cell(3, 0)), 0xFF, 4096);
    memset(sim_rram_raw(cell(3, 1)), 0xFF, 4096);
    CHECK(state_of(3) == VAULT_SLOT_CORRUPT);
    CHECK(expect_fail(3, VAULT_STORE_ERR_CORRUPT));
    CHECK(put(3, 4, 1, NULL) == VAULT_STORE_ERR_CORRUPT);
    memset(sim_rram_raw(cell(3, 0)), 0, 4096);
    memset(sim_rram_raw(cell(3, 1)), 0, 4096);
    CHECK(state_of(3) == VAULT_SLOT_CORRUPT);
    CHECK(expect_fail(3, VAULT_STORE_ERR_CORRUPT));
    {
        vault_slot_info_t in;
        CHECK(vault_store_slot_info(&st, 3, &in) == 0);
        CHECK(in.cls[0] == VAULT_CLS_D && in.cls[1] == VAULT_CLS_D);
    }
    /* M + D is corrupt, not blank */
    put_marker_raw(3, 0, 0);
    CHECK(state_of(3) == VAULT_SLOT_CORRUPT);
    CHECK(sim_rram_write_calls() == 0);
    (void)i;
    return 1;
}
static int test_v1_cells_rejected_as_v2(void)
{
    uint8_t h[32];
    CHECK(setup());
    CHECK(put(4, 20, 1, NULL) == 0);
    /* turn the v2 cell into a version-1 looking cell with valid CRC */
    memcpy(h, sim_rram_raw(cell(4, 0)), 32);
    h[4] = 1;
    wbe(h + 28, t_crc(h, 28));
    memcpy(sim_rram_raw(cell(4, 0)), h, 32);
    CHECK(state_of(4) == VAULT_SLOT_CORRUPT);
    CHECK(expect_fail(4, VAULT_STORE_ERR_CORRUPT));
    /* a genuine v1 header (old layout) is also class D */
    memset(h, 0, 32);
    wbe(h, 0x564F5343u); h[4] = 1; wbe(h + 8, 4); wbe(h + 12, 1); wbe(h + 16, 80);
    wbe(h + 20, 0x12345678u); wbe(h + 28, t_crc(h, 28));
    memcpy(sim_rram_raw(cell(4, 0)), h, 32);
    CHECK(state_of(4) == VAULT_SLOT_CORRUPT);
    return 1;
}
static int test_full_64bit_format_id(void)
{
    uint8_t other[8];
    vault_slot_info_t in;
    for (int pos = 0; pos < 8; pos++) {     /* difference in each of the 8 bytes */
        CHECK(setup());
        CHECK(put(6, 10, 1, NULL) == 0);
        memcpy(other, FMT, 8);
        other[pos] ^= 0x01;
        memcpy(sim_rram_raw(cell(6, 0)) + 20, other, 8);
        wbe(sim_rram_raw(cell(6, 0)) + 28, t_crc(sim_rram_raw(cell(6, 0)), 28));
        CHECK(vault_store_slot_info(&st, 6, &in) == 0);
        CHECK(in.cls[0] == VAULT_CLS_R);          /* stale/other instance */
        CHECK(in.state == VAULT_SLOT_CORRUPT);
        CHECK(expect_fail(6, VAULT_STORE_ERR_CORRUPT));
    }
    /* markers of another format are not markers of this one */
    CHECK(setup());
    {
        uint8_t h[32];
        uint32_t fl = 0;
        memcpy(other, FMT, 8);
        other[7] ^= 0x80;
        t_hdr(h, 2, 1, 7, 5, 0, 0, other);
        memcpy(sim_rram_raw(cell(7, 0)), h, 32);
        vault_backend_t b;
        sim_rram_make_backend(&b);
        CHECK(vault_store_marker_check(&b, 7, 0, FMT, &fl) == 0 && fl == 0);
        CHECK(vault_store_marker_check(&b, 7, 0, other, &fl) == 1 && fl == 5);
        CHECK(vault_store_marker_check(&b, 7, 1, FMT, &fl) == 1 && fl == 0);
    }
    return 1;
}
static int test_floor_rule(void)
{
    uint32_t gen;
    /* V plus M with a higher floor */
    CHECK(setup());
    CHECK(put(1, 10, 1, &gen) == 0 && gen == 1);        /* cell 0 gen 1 */
    put_marker_raw(1, 1, 9);                            /* floor 9 > gen 1 */
    CHECK(put(1, 10, 2, &gen) == 0 && gen == 10);
    /* two markers with different floors */
    CHECK(setup());
    put_marker_raw(2, 0, 4); put_marker_raw(2, 1, 7);
    CHECK(put(2, 10, 1, &gen) == 0 && gen == 8);
    CHECK(setup());
    put_marker_raw(2, 0, 7); put_marker_raw(2, 1, 4);
    CHECK(put(2, 10, 1, &gen) == 0 && gen == 8);
    /* equal floors */
    CHECK(setup());
    put_marker_raw(2, 0, 6); put_marker_raw(2, 1, 6);
    CHECK(put(2, 10, 1, &gen) == 0 && gen == 7);
    /* V higher than floor */
    CHECK(setup());
    CHECK(put(3, 10, 1, NULL) == 0 && put(3, 10, 2, NULL) == 0);   /* gens 1,2 */
    CHECK(put(3, 10, 3, &gen) == 0 && gen == 3);
    /* floor below V does not lower the counter */
    CHECK(setup());
    CHECK(put(3, 10, 1, NULL) == 0);
    put_marker_raw(3, 1, 0);
    CHECK(put(3, 10, 2, &gen) == 0 && gen == 2);
    return 1;
}
static int test_max_generation_and_overflow(void)
{
    uint32_t gen = 77;
    CHECK(setup());
    put_marker_raw(1, 0, 0xFFFFFFFDu); put_marker_raw(1, 1, 0);
    CHECK(put(1, 10, 1, &gen) == 0 && gen == 0xFFFFFFFEu);
    CHECK(expect_ok(1, 10, 1, 0xFFFFFFFEu));
    {
        uint32_t w = sim_rram_write_calls();
        CHECK(put(1, 10, 2, &gen) == VAULT_STORE_ERR_FULL && gen == 0);   /* no wrap */
        CHECK(sim_rram_write_calls() == w);                               /* no write */
    }
    CHECK(expect_ok(1, 10, 1, 0xFFFFFFFEu));
    /* floor at the maximum */
    CHECK(setup());
    put_marker_raw(2, 0, 0xFFFFFFFEu);
    CHECK(put(2, 10, 1, &gen) == VAULT_STORE_ERR_FULL && sim_rram_write_calls() == 0);
    /* a marker above the maximum is not a marker (D) */
    CHECK(setup());
    put_marker_raw(2, 0, 0xFFFFFFFFu);
    CHECK(state_of(2) == VAULT_SLOT_CORRUPT);
    return 1;
}
static int test_untrusted_generations_never_contribute(void)
{
    uint32_t gen;
    vault_slot_info_t in;
    /* D cell: valid-looking header with huge generation but bad CRC */
    CHECK(setup());
    CHECK(put(1, 10, 1, NULL) == 0);                       /* cell 0 gen 1 */
    {
        uint8_t h[32];
        t_hdr(h, 2, 0, 1, 0xFFFFFFF0u, 80, 0x1234, FMT);
        h[28] ^= 0xFF;                                     /* break header CRC */
        memcpy(sim_rram_raw(cell(1, 1)), h, 32);
    }
    CHECK(state_of(1) == VAULT_SLOT_DEGRADED);
    CHECK(put(1, 10, 2, NULL) == VAULT_STORE_ERR_DEGRADED);
    CHECK(vault_store_recover_discard(&st, 1) == 0);
    CHECK(vault_store_slot_info(&st, 1, &in) == 0 && in.g_floor == 1 && in.g_valid == 1);
    CHECK(put(1, 10, 3, &gen) == 0 && gen == 2);
    /* U cell with an intact header carrying a huge generation */
    CHECK(setup());
    CHECK(put(2, 10, 1, NULL) == 0 && put(2, 10, 2, NULL) == 0);   /* gens 1,2 */
    {
        uint8_t *h = sim_rram_raw(cell(2, 0));
        wbe(h + 8, 0xFFFFFFF0u);       /* binding in payload still says 1 */
        wbe(h + 28, t_crc(h, 28));
    }
    CHECK(state_of(2) == VAULT_SLOT_TAMPER);
    CHECK(vault_store_slot_info(&st, 2, &in) == 0 && in.g_valid == 2);
    CHECK(vault_store_recover_discard(&st, 2) == 0);
    CHECK(put(2, 10, 3, &gen) == 0 && gen == 3);
    /* R cell with a huge generation */
    CHECK(setup());
    CHECK(put(3, 10, 1, NULL) == 0);
    {
        uint8_t h[32], o[8];
        memcpy(o, FMT, 8); o[0] ^= 1;
        t_hdr(h, 2, 0, 3, 0xFFFFFFF0u, 80, 0, o);
        memcpy(sim_rram_raw(cell(3, 1)), h, 32);
    }
    CHECK(state_of(3) == VAULT_SLOT_DEGRADED);
    CHECK(vault_store_recover_discard(&st, 3) == 0);
    CHECK(put(3, 10, 2, &gen) == 0 && gen == 2);
    return 1;
}
static int test_degraded_tamper_authfail(void)
{
    uint32_t fl, len, gen;
    /* DEGRADED: V + D */
    CHECK(setup());
    CHECK(put(1, 12, 1, NULL) == 0);
    memset(sim_rram_raw(cell(1, 1)), 0xFF, 4096);
    CHECK(state_of(1) == VAULT_SLOT_DEGRADED);
    CHECK(vault_store_get(&st, 1, g_out, 64, &len, &gen, &fl) == 0 &&
          gen == 1 && (fl & VAULT_STORE_F_DEGRADED));
    CHECK(put(1, 5, 2, NULL) == VAULT_STORE_ERR_DEGRADED);
    CHECK(vault_store_recover_keep(&st, 1, 0) == VAULT_STORE_ERR_STATE);
    CHECK(vault_store_recover_discard(&st, 1) == 0);
    CHECK(state_of(1) == VAULT_SLOT_SINGLE && expect_ok(1, 12, 1, 1));
    CHECK(put(1, 5, 2, &gen) == 0 && gen == 2);
    /* TAMPER: V + U */
    CHECK(setup());
    CHECK(put(2, 12, 1, NULL) == 0 && put(2, 12, 2, NULL) == 0);
    make_u(2, 0);
    CHECK(state_of(2) == VAULT_SLOT_TAMPER);
    CHECK(vault_store_get(&st, 2, g_out, 64, &len, &gen, &fl) == 0 &&
          gen == 2 && (fl & VAULT_STORE_F_TAMPER));
    {
        uint32_t w = sim_rram_write_calls();
        CHECK(put(2, 5, 3, NULL) == VAULT_STORE_ERR_AUTH && sim_rram_write_calls() == w);
    }
    CHECK(vault_store_recover_discard(&st, 2) == 0 && state_of(2) == VAULT_SLOT_SINGLE);
    /* AUTHFAIL: no V, only U (wrong key) */
    CHECK(setup());
    CHECK(put(3, 12, 1, NULL) == 0);
    CHECK(vault_keys_unlock(master2, 32, salt, 32, verifier2, 32) == 0);
    CHECK(state_of(3) == VAULT_SLOT_AUTHFAIL);
    CHECK(expect_fail(3, VAULT_STORE_ERR_AUTH));
    {
        uint32_t w = sim_rram_write_calls();
        CHECK(put(3, 5, 3, NULL) == VAULT_STORE_ERR_AUTH && sim_rram_write_calls() == w);
    }
    CHECK(vault_store_recover_keep(&st, 3, 0) == VAULT_STORE_ERR_STATE);
    return 1;
}
static int test_dup_and_conflict(void)
{
    static uint8_t snapA[4096];
    uint32_t fl, len, gen;
    CHECK(setup());
    CHECK(put(5, 30, 1, NULL) == 0);
    /* DUP: identical copy in cell 1 */
    memcpy(sim_rram_raw(cell(5, 1)), sim_rram_raw(cell(5, 0)), 4096);
    CHECK(state_of(5) == VAULT_SLOT_DUP);
    CHECK(vault_store_get(&st, 5, g_out, 64, &len, &gen, &fl) == 0 &&
          gen == 1 && (fl & VAULT_STORE_F_DUP));
    CHECK(put(5, 31, 2, &gen) == 0 && gen == 2);        /* targets cell 1 */
    CHECK(be(sim_rram_raw(cell(5, 1)) + 8) == 2 && be(sim_rram_raw(cell(5, 0)) + 8) == 1);
    /* CONFLICT: equal gen, different authenticated content */
    CHECK(setup());
    CHECK(put(5, 30, 1, NULL) == 0);
    memcpy(snapA, sim_rram_raw(cell(5, 0)), 4096);      /* A at gen 1 */
    put_marker_raw(5, 0, 0);
    CHECK(put(5, 30, 2, &gen) == 0 && gen == 1);        /* B at gen 1 */
    memcpy(sim_rram_raw(cell(5, 1)), snapA, 4096);
    CHECK(state_of(5) == VAULT_SLOT_CONFLICT);
    CHECK(expect_fail(5, VAULT_STORE_ERR_CONFLICT));
    {
        uint32_t w = sim_rram_write_calls();
        CHECK(put(5, 5, 3, NULL) == VAULT_STORE_ERR_CONFLICT && sim_rram_write_calls() == w);
    }
    CHECK(vault_store_recover_discard(&st, 5) == VAULT_STORE_ERR_STATE);
    CHECK(vault_store_recover_keep(&st, 5, 2) == VAULT_STORE_ERR_ARG);
    CHECK(vault_store_recover_keep(&st, 5, 1) == 0);    /* keep A (cell 1) */
    CHECK(state_of(5) == VAULT_SLOT_SINGLE && expect_ok(5, 30, 1, 1));
    CHECK(put(5, 30, 4, &gen) == 0 && gen == 2);
    /* KEEP0 on a fresh conflict keeps B */
    CHECK(setup());
    CHECK(put(5, 30, 1, NULL) == 0);
    memcpy(snapA, sim_rram_raw(cell(5, 0)), 4096);
    put_marker_raw(5, 0, 0);
    CHECK(put(5, 30, 2, NULL) == 0);
    memcpy(sim_rram_raw(cell(5, 1)), snapA, 4096);
    CHECK(vault_store_recover_keep(&st, 5, 0) == 0);
    CHECK(expect_ok(5, 30, 2, 1));
    /* KEEP on non-conflict states */
    CHECK(vault_store_recover_keep(&st, 5, 0) == VAULT_STORE_ERR_STATE);
    return 1;
}
static int test_recover_read_errors_and_interruption(void)
{
    uint32_t w;
    CHECK(setup());
    CHECK(put(1, 12, 1, NULL) == 0);
    memset(sim_rram_raw(cell(1, 1)), 0xFF, 4096);
    /* read error: no write, BACKEND */
    sim_rram_fail_read_call(1, -3);
    w = sim_rram_write_calls();
    CHECK(vault_store_recover_discard(&st, 1) == VAULT_STORE_ERR_BACKEND);
    CHECK(sim_rram_write_calls() == w);
    /* power cut during the marker write, then recovery is repeatable */
    sim_rram_power_cut_after(0, 16);
    CHECK(vault_store_recover_discard(&st, 1) != 0);
    sim_rram_power_restore();
    CHECK(state_of(1) == VAULT_SLOT_DEGRADED);           /* torn marker is D */
    CHECK(vault_store_recover_discard(&st, 1) == 0);
    CHECK(state_of(1) == VAULT_SLOT_SINGLE && expect_ok(1, 12, 1, 1));
    /* discard is idempotent-refused on a healthy slot */
    CHECK(vault_store_recover_discard(&st, 1) == VAULT_STORE_ERR_STATE);
    /* CORRUPT slot: discard turns it into BLANK (explicit data loss) */
    CHECK(setup());
    memset(sim_rram_raw(cell(2, 0)), 0xFF, 4096);
    CHECK(vault_store_recover_discard(&st, 2) == 0 && state_of(2) == VAULT_SLOT_BLANK);
    return 1;
}
static int test_wipe_slot(void)
{
    uint32_t gen;
    vault_backend_t b;
    CHECK(setup());
    CHECK(put(1, 10, 1, NULL) == 0 && put(1, 10, 2, NULL) == 0 && put(1, 10, 3, NULL) == 0);
    CHECK(vault_store_wipe_slot(&st, 1) == 0);
    CHECK(state_of(1) == VAULT_SLOT_BLANK && expect_fail(1, VAULT_STORE_ERR_NOT_FOUND));
    CHECK(put(1, 10, 4, &gen) == 0 && gen == 4);        /* floor kept, no regress */
    /* wipe in damaged states */
    CHECK(setup());
    memset(sim_rram_raw(cell(2, 0)), 0xFF, 4096);
    CHECK(vault_store_wipe_slot(&st, 2) == 0 && state_of(2) == VAULT_SLOT_BLANK);
    /* locked wipe uses marker floors only */
    CHECK(setup());
    put_marker_raw(3, 0, 6);
    vault_keys_lock();
    CHECK(vault_store_wipe_slot(&st, 3) == 0);
    sim_rram_make_backend(&b);
    {
        uint32_t f = 0;
        CHECK(vault_store_marker_check(&b, 3, 1, FMT, &f) == 1 && f == 6);
    }
    CHECK(vault_store_wipe_slot(&st, 127) == VAULT_STORE_ERR_SLOT);
    return 1;
}
static int test_interrupted_writes(void)
{
    /* Cut power at every write boundary of an update to a REDUNDANT slot and
     * of a first write. The slot must always still return old or new data. */
    for (int redundant = 0; redundant < 2; redundant++) {
        for (uint32_t torn = 0; torn <= 16; torn += 16) {
            for (uint32_t k = 0; k < 14; k++) {
                uint32_t gen = 0, olen = 0, fl = 0;
                int rc;
                CHECK(setup());
                CHECK(put(8, 40, 1, NULL) == 0);
                if (redundant) CHECK(put(8, 40, 2, NULL) == 0);
                sim_rram_power_cut_after(k, torn);
                (void)put(8, 40, 9, NULL);
                sim_rram_power_restore();
                memset(g_out, 0, 64);
                rc = vault_store_get(&st, 8, g_out, 64, &olen, &gen, &fl);
                if (redundant) {
                    CHECK(rc == 0 && olen == 40);
                    fill(g_exp, 40, 9);
                    if (gen == 3) { CHECK(memcmp(g_out, g_exp, 40) == 0); }
                    else { fill(g_exp, 40, 2); CHECK(gen == 2 && memcmp(g_out, g_exp, 40) == 0); }
                } else {
                    CHECK(rc == 0 && olen == 40);       /* old cell never lost */
                    if (gen == 2) { fill(g_exp, 40, 9); CHECK(memcmp(g_out, g_exp, 40) == 0); }
                    else { fill(g_exp, 40, 1); CHECK(gen == 1 && memcmp(g_out, g_exp, 40) == 0); }
                }
            }
        }
    }
    return 1;
}
static int test_commit_failure_mapping(void)
{
    uint32_t gen = 5, n;
    /* count writes of a first put */
    CHECK(setup());
    CHECK(put(1, 40, 1, NULL) == 0);
    n = sim_rram_write_calls();            /* record pages + header */
    CHECK(n >= 3);
    /* failure before the header: BACKEND, nothing committed */
    CHECK(setup());
    sim_rram_fail_write_call(1, -3);
    CHECK(put(1, 40, 1, &gen) == VAULT_STORE_ERR_BACKEND && gen == 0);
    CHECK(state_of(1) == VAULT_SLOT_BLANK);
    /* verify failure on a record page */
    CHECK(setup());
    sim_rram_verify_fail_call(2, 2);
    CHECK(put(1, 40, 1, &gen) == VAULT_STORE_ERR_VERIFY && gen == 0);
    /* failure of the header write: INDETERMINATE */
    CHECK(setup());
    sim_rram_fail_write_call(n, -3);
    CHECK(put(1, 40, 1, &gen) == VAULT_STORE_ERR_INDETERMINATE && gen == 0);
    /* silent corruption of the header page: INDETERMINATE */
    CHECK(setup());
    sim_rram_silent_corrupt_call(n, 0x01);
    CHECK(put(1, 40, 1, &gen) == VAULT_STORE_ERR_INDETERMINATE);
    /* a read failure after the header write: INDETERMINATE (find the read) */
    {
        uint32_t reads_total;
        int seen = 0;
        CHECK(setup());
        CHECK(put(1, 40, 1, NULL) == 0);
        reads_total = sim_rram_read_calls();
        for (uint32_t k = reads_total; k > reads_total - 4; k--) {
            CHECK(setup());
            sim_rram_fail_read_call(k, -3);
            if (put(1, 40, 1, NULL) == VAULT_STORE_ERR_INDETERMINATE) seen = 1;
        }
        CHECK(seen);
    }
    /* pre-commit failure leaves the newest valid cell untouched */
    CHECK(setup());
    CHECK(put(2, 40, 1, NULL) == 0 && put(2, 40, 2, NULL) == 0);
    sim_rram_fail_write_call(3, -3);       /* marker=1, record page 1=2, page 2=3 */
    CHECK(put(2, 40, 3, NULL) == VAULT_STORE_ERR_BACKEND);
    CHECK(expect_ok(2, 40, 2, 2));
    return 1;
}
static int test_read_errors_no_write(void)
{
    uint32_t w;
    CHECK(setup());
    CHECK(put(1, 10, 1, NULL) == 0);
    w = sim_rram_write_calls();
    for (uint32_t k = 1; k <= 3; k++) {   /* the 3 classification reads */
        CHECK(setup());
        CHECK(put(1, 10, 1, NULL) == 0);
        w = sim_rram_write_calls();
        sim_rram_fail_read_call(k, -3);
        CHECK(put(1, 10, 2, NULL) == VAULT_STORE_ERR_BACKEND);
        CHECK(sim_rram_write_calls() == w);                 /* no write, no guess */
    }
    CHECK(setup());
    sim_rram_fail_read_call(1, -3);
    CHECK(state_of(1) == 99);
    return 1;
}
static int test_args_and_lock(void)
{
    uint32_t len = 5, gen = 5, fl = 5;
    CHECK(setup());
    CHECK(put(127, 4, 1, NULL) == VAULT_STORE_ERR_SLOT);
    CHECK(vault_store_put(&st, 0, g_data, VAULT_STORE_MAX_DATA + 1, NULL) == VAULT_STORE_ERR_TOO_LARGE);
    CHECK(vault_store_put(&st, 0, NULL, 4, NULL) == VAULT_STORE_ERR_ARG);
    CHECK(vault_store_put(NULL, 0, g_data, 1, NULL) == VAULT_STORE_ERR_ARG);
    memset(g_out, 0xCC, 16);
    CHECK(vault_store_get(&st, 127, g_out, 16, &len, &gen, &fl) == VAULT_STORE_ERR_SLOT);
    CHECK(is_zero(g_out, 16) && len == 0 && gen == 0 && fl == 0);
    CHECK(vault_store_get(&st, 0, NULL, 4, &len, NULL, NULL) == VAULT_STORE_ERR_ARG);
    CHECK(vault_store_get(&st, 0, g_out, 16, NULL, NULL, NULL) == VAULT_STORE_ERR_ARG);
    CHECK(put(1, 20, 1, NULL) == 0);
    memset(g_out, 0xCC, 8);
    CHECK(vault_store_get(&st, 1, g_out, 8, &len, &gen, NULL) == VAULT_STORE_ERR_BUFFER);
    CHECK(is_zero(g_out, 8));
    vault_keys_lock();
    CHECK(put(1, 4, 1, NULL) == VAULT_STORE_ERR_LOCKED);
    memset(g_out, 0xCC, 32);
    CHECK(vault_store_get(&st, 1, g_out, 32, &len, &gen, NULL) == VAULT_STORE_ERR_LOCKED && is_zero(g_out, 32));
    {
        vault_slot_info_t i;
        CHECK(vault_store_slot_info(&st, 1, &i) == VAULT_STORE_ERR_LOCKED);
    }
    CHECK(vault_store_recover_discard(&st, 1) == VAULT_STORE_ERR_LOCKED);
    /* record-engine failure: nothing written */
    CHECK(setup());
    trng_host_fail_next(-1);
    CHECK(put(1, 4, 1, NULL) != 0 && sim_rram_write_calls() == 0);
    return 1;
}
static int test_storage_bounds(void)
{
    CHECK(setup());
    for (uint32_t s = 0; s < VAULT_STORE_MAX_SLOTS; s += 13) {
        CHECK(put(s, 20, 1, NULL) == 0 && put(s, 20, 2, NULL) == 0 && put(s, 20, 3, NULL) == 0);
    }
    CHECK(put(126, 20, 1, NULL) == 0);
    CHECK(sim_rram_lowest_write() >= VL_REC_BASE);
    CHECK(sim_rram_highest_write_end() <= VL_END);
    CHECK(sim_rram_lowest_read() >= VL_REC_BASE);
    CHECK(sim_rram_highest_read_end() <= VL_END);
    /* white-box: helper bounds */
    {
        uint8_t buf[64], page[32] = {0};
        vault_backend_t b;
        sim_rram_make_backend(&b);
        CHECK(vl_read(&b, VL_BASE - 1, buf, 1) == VL_E_ARG);
        CHECK(vl_read(&b, VL_END, buf, 1) == VL_E_ARG);
        CHECK(vl_read(&b, VL_END - 16, buf, 32) == VL_E_ARG);
        CHECK(vl_read(&b, VL_BASE, buf, 0) == VL_E_ARG);
        CHECK(vl_write_page(&b, VL_BASE + 1, page) == VL_E_ARG);
        CHECK(vl_write_page(&b, VL_END, page) == VL_E_ARG);
        CHECK(vl_write_page(&b, VL_END - 32, NULL) == VL_E_ARG);
        CHECK(vl_write_page(&b, VL_BASE - 32, page) == VL_E_ARG);
    }
    return 1;
}
static int test_rollback_not_prevented(void)
{
    static uint8_t old0[4096];
    CHECK(setup());
    CHECK(put(1, 30, 1, NULL) == 0);
    memcpy(old0, sim_rram_raw(cell(1, 0)), 4096);
    CHECK(put(1, 30, 2, NULL) == 0 && put(1, 30, 3, NULL) == 0);    /* cell 0 gen 3 */
    memcpy(sim_rram_raw(cell(1, 0)), old0, 4096);                   /* replay gen 1 */
    memcpy(sim_rram_raw(cell(1, 1)), old0, 4096);
    /* documented limitation: the replayed cells authenticate */
    CHECK(expect_ok(1, 30, 1, 1));
    return 1;
}

static int run(const char *name, int (*fn)(void))
{
    int ok = fn();
    printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
    return ok;
}
int main(void)
{
    int p = 0, n = 0;
#define T(name, fn) do { n++; p += run(name, fn); } while (0)
    printf("HOST SIMULATION tests (not hardware validation)\n");
    T("blank slots and init", test_blank_and_init);
    T("addresses and constants", test_addresses_and_constants);
    T("roundtrip and v2 header layout", test_roundtrip_and_header_v2);
    T("updates and slot table", test_updates_and_slot_table);
    T("all-0xFF and all-zero cells are not blank", test_erased_and_zero_cells_are_not_blank);
    T("v1 cells rejected as v2", test_v1_cells_rejected_as_v2);
    T("full 64-bit format id", test_full_64bit_format_id);
    T("floor rule g_next = max(g_valid,g_floor)+1", test_floor_rule);
    T("max generation and overflow", test_max_generation_and_overflow);
    T("untrusted generations never contribute", test_untrusted_generations_never_contribute);
    T("degraded, tamper, authfail", test_degraded_tamper_authfail);
    T("duplicate and conflict, keep", test_dup_and_conflict);
    T("recovery read errors and interruption", test_recover_read_errors_and_interruption);
    T("wipe slot", test_wipe_slot);
    T("interrupted writes at every boundary", test_interrupted_writes);
    T("commit failure mapping", test_commit_failure_mapping);
    T("read errors cause no write", test_read_errors_no_write);
    T("arguments and lock", test_args_and_lock);
    T("storage bounds", test_storage_bounds);
    T("rollback not prevented (documented limitation)", test_rollback_not_prevented);
    printf("%d/%d tests passed\n", p, n);
    vault_keys_lock();
    return p == n ? 0 : 1;
}
