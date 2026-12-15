/*
 * HOST SIMULATION tests for vault_session (Batch 1 R4). Byte-array RRAM
 * simulation, software AES/HMAC/TRNG stand-ins and an injected clock. Not
 * hardware validation.
 */
#include "vault_session.h"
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

typedef struct { uint8_t seed; uint32_t calls; int fail; } ent_t;
static ent_t g_ent;
static vault_backend_t be;
static vault_store_t ST;
static vsess_t S;
static uint32_t T;
static uint8_t MASTER[32], MASTER2[32], VID[16], SALT[32];

static int ent_fn(void *ctx, uint8_t *o, uint32_t n)
{
    ent_t *e = (ent_t *)ctx;
    e->calls++;
    if (e->fail) return -1;
    for (uint32_t i = 0; i < n; i++) o[i] = (uint8_t)(e->seed * 29u + i * 5u + e->calls);
    return 0;
}
static void fill(uint8_t *p, uint32_t n, uint8_t seed)
{
    for (uint32_t i = 0; i < n; i++) p[i] = (uint8_t)(seed * 31u + i * 7u + 1u);
}
static int is_zero(const uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) if (p[i]) return 0; return 1; }
static void fresh(int time_reliable)
{
    for (int i = 0; i < 32; i++) { MASTER[i] = (uint8_t)(0x21 + i); MASTER2[i] = (uint8_t)(0x71 + i); SALT[i] = (uint8_t)(0xC0 - i); }
    for (int i = 0; i < 16; i++) VID[i] = (uint8_t)(0x10 + i);
    vault_keys_lock();
    hkdf_host_hmac_reset(); aes_host_reset(); trng_host_reset();
    sim_rram_reset();
    sim_rram_make_backend(&be);
    memset(&g_ent, 0, sizeof(g_ent));
    g_ent.seed = 3;
    T = 1000;
    vsess_init(&S, &ST, &be, ent_fn, &g_ent, time_reliable, T);
}
static int pump(void)
{
    for (int i = 0; i < 200 && S.formatting; i++) { T += 10; vsess_tick(&S, T); }
    return !S.formatting;
}
static int do_format(void)
{
    uint32_t code;
    if (vsess_format_request(&S, T, &code) != 0) return 0;
    if (vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, code) != 0) return 0;
    return pump();
}
static int do_prov(void)
{
    if (vsess_prov_begin(&S, T, VID, SALT) != 0) return 0;
    return vsess_prov_secret(&S, T, MASTER) == 0;
}
static int ready(void)    /* formatted, provisioned, unlocked */
{
    fresh(0);
    if (!do_format() || !do_prov()) return 0;
    return vsess_unlock(&S, T, MASTER) == 0 && S.state == VSESS_UNLOCKED;
}
static int stat_is(vsess_state_t st, vm_layout_t l)
{
    vsess_status_t x;
    if (vsess_status(&S, T, &x) != 0) return 0;
    return x.state == st && x.layout == l;
}

static int test_startup_states(void)
{
    uint8_t out[8];
    uint32_t len, gen, fl;
    fresh(0);
    CHECK(S.state == VSESS_RECOVERY_REQUIRED && !vault_keys_is_unlocked());
    CHECK(stat_is(VSESS_RECOVERY_REQUIRED, VM_L_UNFORMATTED));
    CHECK(vsess_unlock(&S, T, MASTER) == VSESS_ERR_RECOVERY);
    CHECK(vsess_prov_begin(&S, T, VID, SALT) == VSESS_ERR_RECOVERY);
    CHECK(vsess_store(&S, T, 0, MASTER, 4, &gen) == VSESS_ERR_RECOVERY);
    memset(out, 0xAA, 8);
    CHECK(vsess_get(&S, T, 0, out, 8, &len, &gen, &fl) == VSESS_ERR_RECOVERY && is_zero(out, 8));
    CHECK(vsess_lock(&S, T) == 0 && S.state == VSESS_RECOVERY_REQUIRED);
    /* read error at start: stay in RECOVERY_REQUIRED (nothing trusted) */
    sim_rram_reset(); sim_rram_make_backend(&be);
    sim_rram_fail_read_call(1, -3);
    CHECK(vsess_init(&S, &ST, &be, ent_fn, &g_ent, 0, T) == VL_E_BACKEND);
    CHECK(S.state == VSESS_RECOVERY_REQUIRED);
    /* healthy provisioned device starts LOCKED */
    CHECK(ready());
    CHECK(vsess_lock(&S, T) == 0);
    CHECK(vsess_init(&S, &ST, &be, ent_fn, &g_ent, 0, T) == 0 && S.state == VSESS_LOCKED);
    CHECK(!vault_keys_is_unlocked());
    CHECK(vsess_init(NULL, &ST, &be, ent_fn, &g_ent, 0, T) == VSESS_ERR_ARG);
    return 1;
}
static int test_format_flow_and_confirmation(void)
{
    uint32_t c1, c2, code;
    fresh(1);
    /* confirm without request, wrong kind, wrong code */
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, 0) == VSESS_ERR_CONFIRM);
    CHECK(vsess_format_request(&S, T, &c1) == 0);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_WIPE, c1) == VSESS_ERR_CONFIRM);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, c1) == VSESS_ERR_CONFIRM);   /* wrong kind consumed it */
    CHECK(vsess_format_request(&S, T, &c1) == 0);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, c1 ^ 1u) == VSESS_ERR_CONFIRM);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, c1) == VSESS_ERR_CONFIRM);   /* wrong try consumed it */
    /* any other command invalidates */
    CHECK(vsess_format_request(&S, T, &c1) == 0);
    { vsess_status_t x; CHECK(vsess_status(&S, T, &x) == 0); }
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, c1) == VSESS_ERR_CONFIRM);
    CHECK(vsess_format_request(&S, T, &c1) == 0);
    CHECK(vsess_touch(&S, T) == 0);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, c1) == VSESS_ERR_CONFIRM);
    /* lock and disconnect invalidate */
    CHECK(vsess_format_request(&S, T, &c1) == 0);
    CHECK(vsess_lock(&S, T) == 0);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, c1) == VSESS_ERR_CONFIRM);
    CHECK(vsess_format_request(&S, T, &c1) == 0);
    vsess_disconnect(&S);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, c1) == VSESS_ERR_CONFIRM);
    /* a new request replaces the old code */
    CHECK(vsess_format_request(&S, T, &c1) == 0);
    CHECK(vsess_format_request(&S, T, &c2) == 0 && c1 != c2);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, c1) == VSESS_ERR_CONFIRM);
    /* TTL (clock is declared reliable here) */
    CHECK(vsess_format_request(&S, T, &code) == 0);
    CHECK(vsess_confirm(&S, T + VSESS_CONFIRM_TTL_MS + 1u, VSESS_CONFIRM_FORMAT, code) == VSESS_ERR_CONFIRM);
    CHECK(vsess_format_request(&S, T, &code) == 0);
    CHECK(vsess_confirm(&S, T + VSESS_CONFIRM_TTL_MS, VSESS_CONFIRM_FORMAT, code) == 0);
    CHECK(S.formatting && S.state == VSESS_RECOVERY_REQUIRED);
    return 1;
}
static int test_format_busy_and_completion(void)
{
    uint32_t code, ticks = 0, gen;
    vsess_status_t x;
    fresh(0);
    CHECK(vsess_format_request(&S, T, &code) == 0);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, code) == 0);
    CHECK(vsess_unlock(&S, T, MASTER) == VSESS_ERR_BUSY);
    CHECK(vsess_prov_begin(&S, T, VID, SALT) == VSESS_ERR_BUSY);
    CHECK(vsess_store(&S, T, 0, MASTER, 1, &gen) == VSESS_ERR_BUSY);
    CHECK(vsess_format_request(&S, T, &code) == VSESS_ERR_BUSY);
    CHECK(vsess_status(&S, T, &x) == 0 && x.formatting && x.state == VSESS_RECOVERY_REQUIRED);
    while (S.formatting) { vsess_tick(&S, T); CHECK(++ticks < 100); }
    CHECK(ticks >= 254 * 2 / 8);
    CHECK(S.state == VSESS_LOCKED && S.last_format_error == 0);
    CHECK(stat_is(VSESS_LOCKED, VM_L_UNPROVISIONED));
    /* healthy layouts refuse FORMAT */
    CHECK(vsess_format_request(&S, T, &code) == VSESS_ERR_STATE);
    CHECK(vsess_unlock(&S, T, MASTER) == VSESS_ERR_NOT_PROV);
    return 1;
}
static int test_format_pause_and_resume(void)
{
    uint32_t code;
    vsess_status_t x;
    for (int how = 0; how < 2; how++) {            /* 0 = disconnect, 1 = LOCK */
        fresh(0);
        CHECK(vsess_format_request(&S, T, &code) == 0);
        CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, code) == 0);
        for (int i = 0; i < 5; i++) vsess_tick(&S, T);
        CHECK(S.formatting);
        if (how == 0) vsess_disconnect(&S); else CHECK(vsess_lock(&S, T) == 0);
        CHECK(!S.formatting && S.state == VSESS_RECOVERY_REQUIRED);
        for (int i = 0; i < 50; i++) vsess_tick(&S, T);         /* nothing continues by itself */
        CHECK(vsess_status(&S, T, &x) == 0 && x.layout == VM_L_FORMAT_INCOMPLETE && !x.formatting);
        CHECK(vsess_format_request(&S, T, &code) == VSESS_ERR_STATE);   /* needs RESUME */
        CHECK(vsess_unlock(&S, T, MASTER) == VSESS_ERR_RECOVERY);
        CHECK(vsess_format_resume_request(&S, T, &code) == 0);
        CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, code) == 0);
        CHECK(pump());
        CHECK(stat_is(VSESS_LOCKED, VM_L_UNPROVISIONED));
    }
    /* RESUME on a healthy layout is refused */
    {
        uint32_t c;
        CHECK(vsess_format_resume_request(&S, T, &c) == VSESS_ERR_STATE);
    }
    return 1;
}
static int test_format_failure_leaves_recovery(void)
{
    uint32_t code;
    fresh(0);
    CHECK(vsess_format_request(&S, T, &code) == 0);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, code) == 0);
    sim_rram_fail_write_call(5, -3);
    CHECK(pump());
    CHECK(S.last_format_error == VF_ERR_BACKEND && S.state == VSESS_RECOVERY_REQUIRED);
    CHECK(stat_is(VSESS_RECOVERY_REQUIRED, VM_L_FORMAT_INCOMPLETE));
    /* entropy failure fails closed before any write */
    fresh(0);
    g_ent.fail = 1;
    CHECK(vsess_format_request(&S, T, &code) == 0);
    {
        uint32_t w = sim_rram_write_calls();
        CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, code) == VF_ERR_RANDOM);
        CHECK(sim_rram_write_calls() == w && !S.formatting);
    }
    CHECK(S.state == VSESS_RECOVERY_REQUIRED);
    return 1;
}
static int test_provisioning(void)
{
    uint32_t gen;
    fresh(0);
    CHECK(do_format());
    CHECK(vsess_unlock(&S, T, MASTER) == VSESS_ERR_NOT_PROV);
    CHECK(vsess_prov_secret(&S, T, MASTER) == VSESS_ERR_STATE);       /* no begin */
    CHECK(vsess_prov_cancel(&S, T) == VSESS_ERR_STATE);
    CHECK(vsess_prov_begin(&S, T, VID, SALT) == 0 && S.state == VSESS_PROVISIONING_PENDING);
    CHECK(vsess_store(&S, T, 0, MASTER, 1, &gen) == VSESS_ERR_STATE);
    CHECK(vsess_unlock(&S, T, MASTER) == VSESS_ERR_STATE);
    CHECK(vsess_prov_begin(&S, T, VID, SALT) == VSESS_ERR_STATE);
    CHECK(vsess_prov_cancel(&S, T) == 0 && S.state == VSESS_LOCKED);
    CHECK(is_zero(S.pv_salt, 32) && is_zero(S.pv_vault_id, 16));
    /* disconnect discards pending state */
    CHECK(vsess_prov_begin(&S, T, VID, SALT) == 0);
    vsess_disconnect(&S);
    CHECK(S.state == VSESS_LOCKED && is_zero(S.pv_salt, 32));
    CHECK(vsess_prov_secret(&S, T, MASTER) == VSESS_ERR_STATE);
    /* LOCK discards too */
    CHECK(vsess_prov_begin(&S, T, VID, SALT) == 0 && vsess_lock(&S, T) == 0);
    CHECK(S.state == VSESS_LOCKED && is_zero(S.pv_salt, 32));
    /* provisioning ends LOCKED, keys cleared */
    CHECK(vsess_prov_begin(&S, T, VID, SALT) == 0);
    CHECK(vsess_prov_secret(&S, T, MASTER) == 0);
    CHECK(S.state == VSESS_LOCKED && !vault_keys_is_unlocked() && is_zero(S.pv_salt, 32));
    CHECK(stat_is(VSESS_LOCKED, VM_L_PROVISIONED));
    CHECK(vsess_prov_begin(&S, T, VID, SALT) == VSESS_ERR_STATE);     /* already provisioned */
    CHECK(vsess_unlock(&S, T, MASTER) == 0 && S.state == VSESS_UNLOCKED);
    return 1;
}
static int test_provisioning_failures_and_power_cut(void)
{
    vm_scan_t sc;
    /* a write failure ends LOCKED and the layout stays UNPROVISIONED */
    fresh(0);
    CHECK(do_format());
    CHECK(vsess_prov_begin(&S, T, VID, SALT) == 0);
    sim_rram_fail_write_call(2, -3);
    CHECK(vsess_prov_secret(&S, T, MASTER) == VF_ERR_BACKEND);
    CHECK(S.state == VSESS_LOCKED && !vault_keys_is_unlocked() && is_zero(S.pv_salt, 32));
    CHECK(stat_is(VSESS_LOCKED, VM_L_UNPROVISIONED));
    CHECK(do_prov());
    /* power cut at every write of the provisioning metadata */
    for (uint32_t torn = 0; torn <= 16; torn += 16) {
        for (uint32_t k = 0; k <= 7; k++) {
            fresh(0);
            CHECK(do_format());
            CHECK(vsess_prov_begin(&S, T, VID, SALT) == 0);
            sim_rram_power_cut_after(k, torn);
            (void)vsess_prov_secret(&S, T, MASTER);
            sim_rram_power_restore();
            CHECK(S.state == VSESS_LOCKED && !vault_keys_is_unlocked());
            CHECK(vm_scan(&be, &sc) == 0);
            if (sc.state == VM_L_PROVISIONED) {
                CHECK(vsess_unlock(&S, T, MASTER) == 0);
            } else {
                CHECK(sc.state == VM_L_UNPROVISIONED);
                CHECK(do_prov() && vsess_unlock(&S, T, MASTER) == 0);
            }
            CHECK(vsess_store(&S, T, 1, VID, 16, &(uint32_t){0}) == 0);
        }
    }
    return 1;
}
static int test_unlock_and_binding(void)
{
    uint8_t out[64];
    uint32_t len, gen, fl;
    CHECK(ready());
    CHECK(vsess_store(&S, T, 4, VID, 16, &gen) == 0 && gen == 1);
    CHECK(vsess_unlock(&S, T, MASTER) == VSESS_ERR_STATE);             /* already unlocked */
    CHECK(vsess_lock(&S, T) == 0 && S.state == VSESS_LOCKED && !vault_keys_is_unlocked());
    CHECK(vsess_store(&S, T, 4, VID, 16, &gen) == VSESS_ERR_STATE);
    memset(out, 0xEE, 64);
    CHECK(vsess_get(&S, T, 4, out, 64, &len, &gen, &fl) == VSESS_ERR_STATE && is_zero(out, 64));
    /* wrong master: the generic failure, and still locked */
    CHECK(vsess_unlock(&S, T, MASTER2) == VSESS_ERR_UNLOCK);
    CHECK(S.state == VSESS_LOCKED && !vault_keys_is_unlocked());
    CHECK(vsess_unlock(&S, T, MASTER) == 0);
    CHECK(vsess_get(&S, T, 4, out, 64, &len, &gen, &fl) == 0 && len == 16 && memcmp(out, VID, 16) == 0);
    vsess_disconnect(&S);
    CHECK(S.state == VSESS_LOCKED && !vault_keys_is_unlocked());
    return 1;
}
static int test_binding_tamper_cases(void)
{
    vm_scan_t sc;
    vm_meta_t m;
    for (int field = 0; field < 3; field++) {
        CHECK(ready());
        CHECK(vsess_lock(&S, T) == 0);
        CHECK(vm_scan(&be, &sc) == 0 && sc.state == VM_L_PROVISIONED);
        m = sc.meta;
        if (field == 0) m.vault_id[3] ^= 0x10;
        if (field == 1) m.bind_tag[0] ^= 0x01;
        if (field == 2) { m.kdf_ver = 1; m.store_ver = 2; m.vault_id[15] ^= 1; }
        /* overwrite the provisioned copy in place (same sequence) and the other
         * with the same content so no conflict arises */
        CHECK(vm_meta_write(&be, 0, &m) == 0 && vm_meta_write(&be, 1, &m) == 0);
        CHECK(vm_scan(&be, &sc) == 0 && sc.state == VM_L_PROVISIONED);
        CHECK(vsess_unlock(&S, T, MASTER) == VSESS_ERR_UNLOCK);
        CHECK(!vault_keys_is_unlocked() && S.state == VSESS_LOCKED);
    }
    return 1;
}
static int test_idle_timeout(void)
{
    uint32_t gen;
    CHECK(ready());
    /* time_reliable = 0: never times out */
    vsess_tick(&S, T + 10u * VSESS_IDLE_TIMEOUT_MS);
    CHECK(S.state == VSESS_UNLOCKED);
    /* reliable clock */
    fresh(1);
    CHECK(do_format() && do_prov());
    CHECK(vsess_unlock(&S, T, MASTER) == 0);
    vsess_tick(&S, T + VSESS_IDLE_TIMEOUT_MS - 1u);
    CHECK(S.state == VSESS_UNLOCKED);
    CHECK(vsess_store(&S, T + VSESS_IDLE_TIMEOUT_MS - 1u, 2, VID, 4, &gen) == 0);   /* activity */
    vsess_tick(&S, T + 2u * VSESS_IDLE_TIMEOUT_MS - 2u);
    CHECK(S.state == VSESS_UNLOCKED);
    vsess_tick(&S, T + 2u * VSESS_IDLE_TIMEOUT_MS - 1u);
    CHECK(S.state == VSESS_LOCKED && !vault_keys_is_unlocked());
    /* a command arriving after the deadline finds the vault locked */
    CHECK(vsess_unlock(&S, T + 3u * VSESS_IDLE_TIMEOUT_MS, MASTER) == 0);
    CHECK(vsess_store(&S, T + 5u * VSESS_IDLE_TIMEOUT_MS, 2, VID, 4, &gen) == VSESS_ERR_STATE);
    /* 32-bit wrap */
    fresh(1);
    T = 0xFFFFFF00u;
    CHECK(do_format() && do_prov() && vsess_unlock(&S, T, MASTER) == 0);
    vsess_tick(&S, T + VSESS_IDLE_TIMEOUT_MS - 1u);       /* wraps past 0 */
    CHECK(S.state == VSESS_UNLOCKED);
    vsess_tick(&S, T + VSESS_IDLE_TIMEOUT_MS);
    CHECK(S.state == VSESS_LOCKED);
    /* pending provisioning also times out */
    fresh(1);
    CHECK(do_format() && vsess_prov_begin(&S, T, VID, SALT) == 0);
    vsess_tick(&S, T + VSESS_IDLE_TIMEOUT_MS);
    CHECK(S.state == VSESS_LOCKED && is_zero(S.pv_salt, 32));
    return 1;
}
static int test_wipe_and_recover(void)
{
    uint32_t code, code2, gen, len, fl;
    uint8_t out[64];
    vault_slot_info_t in;
    CHECK(ready());
    CHECK(vsess_store(&S, T, 3, VID, 16, &gen) == 0);
    /* wipe slot: two steps, bound to the slot */
    CHECK(vsess_wipe_request_slot(&S, T, 127, &code) == VAULT_STORE_ERR_SLOT);
    CHECK(vsess_wipe_request_slot(&S, T, 3, &code) == 0);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_RECOVER, code) == VSESS_ERR_CONFIRM);
    CHECK(vsess_wipe_request_slot(&S, T, 3, &code) == 0);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_WIPE, code) == 0);
    CHECK(vsess_get(&S, T, 3, out, 64, &len, &gen, &fl) == VAULT_STORE_ERR_NOT_FOUND);
    CHECK(S.state == VSESS_UNLOCKED);
    /* recovery on a healthy slot is refused at request time */
    CHECK(vsess_store(&S, T, 5, VID, 16, &gen) == 0);
    CHECK(vsess_recover_request(&S, T, VSESS_OP_DISCARD, 5, &code) == VSESS_ERR_STATE);
    CHECK(vsess_recover_request(&S, T, VSESS_OP_KEEP0, 5, &code) == VSESS_ERR_STATE);
    CHECK(vsess_recover_request(&S, T, VSESS_OP_WIPE_SLOT, 5, &code) == VSESS_ERR_ARG);
    /* degraded slot: DISCARD */
    memset(sim_rram_raw(vl_rec_cell_addr(5 * 2 + 1)), 0xFF, 4096);
    CHECK(vsess_recover_request(&S, T, VSESS_OP_KEEP1, 5, &code) == VSESS_ERR_STATE);
    CHECK(vsess_recover_request(&S, T, VSESS_OP_DISCARD, 5, &code) == 0);
    CHECK(vsess_recover_request(&S, T, VSESS_OP_DISCARD, 5, &code2) == 0);
    CHECK(code != code2);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_RECOVER, code) == VSESS_ERR_CONFIRM);   /* replaced by the newer request */
    CHECK(vsess_recover_request(&S, T, VSESS_OP_DISCARD, 5, &code) == 0);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_RECOVER, code) == 0);
    CHECK(vsess_verify_slot(&S, T, 5, &in) == 0 && in.state == VAULT_SLOT_SINGLE);
    /* a request for slot 5 does not authorise an operation on another slot */
    memset(sim_rram_raw(vl_rec_cell_addr(7 * 2)), 0xFF, 4096);
    memset(sim_rram_raw(vl_rec_cell_addr(7 * 2 + 1)), 0xFF, 4096);
    CHECK(vsess_recover_request(&S, T, VSESS_OP_DISCARD, 7, &code) == 0);
    CHECK(vsess_recover_request(&S, T, VSESS_OP_DISCARD, 5, &code2) == VSESS_ERR_STATE);  /* slot 5 healthy */
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_RECOVER, code) == VSESS_ERR_CONFIRM);        /* replaced/consumed */
    return 1;
}
static int test_wipe_vault(void)
{
    uint32_t code, gen;
    vm_scan_t before, after;
    CHECK(ready());
    CHECK(vsess_store(&S, T, 3, VID, 16, &gen) == 0);
    CHECK(vm_scan(&be, &before) == 0);
    CHECK(vsess_wipe_request_vault(&S, T, &code) == 0);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_WIPE, code) == 0);
    CHECK(S.formatting && !vault_keys_is_unlocked() && S.state == VSESS_RECOVERY_REQUIRED);
    CHECK(vsess_store(&S, T, 3, VID, 16, &gen) == VSESS_ERR_BUSY);
    CHECK(pump());
    CHECK(stat_is(VSESS_LOCKED, VM_L_UNPROVISIONED));
    CHECK(vm_scan(&be, &after) == 0 && memcmp(before.desc.format_id, after.desc.format_id, 8) != 0);
    CHECK(vsess_unlock(&S, T, MASTER) == VSESS_ERR_NOT_PROV);
    /* wipe requests need an unlocked vault */
    CHECK(vsess_wipe_request_vault(&S, T, &code) == VSESS_ERR_STATE);
    CHECK(vsess_wipe_request_slot(&S, T, 1, &code) == VSESS_ERR_STATE);
    /* re-provision with a different master works on the new format */
    CHECK(do_prov() && vsess_unlock(&S, T, MASTER2) == VSESS_ERR_UNLOCK);
    CHECK(vsess_unlock(&S, T, MASTER) == 0);
    return 1;
}
static int test_list_and_verify(void)
{
    vsess_list_entry_t e[8];
    uint32_t n, gen;
    vsess_verify_summary_t sum;
    CHECK(ready());
    CHECK(vsess_store(&S, T, 1, VID, 4, &gen) == 0);
    CHECK(vsess_store(&S, T, 1, VID, 5, &gen) == 0);
    CHECK(vsess_store(&S, T, 10, VID, 4, &gen) == 0);
    CHECK(vsess_list(&S, T, 0, e, &n) == 0 && n == 8);
    CHECK(e[0].slot == 0 && e[0].state == VAULT_SLOT_BLANK);
    CHECK(e[1].slot == 1 && e[1].state == VAULT_SLOT_REDUNDANT && e[1].generation == 2);
    CHECK(vsess_list(&S, T, 1, e, &n) == 0 && n == 8 && e[2].slot == 10 && e[2].state == VAULT_SLOT_SINGLE);
    CHECK(vsess_list(&S, T, 15, e, &n) == 0 && n == 7 && e[6].slot == 126);
    CHECK(vsess_list(&S, T, 16, e, &n) == VSESS_ERR_ARG && n == 0);
    CHECK(vsess_verify_all(&S, T, &sum) == 0 && sum.checked == 127 && sum.ok == 127 && sum.problems == 0);
    memset(sim_rram_raw(vl_rec_cell_addr(10 * 2)), 0xFF, 4096);
    memset(sim_rram_raw(vl_rec_cell_addr(10 * 2 + 1)), 0xFF, 4096);
    CHECK(vsess_verify_all(&S, T, &sum) == 0 && sum.problems == 1 &&
          sum.first_problem_slot == 10 && sum.first_problem_state == VAULT_SLOT_CORRUPT);
    {
        vault_slot_info_t in;
        CHECK(vsess_verify_slot(&S, T, 10, &in) == 0 && in.state == VAULT_SLOT_CORRUPT);
        CHECK(vsess_verify_slot(&S, T, 127, &in) == VAULT_STORE_ERR_SLOT);
    }
    sim_rram_fail_read_call(1, -3);
    CHECK(vsess_verify_all(&S, T, &sum) == VAULT_STORE_ERR_BACKEND);
    return 1;
}
static int test_store_limits_and_clearing(void)
{
    uint32_t gen, len, fl;
    uint8_t buf[80], out[80];
    CHECK(ready());
    fill(buf, 80, 4);
    CHECK(vsess_store(&S, T, 2, buf, 56, &gen) == 0);
    CHECK(vsess_store(&S, T, 2, buf, 57, &gen) == VAULT_STORE_ERR_TOO_LARGE && gen == 0);
    CHECK(vsess_store(&S, T, 127, buf, 4, &gen) == VAULT_STORE_ERR_SLOT);
    memset(out, 0xEE, 80);
    CHECK(vsess_get(&S, T, 2, out, 80, &len, &gen, &fl) == 0 && len == 56 && memcmp(out, buf, 56) == 0);
    memset(out, 0xEE, 80);
    CHECK(vsess_get(&S, T, 9, out, 80, &len, &gen, &fl) == VAULT_STORE_ERR_NOT_FOUND && is_zero(out, 80));
    return 1;
}
/* ---------- Batch 1 correction B: immediate lock on layout failure ---------- */
static unsigned g_clear;
static void clear_cb(void *ctx) { (void)ctx; g_clear++; }
static uint32_t b_crc(const uint8_t *d, uint32_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    while (n--) { c ^= *d++; for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u))); }
    return ~c;
}
static void b_wbe(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
enum { TR_DESC_ERASED, TR_DESC_ZERO, TR_DESC_CONFLICT, TR_META_MISMATCH, TR_META_INVALID,
       TR_META_CONFLICT, TR_UNSUPPORTED, TR_INCOMPLETE, TR_BINDING_REPLACED, TR_COUNT };
static const vm_layout_t TR_LAYOUT[TR_COUNT] = {
    VM_L_UNFORMATTED, VM_L_UNFORMATTED, VM_L_FMT_CONFLICT, VM_L_META_MISMATCH, VM_L_META_INVALID,
    VM_L_META_CONFLICT, VM_L_UNSUPPORTED, VM_L_FORMAT_INCOMPLETE, VM_L_PROVISIONED };
/* Damage the layout the way each trigger describes (simulation only). */
static int trigger(int which)
{
    vm_scan_t sc;
    if (vm_scan(&be, &sc) != 0 || sc.state != VM_L_PROVISIONED) return 0;
    switch (which) {
    case TR_DESC_ERASED:
        memset(sim_rram_raw(VL_SB_A), 0xFF, 32); memset(sim_rram_raw(VL_SB_B), 0xFF, 32); break;
    case TR_DESC_ZERO:
        memset(sim_rram_raw(VL_SB_A), 0, 32); memset(sim_rram_raw(VL_SB_B), 0, 32); break;
    case TR_DESC_CONFLICT: {
        vm_desc_t d = sc.desc;
        d.format_id[0] ^= 1;                                   /* same seq, other content */
        if (vm_desc_write(&be, 1 - sc.desc_copy, &d) != 0) return 0;
        break; }
    case TR_META_MISMATCH: {
        vm_meta_t m = sc.meta;
        m.format_id[7] ^= 1;
        if (vm_meta_write(&be, 0, &m) != 0 || vm_meta_write(&be, 1, &m) != 0) return 0;
        break; }
    case TR_META_INVALID:
        memset(sim_rram_raw(VL_SB_A + 64), 0, 192); memset(sim_rram_raw(VL_SB_B + 64), 0, 192); break;
    case TR_META_CONFLICT: {
        vm_meta_t m = sc.meta;
        m.salt[0] ^= 1;                                        /* same seq, other content */
        if (vm_meta_write(&be, 1 - sc.meta_copy, &m) != 0) return 0;
        break; }
    case TR_UNSUPPORTED: {
        uint8_t *d = sim_rram_raw(sc.desc_copy ? VL_SB_B : VL_SB_A);
        d[4] = 2; b_wbe(d + 28, b_crc(d, 28));
        break; }
    case TR_INCOMPLETE: {
        vm_desc_t d = sc.desc;
        d.state = VM_DESC_IN_PROGRESS; d.seq = sc.max_seq + 1u; d.begin_seq = d.seq;
        d.format_id[2] ^= 0x55;
        if (vm_desc_write(&be, 1 - sc.desc_copy, &d) != 0) return 0;
        break; }
    case TR_BINDING_REPLACED: {                                /* healthy, but not the unlocked one */
        vm_meta_t m = sc.meta;
        m.bind_tag[5] ^= 1;
        if (vm_meta_write(&be, 0, &m) != 0 || vm_meta_write(&be, 1, &m) != 0) return 0;
        break; }
    default: return 0;
    }
    return vm_scan(&be, &sc) == 0 && sc.state == TR_LAYOUT[which];
}
/* Every key and session secret a lock or recovery transition must clear.
 * Unconditional: it does not depend on the state that was left. */
static int secrets_cleared(void)
{
    return !vault_keys_is_unlocked() &&
           S.pend_op == VSESS_OP_NONE && S.pend_code == 0 &&
           is_zero(S.pv_salt, 32) && is_zero(S.pv_vault_id, 16) &&
           is_zero(S.ul_bind_tag, 32) && is_zero(S.ul_format_id, 8) &&
           S.aux == VSESS_AUX_NONE && is_zero(S.aux_salt, sizeof(S.aux_salt)) &&
           is_zero(ST.payload, sizeof(ST.payload)) && is_zero(ST.record, sizeof(ST.record)) &&
           is_zero(ST.verify, sizeof(ST.verify));
}
/* Batch 3D Option A: the TX clear callback runs exactly once when leaving
 * UNLOCKED, and never for transitions from any other state. */
static int in_recovery_cleared(unsigned clears_before)        /* left UNLOCKED */
{
    return S.state == VSESS_RECOVERY_REQUIRED && secrets_cleared() && g_clear == clears_before + 1u;
}
static int in_recovery_cleared_no_tx(unsigned clears_before)  /* left another state */
{
    return S.state == VSESS_RECOVERY_REQUIRED && secrets_cleared() && g_clear == clears_before;
}
static int test_b_every_trigger_from_unlocked(void)
{
    uint8_t out[64];
    uint32_t code, gen, len, fl;
    for (int which = 0; which < TR_COUNT; which++) {
        for (int via = 0; via < 4; via++) {      /* which command detects it */
            unsigned c0;
            int rc = 0;
            CHECK(ready());
            g_clear = 0;
            CHECK(vsess_set_clear_cb(&S, clear_cb, NULL) == 0);
            CHECK(vsess_store(&S, T, 2, VID, 16, &gen) == 0);
            CHECK(vsess_wipe_request_slot(&S, T, 2, &code) == 0 && S.pend_op != VSESS_OP_NONE);
            memset(ST.payload, 0xAA, sizeof(ST.payload));   /* white-box: dirty workspace */
            if (!trigger(which)) { fprintf(stderr, "    trigger %d not produced\n", which); return 0; }
            c0 = g_clear;
            if (via == 0) rc = vsess_get(&S, T, 2, out, 64, &len, &gen, &fl);
            if (via == 1) rc = vsess_store(&S, T, 2, VID, 4, &gen);
            if (via == 2) { vsess_status_t x; rc = vsess_status(&S, T, &x); CHECK(rc == 0 && x.state == VSESS_RECOVERY_REQUIRED && x.layout == TR_LAYOUT[which]); rc = VSESS_ERR_RECOVERY; }
            if (via == 3) rc = vsess_confirm(&S, T, VSESS_CONFIRM_WIPE, code);
            if (via == 3) {
                /* confirm consumed the code first, then need_unlocked detected it */
                CHECK(rc == VSESS_ERR_RECOVERY);
            } else {
                CHECK(rc == VSESS_ERR_RECOVERY);
            }
            if (!in_recovery_cleared(c0)) { fprintf(stderr, "    trigger %d via %d not cleared\n", which, via); return 0; }
            if (via == 0) CHECK(is_zero(out, 64));
            /* the old confirmation can never be used */
            CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_WIPE, code) == VSESS_ERR_CONFIRM);
            /* no data command works and UNLOCK is refused while broken */
            CHECK(vsess_get(&S, T, 2, out, 64, &len, &gen, &fl) == VSESS_ERR_RECOVERY);
            if (which == TR_BINDING_REPLACED) {
                /* structurally healthy, so it settles to LOCKED, but the forged
                 * binding fails unlock with the generic error */
                CHECK(vsess_unlock(&S, T, MASTER) == VSESS_ERR_UNLOCK && !vault_keys_is_unlocked());
                CHECK(S.state == VSESS_LOCKED);
            } else {
                CHECK(vsess_unlock(&S, T, MASTER) == VSESS_ERR_RECOVERY && !vault_keys_is_unlocked());
                CHECK(S.state == VSESS_RECOVERY_REQUIRED);
            }
        }
    }
    return 1;
}
static int test_b_trigger_while_provisioning(void)
{
    vsess_status_t x;
    for (int via = 0; via < 2; via++) {
        unsigned c0;
        fresh(0);
        CHECK(do_format());
        g_clear = 0;
        CHECK(vsess_set_clear_cb(&S, clear_cb, NULL) == 0);
        CHECK(vsess_prov_begin(&S, T, VID, SALT) == 0 && !is_zero(S.pv_salt, 32));
        memset(sim_rram_raw(VL_SB_A + 64), 0, 192);              /* metadata invalid */
        memset(sim_rram_raw(VL_SB_B + 64), 0, 192);
        c0 = g_clear;
        if (via == 0) {
            CHECK(vsess_status(&S, T, &x) == 0 && x.state == VSESS_RECOVERY_REQUIRED && x.layout == VM_L_META_INVALID);
        } else {
            CHECK(vsess_prov_secret(&S, T, MASTER) == VSESS_ERR_RECOVERY);
        }
        /* PROVISIONING_PENDING produces no plaintext: secrets cleared, no TX clear */
        CHECK(in_recovery_cleared_no_tx(c0));
        CHECK(vsess_prov_secret(&S, T, MASTER) == VSESS_ERR_STATE);
    }
    return 1;
}
static int test_b_trigger_while_locked_and_at_start(void)
{
    vsess_status_t x;
    uint32_t code;
    CHECK(ready());
    CHECK(vsess_lock(&S, T) == 0 && S.state == VSESS_LOCKED);
    CHECK(trigger(TR_DESC_CONFLICT));
    CHECK(vsess_unlock(&S, T, MASTER) == VSESS_ERR_RECOVERY && S.state == VSESS_RECOVERY_REQUIRED);
    CHECK(vsess_prov_begin(&S, T, VID, SALT) == VSESS_ERR_RECOVERY);
    /* FORMAT REQUEST is the way out: it issues a code even though it entered recovery */
    CHECK(vsess_format_request(&S, T, &code) == 0 && S.state == VSESS_RECOVERY_REQUIRED);
    /* restart on a broken layout */
    g_clear = 0;
    CHECK(vsess_init(&S, &ST, &be, ent_fn, &g_ent, 0, T) == 0);
    CHECK(S.state == VSESS_RECOVERY_REQUIRED && !vault_keys_is_unlocked() && S.recovery_entries == 1);
    CHECK(vsess_status(&S, T, &x) == 0 && x.layout == VM_L_FMT_CONFLICT);
    return 1;
}
static int test_b_repeated_transitions(void)
{
    vsess_status_t x;
    uint32_t e0;
    CHECK(ready());
    g_clear = 0;
    CHECK(vsess_set_clear_cb(&S, clear_cb, NULL) == 0);
    CHECK(trigger(TR_META_CONFLICT));
    CHECK(vsess_status(&S, T, &x) == 0 && x.state == VSESS_RECOVERY_REQUIRED);
    CHECK(in_recovery_cleared(0));                   /* left UNLOCKED: exactly one TX clear */
    e0 = S.recovery_entries;
    for (int i = 0; i < 5; i++) {
        unsigned c0 = g_clear;
        memset(ST.payload, 0xAA, sizeof(ST.payload));   /* white-box: dirty workspace */
        CHECK(vsess_status(&S, T, &x) == 0 && x.state == VSESS_RECOVERY_REQUIRED);
        CHECK(in_recovery_cleared_no_tx(c0));        /* re-entry: secrets cleared, no TX clear */
        vsess_disconnect(&S);
        CHECK(S.state == VSESS_RECOVERY_REQUIRED && !vault_keys_is_unlocked() && g_clear == c0);
        CHECK(vsess_lock(&S, T) == 0 && S.state == VSESS_RECOVERY_REQUIRED && g_clear == c0);
    }
    CHECK(S.recovery_entries == e0 + 5);             /* recovery_entries behaviour preserved */
    CHECK(g_clear == 1u);
    CHECK(vsess_set_clear_cb(NULL, clear_cb, NULL) == VSESS_ERR_ARG);
    return 1;
}
static int test_b_recovery_and_reunlock(void)
{
    uint32_t code, gen;
    vsess_status_t x;
    CHECK(ready());
    CHECK(trigger(TR_DESC_CONFLICT));
    CHECK(vsess_status(&S, T, &x) == 0 && x.state == VSESS_RECOVERY_REQUIRED);
    CHECK(vsess_format_request(&S, T, &code) == 0);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, code) == 0);
    CHECK(pump());
    CHECK(stat_is(VSESS_LOCKED, VM_L_UNPROVISIONED));
    CHECK(do_prov() && vsess_unlock(&S, T, MASTER) == 0 && S.state == VSESS_UNLOCKED);
    CHECK(vsess_store(&S, T, 1, VID, 8, &gen) == 0 && gen == 1);
    /* an interrupted FORMAT (incomplete) is resumed, then re-unlock works */
    CHECK(trigger(TR_INCOMPLETE));
    CHECK(vsess_store(&S, T, 1, VID, 8, &gen) == VSESS_ERR_RECOVERY && !vault_keys_is_unlocked());
    CHECK(vsess_format_resume_request(&S, T, &code) == 0);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, code) == 0 && pump());
    CHECK(stat_is(VSESS_LOCKED, VM_L_UNPROVISIONED));
    CHECK(do_prov() && vsess_unlock(&S, T, MASTER) == 0);
    return 1;
}
static int test_b_transient_errors_do_not_lock(void)
{
    uint8_t out[64];
    uint32_t gen, len, fl;
    vsess_status_t x;
    unsigned c0;
    CHECK(ready());
    g_clear = 0;
    CHECK(vsess_set_clear_cb(&S, clear_cb, NULL) == 0);
    CHECK(vsess_store(&S, T, 2, VID, 16, &gen) == 0);
    c0 = g_clear;
    for (uint32_t k = 1; k <= 4; k++) {       /* each of the 4 layout-scan reads */
        sim_rram_fail_read_call(k, -3);
        CHECK(vsess_get(&S, T, 2, out, 64, &len, &gen, &fl) == VL_E_BACKEND);
        CHECK(S.state == VSESS_UNLOCKED && vault_keys_is_unlocked() && g_clear == c0);
        sim_rram_fail_read_call(k, -3);
        CHECK(vsess_status(&S, T, &x) == VL_E_BACKEND && S.state == VSESS_UNLOCKED);
    }
    /* a slot read error after the scan is also transient */
    sim_rram_fail_read_call(5, -3);
    CHECK(vsess_get(&S, T, 2, out, 64, &len, &gen, &fl) == VAULT_STORE_ERR_BACKEND);
    CHECK(S.state == VSESS_UNLOCKED && vault_keys_is_unlocked());
    CHECK(vsess_get(&S, T, 2, out, 64, &len, &gen, &fl) == 0 && len == 16);
    /* slot-level corruption is not a layout failure: RECOVER stays possible */
    memset(sim_rram_raw(vl_rec_cell_addr(2 * 2)), 0xFF, 4096);
    memset(sim_rram_raw(vl_rec_cell_addr(2 * 2 + 1)), 0xFF, 4096);
    CHECK(vsess_get(&S, T, 2, out, 64, &len, &gen, &fl) == VAULT_STORE_ERR_CORRUPT);
    CHECK(S.state == VSESS_UNLOCKED && vault_keys_is_unlocked() && g_clear == c0);
    /* damage to ONE descriptor copy is tolerated by design: no recovery */
    {
        vm_scan_t sc;
        CHECK(vm_scan(&be, &sc) == 0);
        memset(sim_rram_raw(sc.desc_copy ? VL_SB_A : VL_SB_B), 0xFF, 32);
        CHECK(vsess_verify_all(&S, T, &(vsess_verify_summary_t){0}) == 0 && S.state == VSESS_UNLOCKED);
    }
    /* transient error while LOCKED: unlock reports it and the state is unchanged */
    CHECK(vsess_lock(&S, T) == 0);
    sim_rram_fail_read_call(1, -3);
    CHECK(vsess_unlock(&S, T, MASTER) == VL_E_BACKEND && S.state == VSESS_LOCKED);
    CHECK(vsess_unlock(&S, T, MASTER) == 0);
    /* transient error at start: locked/unknown, healed by the next scan */
    vsess_lock(&S, T);
    sim_rram_fail_read_call(1, -3);
    CHECK(vsess_init(&S, &ST, &be, ent_fn, &g_ent, 0, T) == VL_E_BACKEND);
    CHECK(S.state == VSESS_RECOVERY_REQUIRED && S.recovery_entries == 0);
    CHECK(vsess_unlock(&S, T, MASTER) == 0 && S.state == VSESS_UNLOCKED);
    return 1;
}
/* ---------- Batch 3D Option A: TX clear only when leaving UNLOCKED ---------- */
static void dirty_workspace(void) { memset(ST.payload, 0xAA, sizeof(ST.payload)); }
static int test_a_tx_clear_state_matrix(void)
{
    uint32_t gen, code;
    vsess_status_t x;
    /* UNLOCKED -> LOCKED (LOCK): exactly one; repeated LOCK: no further clear */
    CHECK(ready());
    g_clear = 0;
    CHECK(vsess_set_clear_cb(&S, clear_cb, NULL) == 0);
    CHECK(vsess_store(&S, T, 2, VID, 16, &gen) == 0);
    CHECK(vsess_wipe_request_slot(&S, T, 2, &code) == 0 && S.pend_op != VSESS_OP_NONE);
    dirty_workspace();
    CHECK(vsess_lock(&S, T) == 0 && S.state == VSESS_LOCKED && secrets_cleared() && g_clear == 1u);
    for (int i = 0; i < 3; i++) {                                    /* LOCKED -> LOCKED */
        dirty_workspace();
        CHECK(vsess_lock(&S, T) == 0 && S.state == VSESS_LOCKED && secrets_cleared() && g_clear == 1u);
    }
    vsess_disconnect(&S);                                            /* LOCKED disconnect */
    CHECK(S.state == VSESS_LOCKED && secrets_cleared() && g_clear == 1u);
    /* UNLOCKED -> LOCKED (disconnect): exactly one */
    CHECK(vsess_unlock(&S, T, MASTER) == 0 && S.state == VSESS_UNLOCKED);
    dirty_workspace();
    vsess_disconnect(&S);
    CHECK(S.state == VSESS_LOCKED && secrets_cleared() && g_clear == 2u);
    vsess_disconnect(&S);
    CHECK(g_clear == 2u);
    /* UNLOCKED -> RECOVERY_REQUIRED: exactly one */
    CHECK(vsess_unlock(&S, T, MASTER) == 0);
    CHECK(trigger(TR_DESC_CONFLICT));
    dirty_workspace();
    CHECK(vsess_get(&S, T, 2, (uint8_t[64]){0}, 64, &gen, &gen, &gen) == VSESS_ERR_RECOVERY);
    CHECK(in_recovery_cleared(2u));
    /* RECOVERY_REQUIRED -> RECOVERY_REQUIRED: STATUS, LOCK, disconnect, UNLOCK, PROV BEGIN */
    for (int i = 0; i < 3; i++) {
        dirty_workspace();
        CHECK(vsess_status(&S, T, &x) == 0 && x.state == VSESS_RECOVERY_REQUIRED);
        CHECK(in_recovery_cleared_no_tx(3u));
    }
    CHECK(vsess_lock(&S, T) == 0 && S.state == VSESS_RECOVERY_REQUIRED && g_clear == 3u);
    vsess_disconnect(&S);
    CHECK(S.state == VSESS_RECOVERY_REQUIRED && g_clear == 3u);
    CHECK(vsess_unlock(&S, T, MASTER) == VSESS_ERR_RECOVERY && g_clear == 3u);
    CHECK(vsess_prov_begin(&S, T, VID, SALT) == VSESS_ERR_RECOVERY && g_clear == 3u);
    /* FORMAT from RECOVERY_REQUIRED (start_format re-enters recovery): no clear.
     * A fresh vault without stored data, so an unauthenticated FORMAT is allowed. */
    CHECK(ready());
    g_clear = 0;
    CHECK(vsess_set_clear_cb(&S, clear_cb, NULL) == 0);
    CHECK(vsess_lock(&S, T) == 0 && g_clear == 1u);
    CHECK(trigger(TR_DESC_CONFLICT));
    CHECK(vsess_format_request(&S, T, &code) == 0 && S.state == VSESS_RECOVERY_REQUIRED && g_clear == 1u);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_FORMAT, code) == 0 && g_clear == 1u);
    CHECK(pump() && stat_is(VSESS_LOCKED, VM_L_UNPROVISIONED) && g_clear == 1u);
    /* PROVISIONING_PENDING -> LOCKED: LOCK, disconnect, cancel, completion: no clear */
    CHECK(vsess_prov_begin(&S, T, VID, SALT) == 0 && S.state == VSESS_PROVISIONING_PENDING);
    dirty_workspace();
    CHECK(vsess_lock(&S, T) == 0 && S.state == VSESS_LOCKED && secrets_cleared() && g_clear == 1u);
    CHECK(vsess_prov_begin(&S, T, VID, SALT) == 0);
    vsess_disconnect(&S);
    CHECK(S.state == VSESS_LOCKED && secrets_cleared() && g_clear == 1u);
    CHECK(vsess_prov_begin(&S, T, VID, SALT) == 0 && vsess_prov_cancel(&S, T) == 0 && g_clear == 1u);
    CHECK(vsess_prov_begin(&S, T, VID, SALT) == 0 && vsess_prov_secret(&S, T, MASTER) == 0);
    CHECK(S.state == VSESS_LOCKED && !vault_keys_is_unlocked() && g_clear == 1u);
    /* WIPE VAULT confirmed while UNLOCKED leaves UNLOCKED: exactly one */
    CHECK(vsess_unlock(&S, T, MASTER) == 0);
    CHECK(vsess_wipe_request_vault(&S, T, &code) == 0);
    CHECK(vsess_confirm(&S, T, VSESS_CONFIRM_WIPE, code) == 0);
    CHECK(S.formatting && in_recovery_cleared(1u));
    CHECK(pump() && g_clear == 2u);                                  /* FORMAT completion: none */
    return 1;
}
static int test_a_idle_lock_and_locked_flows(void)
{
    uint32_t gen;
    /* idle timeout (reliable clock): UNLOCKED -> LOCKED exactly one;
     * PROVISIONING_PENDING -> LOCKED none */
    fresh(1);
    CHECK(do_format());
    g_clear = 0;
    CHECK(vsess_set_clear_cb(&S, clear_cb, NULL) == 0);
    CHECK(vsess_prov_begin(&S, T, VID, SALT) == 0);
    T += VSESS_IDLE_TIMEOUT_MS + 1u;
    vsess_tick(&S, T);
    CHECK(S.state == VSESS_LOCKED && secrets_cleared() && g_clear == 0u);
    CHECK(do_prov() && vsess_unlock(&S, T, MASTER) == 0 && S.state == VSESS_UNLOCKED);
    CHECK(vsess_store(&S, T, 2, VID, 16, &gen) == 0);
    dirty_workspace();
    T += VSESS_IDLE_TIMEOUT_MS + 1u;
    vsess_tick(&S, T);
    CHECK(S.state == VSESS_LOCKED && secrets_cleared() && g_clear == 1u);
    vsess_tick(&S, T + VSESS_IDLE_TIMEOUT_MS + 1u);
    CHECK(g_clear == 1u);
    /* a flow started while LOCKED (FORMAT AUTH) is still cleared by LOCK, with no TX clear */
    CHECK(vsess_fa_begin(&S, T, SALT) == 0 && S.aux != VSESS_AUX_NONE);
    CHECK(vsess_lock(&S, T) == 0 && secrets_cleared() && g_clear == 1u);
    CHECK(vsess_fa_begin(&S, T, SALT) == 0 && S.aux != VSESS_AUX_NONE);
    vsess_disconnect(&S);
    CHECK(S.state == VSESS_LOCKED && secrets_cleared() && g_clear == 1u);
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
#define T_(name, fn) do { n++; p += runt(name, fn); } while (0)
    printf("HOST SIMULATION tests (not hardware validation)\n");
    T_("startup states", test_startup_states);
    T_("FORMAT request/confirm rules", test_format_flow_and_confirmation);
    T_("FORMAT busy state and completion", test_format_busy_and_completion);
    T_("FORMAT pause on disconnect/LOCK and resume", test_format_pause_and_resume);
    T_("FORMAT failure and entropy failure", test_format_failure_leaves_recovery);
    T_("provisioning lifecycle", test_provisioning);
    T_("provisioning failure and power cut", test_provisioning_failures_and_power_cut);
    T_("unlock, lock, disconnect", test_unlock_and_binding);
    T_("metadata binding tamper refused", test_binding_tamper_cases);
    T_("idle timeout", test_idle_timeout);
    T_("wipe slot and recover", test_wipe_and_recover);
    T_("wipe vault", test_wipe_vault);
    T_("list and verify", test_list_and_verify);
    T_("store limits and output clearing", test_store_limits_and_clearing);
    T_("B every recovery trigger from UNLOCKED (4 detection paths)", test_b_every_trigger_from_unlocked);
    T_("B trigger while provisioning", test_b_trigger_while_provisioning);
    T_("B trigger while locked and at start", test_b_trigger_while_locked_and_at_start);
    T_("B repeated transitions", test_b_repeated_transitions);
    T_("B recovery and re-unlock", test_b_recovery_and_reunlock);
    T_("B transient errors do not lock", test_b_transient_errors_do_not_lock);
    T_("A TX clear only when leaving UNLOCKED (state matrix)", test_a_tx_clear_state_matrix);
    T_("A idle lock and LOCKED flows: secrets cleared, TX clear only from UNLOCKED", test_a_idle_lock_and_locked_flows);
    printf("%d/%d tests passed\n", p, n);
    vault_keys_lock();
    return p == n ? 0 : 1;
}
