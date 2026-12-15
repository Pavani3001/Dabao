/* HOST SIMULATION of RRAM. See sim_rram.h. No physical RRAM access. */
#include "sim_rram.h"
#include <string.h>

#define WINDOW (SIM_RRAM_CEILING - SIM_RRAM_BASE)
#define PAGE 32u
#define RETRIES 2u

static uint8_t mem[WINDOW];

static uint32_t wcalls, rcalls, applied;
static uint32_t lowest_w, highest_w, lowest_r, highest_r;
static uint32_t fail_w_call; static int fail_w_code;
static uint32_t fail_r_call; static int fail_r_code;
static uint32_t verify_call, verify_attempts;
static uint32_t silent_call; static uint8_t silent_mask;
static int cut_armed, powered_off;
static uint32_t cut_pages_left, cut_torn;

void sim_rram_reset(void)
{
    memset(mem, 0xFF, sizeof(mem));
    wcalls = rcalls = applied = 0;
    lowest_w = lowest_r = 0xFFFFFFFFu;
    highest_w = highest_r = 0;
    fail_w_call = fail_r_call = verify_call = silent_call = 0;
    fail_w_code = fail_r_code = 0;
    verify_attempts = 0;
    silent_mask = 0;
    cut_armed = powered_off = 0;
    cut_pages_left = cut_torn = 0;
}

void sim_rram_fail_write_call(uint32_t n, int code) { fail_w_call = wcalls + n; fail_w_code = code; }
void sim_rram_fail_read_call(uint32_t n, int code) { fail_r_call = rcalls + n; fail_r_code = code; }
void sim_rram_verify_fail_call(uint32_t n, uint32_t attempts) { verify_call = wcalls + n; verify_attempts = attempts; }
void sim_rram_silent_corrupt_call(uint32_t n, uint8_t mask) { silent_call = wcalls + n; silent_mask = mask; }
void sim_rram_power_cut_after(uint32_t pages_ok, uint32_t torn)
{
    cut_armed = 1;
    cut_pages_left = pages_ok;
    cut_torn = torn;
}
void sim_rram_power_restore(void) { powered_off = 0; cut_armed = 0; }

uint32_t sim_rram_write_calls(void) { return wcalls; }
uint32_t sim_rram_applied_pages(void) { return applied; }
uint32_t sim_rram_read_calls(void) { return rcalls; }
uint32_t sim_rram_lowest_write(void) { return lowest_w; }
uint32_t sim_rram_highest_write_end(void) { return highest_w; }
uint32_t sim_rram_lowest_read(void) { return lowest_r; }
uint32_t sim_rram_highest_read_end(void) { return highest_r; }

uint8_t *sim_rram_raw(uint32_t addr)
{
    if (addr < SIM_RRAM_BASE || addr >= SIM_RRAM_CEILING) return NULL;
    return mem + (addr - SIM_RRAM_BASE);
}

/* Bounds written so no sum can wrap, like rram.c. */
static int in_window(uint32_t addr, uint32_t len)
{
    if (len == 0) return 0;
    if (addr < SIM_RRAM_BASE || addr >= SIM_RRAM_CEILING) return 0;
    return len <= SIM_RRAM_CEILING - addr;
}

int sim_rram_read(uint32_t addr, uint8_t *buf, uint32_t len)
{
    rcalls++;
    if (powered_off) return SIM_RRAM_ERR_POWER;
    if (fail_r_call == rcalls) { fail_r_call = 0; return fail_r_code; }
    if (buf == NULL || !in_window(addr, len)) return SIM_RRAM_ERR_RANGE;
    memcpy(buf, mem + (addr - SIM_RRAM_BASE), len);
    if (addr < lowest_r) lowest_r = addr;
    if (addr + len > highest_r) highest_r = addr + len;
    return SIM_RRAM_OK;
}

int sim_rram_write_page(uint32_t page_addr, const uint8_t *data)
{
    uint8_t *dst;
    wcalls++;
    if (powered_off) return SIM_RRAM_ERR_POWER;
    if (data == NULL || (page_addr & (PAGE - 1u)) != 0 || !in_window(page_addr, PAGE)) {
        return SIM_RRAM_ERR_RANGE;
    }
    if (fail_w_call == wcalls) { fail_w_call = 0; return fail_w_code; }
    dst = mem + (page_addr - SIM_RRAM_BASE);
    if (cut_armed) {
        if (cut_pages_left == 0) {
            memcpy(dst, data, cut_torn > PAGE ? PAGE : cut_torn);  /* torn page */
            powered_off = 1;
            cut_armed = 0;
            return SIM_RRAM_ERR_POWER;
        }
        cut_pages_left--;
    }
    if (page_addr < lowest_w) lowest_w = page_addr;
    if (page_addr + PAGE > highest_w) highest_w = page_addr + PAGE;

    /* Driver behaviour: write, read back, retry once. */
    for (uint32_t attempt = 0; attempt < RETRIES; attempt++) {
        memcpy(dst, data, PAGE);
        if (verify_call == wcalls && attempt < verify_attempts) {
            dst[0] ^= 0x01;                  /* readback will not match */
        }
        if (memcmp(dst, data, PAGE) == 0) {
            applied++;
            if (silent_call == wcalls) {     /* undetected by the "driver" */
                dst[0] ^= silent_mask;
                silent_call = 0;
            }
            return SIM_RRAM_OK;
        }
    }
    return SIM_RRAM_ERR_VERIFY;              /* bad data stays in the page */
}

static int be_read(void *ctx, uint32_t a, uint8_t *b, uint32_t l) { (void)ctx; return sim_rram_read(a, b, l); }
static int be_write(void *ctx, uint32_t a, const uint8_t *d) { (void)ctx; return sim_rram_write_page(a, d); }

void sim_rram_make_backend(vault_store_backend_t *be)
{
    be->ctx = NULL;
    be->read = be_read;
    be->write_page = be_write;
}
