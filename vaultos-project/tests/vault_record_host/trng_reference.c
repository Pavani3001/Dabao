/*
 * Test-only TRNG stand-in. NOT random: a counter-mixed sequence that never
 * repeats within a test run, plus hooks to inject failures and fixed words.
 * It does not exercise the hardware TRNG.
 */
#include "hardware/trng.h"
#include "trng_reference.h"

static uint32_t seq;
static int fail_code;
static int fail_pending;
static uint32_t calls;
static int fixed_valid;
static uint32_t fixed[3];

void trng_host_reset(void)
{
    seq = 0x1badb002u;
    fail_code = 0;
    fail_pending = 0;
    calls = 0;
    fixed_valid = 0;
}
void trng_host_fail_next(int code) { fail_code = code; fail_pending = 1; }
void trng_host_set_fixed(const uint32_t w[3])
{
    for (int i = 0; i < 3; i++) fixed[i] = w[i];
    fixed_valid = 1;
}
uint32_t trng_host_calls(void) { return calls; }

void trng_init(void) {}
uint32_t trng_random(void) { return 0; }

int trng_generate(uint32_t *buf, uint32_t word_count)
{
    calls++;
    if (fail_pending) {
        fail_pending = 0;
        for (uint32_t i = 0; i < word_count; i++) buf[i] = 0xA5A5A5A5u; /* junk */
        return fail_code;
    }
    for (uint32_t i = 0; i < word_count; i++) {
        if (fixed_valid && i < 3) {
            buf[i] = fixed[i];
        } else {
            seq = seq * 1664525u + 1013904223u;
            buf[i] = seq ^ (seq >> 15);
        }
    }
    fixed_valid = 0;
    return 0;
}
