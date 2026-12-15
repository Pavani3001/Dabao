/* Register-level SIMULATION of the AES engine for HOST tests. See aes_sim.h. */
#include "aes_sim.h"
#include <string.h>

volatile uint32_t sim_crfunc, sim_ar, sim_srmfsm, sim_fr, sim_opt1, sim_opt2, sim_opt3;
volatile uint32_t sim_scemode, sim_subclken;
volatile uint32_t sim_key_buf[64], sim_in_buf[64], sim_out_buf[64];

static uint32_t plan[16], plan_n, plan_pos;
static int armed, engine_done;
static uint32_t cur_threshold, cur_func, polls, triggers;

void sim_fill_stale_out(void)
{
    for (int i = 0; i < 64; i++) sim_out_buf[i] = SIM_STALE_WORD;
}

void sim_reset(void)
{
    sim_crfunc = sim_ar = sim_srmfsm = sim_fr = sim_opt1 = sim_opt2 = sim_opt3 = 0;
    sim_scemode = sim_subclken = 0;
    memset((void *)sim_key_buf, 0, sizeof(sim_key_buf));
    memset((void *)sim_in_buf, 0, sizeof(sim_in_buf));
    sim_fill_stale_out();
    plan_n = plan_pos = 0;
    armed = engine_done = 0;
    cur_threshold = cur_func = polls = triggers = 0;
}

void sim_plan(const uint32_t *p, uint32_t n)
{
    for (uint32_t i = 0; i < n && i < 16; i++) plan[i] = p[i];
    plan_n = n > 16 ? 16 : n;
    plan_pos = 0;
}

void sim_abandon(void) { armed = 0; }
uint32_t sim_polls_last(void) { return polls; }
uint32_t sim_triggers(void) { return triggers; }

uint32_t sim_expected_word(uint32_t func, uint32_t opt1, uint32_t in_word)
{
    return in_word ^ 0xA5A5A5A5u ^ (func << 24) ^ opt1;
}

static void complete(void)
{
    engine_done = 1;
    if (cur_func == 0x01 || cur_func == 0x02) {
        uint32_t words = (sim_opt2 + 1u) * 4u;
        for (uint32_t i = 0; i < words && i < 64; i++)
            sim_out_buf[i] = sim_expected_word(cur_func, sim_opt1, sim_in_buf[i]);
        sim_key_buf[3] += sim_opt2 + 1u;      /* chaining value written back */
    }
}

volatile uint32_t *sim_fr_lv(void)
{
    if (sim_ar == 0x5Au) {                    /* the driver just triggered */
        sim_ar = 0;
        engine_done = 0;                      /* a new run clears the done flag */
        armed = 1;
        polls = 0;
        triggers++;
        cur_func = sim_crfunc;
        cur_threshold = (plan_pos < plan_n) ? plan[plan_pos++] : 1u;
    }
    if (armed) {
        polls++;
        if (cur_threshold != 0 && polls >= cur_threshold) {
            complete();
            armed = 0;
        }
    }
    /* The flag the driver sees is the engine's true state. Writes by the driver
     * (clear, acknowledge) are not kept: the real flag is write-1-to-clear, so
     * only the engine decides when it reads as done. */
    sim_fr = engine_done ? 1u : 0u;
    return &sim_fr;
}

uint64_t sim_digest(void)
{
    uint64_t h = 1469598103934665603ull;
    const volatile uint32_t *regs[] = {&sim_crfunc, &sim_ar, &sim_srmfsm, &sim_fr, &sim_opt1,
                                       &sim_opt2, &sim_opt3, &sim_scemode, &sim_subclken};
    for (size_t i = 0; i < sizeof(regs) / sizeof(regs[0]); i++) { h ^= *regs[i]; h *= 1099511628211ull; }
    for (int i = 0; i < 64; i++) { h ^= sim_key_buf[i]; h *= 1099511628211ull; }
    for (int i = 0; i < 64; i++) { h ^= sim_in_buf[i]; h *= 1099511628211ull; }
    for (int i = 0; i < 64; i++) { h ^= sim_out_buf[i]; h *= 1099511628211ull; }
    return h;
}
