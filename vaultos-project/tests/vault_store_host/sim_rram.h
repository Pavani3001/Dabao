/*
 * HOST SIMULATION of the Baochip RRAM write path. Not hardware, not the SDK
 * driver. It never includes hardware/rram.h and defines only sim_rram_*
 * symbols, so no physical rram_* function can be linked or called.
 *
 * It models what rram.c documents: 32-byte page writes, 0xFF erased state,
 * writable window [0x60060000, 0x603DA000), one readback-verified attempt
 * plus one retry (RRAM_WRITE_RETRIES == 2). Power-loss behaviour is NOT
 * known for real hardware; the interruption modes below are test scenarios,
 * not a model of the silicon.
 */
#ifndef VAULT_STORE_HOST_SIM_RRAM_H
#define VAULT_STORE_HOST_SIM_RRAM_H
#include <stdint.h>
#include "vault_store.h"

#define SIM_RRAM_BASE      0x60060000UL   /* RRAM_WRITE_BASE */
#define SIM_RRAM_CEILING   0x603DA000UL   /* RRAM_USER_TOP: first forbidden byte */

#define SIM_RRAM_OK         0
#define SIM_RRAM_ERR_RANGE  (-1)   /* out of range, unaligned, NULL */
#define SIM_RRAM_ERR_VERIFY (-2)   /* read-back failed after retries (as rram.c) */
#define SIM_RRAM_ERR_IO     (-3)   /* injected backend failure */
#define SIM_RRAM_ERR_POWER  (-4)   /* simulated power loss; dead until restored */

void sim_rram_reset(void);   /* all 0xFF, counters and injections cleared */
int  sim_rram_read(uint32_t addr, uint8_t *buf, uint32_t len);
int  sim_rram_write_page(uint32_t page_addr, const uint8_t *data32);

/* Injection. call_no is 1-based, counted from the moment of the call. */
void sim_rram_fail_write_call(uint32_t call_no, int code);        /* not applied */
void sim_rram_fail_read_call(uint32_t call_no, int code);
void sim_rram_verify_fail_call(uint32_t call_no, uint32_t attempts); /* attempts>=2 => -2 */
void sim_rram_silent_corrupt_call(uint32_t call_no, uint8_t xor_mask); /* returns 0, stores wrong byte 0 */
/* After `pages_ok` more successful page writes, the next write applies only
 * its first `torn_bytes` bytes and fails with ERR_POWER; everything fails
 * with ERR_POWER until sim_rram_power_restore(). */
void sim_rram_power_cut_after(uint32_t pages_ok, uint32_t torn_bytes);
void sim_rram_power_restore(void);

/* Statistics and raw inspection (bypass range rules; window only). */
uint32_t sim_rram_write_calls(void);
uint32_t sim_rram_applied_pages(void);
uint32_t sim_rram_read_calls(void);
uint32_t sim_rram_lowest_write(void);   /* 0xFFFFFFFF if none */
uint32_t sim_rram_highest_write_end(void); /* 0 if none */
uint32_t sim_rram_lowest_read(void);
uint32_t sim_rram_highest_read_end(void);
uint8_t *sim_rram_raw(uint32_t addr);   /* NULL outside the window */

void sim_rram_make_backend(vault_store_backend_t *backend);
#endif
