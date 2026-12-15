/*
 * Register-level SIMULATION of the AES engine for HOST tests (not hardware).
 * It models only what the driver observes: a trigger write to AES_AR, polls
 * of AES_FR, and the done flag. After the driver triggers, the simulated
 * engine shows "done" on poll number N of AES_FR, N taken from a plan
 * (0 = never). It cannot say anything about the real SCE.
 */
#ifndef AES_HOST_SIM_H
#define AES_HOST_SIM_H
#include <stdint.h>

#define SIM_AES_POLL_TIMEOUT 1000000u   /* must equal AES_POLL_TIMEOUT in aes.c */
#define SIM_STALE_WORD 0xDEADBEEFu

void sim_reset(void);                                 /* registers 0, stale OUT_BUF */
void sim_plan(const uint32_t *done_at_poll, uint32_t n); /* per upcoming trigger; later ones use 1 */
void sim_abandon(void);                               /* drop an unfinished (timed out) operation */
uint32_t sim_polls_last(void);                        /* AES_FR accesses since the last trigger */
uint32_t sim_triggers(void);
void sim_fill_stale_out(void);
uint32_t sim_expected_word(uint32_t func, uint32_t opt1, uint32_t in_word);
uint64_t sim_digest(void);                            /* hash of every register and buffer */
#endif
