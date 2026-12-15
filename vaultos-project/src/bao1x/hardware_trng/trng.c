/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * TRNG driver for the Baochip-1x SCE (Secure Crypto Engine).
 */

#include "hardware/trng.h"
#include "bao/stdlib.h"
#include "hardware/regs/addressmap.h"
#include "hardware/regs/sce.h"
#include "sevs_runtime.h"

/** @brief Maximum word count per TRNG request. */
#define TRNG_MAX_WORDS 256

/** @brief TRNG generation timeout in milliseconds. */
#define TRNG_TIMEOUT_MS 1000

/* Set by trng_init(). trng_generate() refuses to run until it is set, so a
 * missing trng_init() is reported instead of silently relying on whatever
 * state the FIFO-5 enable bit happened to be in after boot. */
static uint8_t s_trng_ready = 0;

/** @brief Initialize the TRNG subsystem.
 *  Required once before trng_generate() or trng_random(). The only hardware
 *  effect is setting the FIFO-5 enable bit, so there is no failure path and
 *  calling it again is harmless. It does not start the generator.
 *  @req REQ-DABAO-TRNG-0001 */
void trng_init(void)
{
    SEVS_ASSERT(TRNG_MAX_WORDS > 0);
    SEVS_INVARIANT(TRNG_TIMEOUT_MS > 0);
    FIFO5_ENABLE();
    memory_fence();
    s_trng_ready = 1;
}

/* Gross failure screen applied to a finished request. It is NOT a health
 * test and says nothing about entropy quality. A working source returns
 * identical words across a request of two or more words with probability
 * 2^-32 per extra word, and a single word of all zeros or all ones with
 * probability 2^-31, so such output points to a dead or stuck read path
 * (for example a bus that returns a constant) rather than to chance.
 * Returns 1 if the words pass. */
static int trng_words_plausible(const uint32_t *w, uint32_t n)
{
    if (n >= 2) {
        for (uint32_t i = 1; i < n; i++) {
            if (w[i] != w[0]) {
                return 1;
            }
        }
        return 0;
    }
    return w[0] != 0x00000000u && w[0] != 0xFFFFFFFFu;
}

/** @brief Generate random words from the hardware TRNG.
 *  @param[out] buf        Output buffer for random words.
 *  @param[in]  word_count Number of 32-bit words to generate (1-256).
 *  @return 0 on success, TRNG_ERR_ARG (-1) on invalid count,
 *          TRNG_ERR_TIMEOUT (-2) if the FIFO did not fill, TRNG_ERR_NOT_INIT
 *          (-3) if trng_init() was never called, TRNG_ERR_DEGENERATE (-4)
 *          if the words look like a stuck read path.
 *  buf is written only after the FIFO held every requested word. It is left
 *  untouched on TRNG_ERR_ARG, TRNG_ERR_NOT_INIT and TRNG_ERR_TIMEOUT, and
 *  zeroed on TRNG_ERR_DEGENERATE. Every error after the generator was
 *  started also stops it. Callers must check the return value.
 *  @req REQ-DABAO-TRNG-0002 */
int trng_generate(uint32_t *buf, uint32_t word_count)
{
    SEVS_REQUIRE_NOT_NULL(buf);
    SEVS_ASSERT(word_count > 0);
    SEVS_ASSERT(word_count <= TRNG_MAX_WORDS);

    if (word_count == 0 || word_count > TRNG_MAX_WORDS) {
        return TRNG_ERR_ARG;
    }
    if (!s_trng_ready) {
        return TRNG_ERR_NOT_INIT;       /* before any hardware access */
    }

    FIFO5_CLEAR();
    memory_fence();

    /* Configure TRNG */
    TRNG_CRSRC    = 0xFFFF;       /* all ring oscillator sources */
    TRNG_CRANA    = 0xFFFF;
    TRNG_OPT      = 0x10040;     /* RNG B output, generate 1024 bytes */
    /* gen on, postproc opt 2, health test off.
     * The health test stays off: the SDK documents neither the bit layout of
     * TRNG_POSTPROC, nor the meaning of the status and flag registers
     * (TRNG_SR, TRNG_FR, declared in sce.h but never read here), nor what the
     * hardware does when a health test fails. Enabling it would mean guessing
     * register bits and failure semantics. Until that is documented or
     * measured on silicon, no hardware health monitoring is in effect. */
    TRNG_POSTPROC = 0xF821;
    TRNG_CHAIN0   = 0xFFFFFFFE;
    TRNG_CHAIN1   = 0xFFFFFFFC;
    memory_fence();

    /* Start */
    TRNG_AR = 0x5A;
    memory_fence();

    /* Wait for enough words with timeout */
    uint64_t t0 = millis();
    for (int s_poll = 0; s_poll < 10000000 && FIFO5_COUNT() < word_count; s_poll++) {
        if (millis() - t0 > TRNG_TIMEOUT_MS) {
            TRNG_AR = 0xA5;
            return TRNG_ERR_TIMEOUT;
        }
    }

    /* The loop can also end on its iteration cap with the FIFO still short:
     * never read the buffer then. The generator is stopped here too. */
    if (FIFO5_COUNT() < word_count) {
        TRNG_AR = 0xA5;
        return TRNG_ERR_TIMEOUT;
    }

    /* Read from buffer B */
    for (uint32_t i = 0; i < word_count; i++) {
        buf[i] = RNG_BUF_B[i];
    }

    /* Stop and reset for next call */
    TRNG_AR = 0xA5;
    FIFO5_DISABLE();
    memory_fence();
    FIFO5_ENABLE();

    if (!trng_words_plausible(buf, word_count)) {
        volatile uint32_t *w = buf;
        for (uint32_t i = 0; i < word_count; i++) {
            w[i] = 0;
        }
        return TRNG_ERR_DEGENERATE;
    }

    return 0;
}

/** @brief Generate a single random 32-bit word.
 *  @return Random value from hardware TRNG, or 0 if the generation failed
 *          (the failure cannot be told apart from a genuine 0). Do not use it
 *          where a failure matters: call trng_generate() and check its result.
 *  @req REQ-DABAO-TRNG-0003 */
uint32_t trng_random(void)
{
    uint32_t val = 0;
    SEVS_INVARIANT(TRNG_MAX_WORDS >= 1);
    trng_generate(&val, 1);
    return val;
}
