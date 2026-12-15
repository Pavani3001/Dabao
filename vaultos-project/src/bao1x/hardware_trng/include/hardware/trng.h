/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * Hardware True Random Number Generator API.
 */

#ifndef _HARDWARE_TRNG_H
#define _HARDWARE_TRNG_H

#include "bao/platform.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes of trng_generate(). 0 is success; any other value means buf
 * does not hold usable random data. */
#define TRNG_ERR_ARG         (-1)   /* word_count is 0 or above 256 */
#define TRNG_ERR_TIMEOUT     (-2)   /* the FIFO did not fill in time */
#define TRNG_ERR_NOT_INIT    (-3)   /* trng_init() has not been called */
#define TRNG_ERR_DEGENERATE  (-4)   /* output looks like a stuck read path */

/*
 * Initialize the TRNG subsystem. Must be called once before trng_generate()
 * or trng_random(); until then they fail with TRNG_ERR_NOT_INIT. It only sets
 * the FIFO-5 enable bit, has no failure path, and may safely be called again.
 */
void trng_init(void);

/*
 * Generate word_count (1..256) random 32-bit words into buf.
 * Returns 0 on success, otherwise a TRNG_ERR_* code. Always check it.
 * buf is written only once all words are available. It is untouched after
 * TRNG_ERR_ARG, TRNG_ERR_NOT_INIT and TRNG_ERR_TIMEOUT, and zeroed after
 * TRNG_ERR_DEGENERATE. After a failure a later call may be tried; the driver
 * has no other recovery step.
 *
 * HEALTH TEST: the hardware health test is NOT enabled (the SDK does not
 * document how). TRNG_ERR_DEGENERATE is only a gross screen for a stuck
 * output (identical words in a request of 2 or more words, or a single
 * all-zero or all-ones word). It is not an entropy test and passing it proves
 * nothing about randomness quality.
 */
int trng_generate(uint32_t *buf, uint32_t word_count);

/*
 * Convenience: one random 32-bit value. Returns 0 if generation failed, which
 * cannot be told from a real 0: use trng_generate() wherever failure matters.
 */
uint32_t trng_random(void);

#ifdef __cplusplus
}
#endif

#endif
