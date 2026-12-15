/*
 * HOST TEST ONLY: strong overrides of the TinyUSB CDC weak callbacks, kept in
 * their own translation unit (the weak defaults live in cdc_device.c, which
 * the test includes). They forward to hooks the test installs, exactly like
 * main.c forwards them to the VaultOS transport.
 */
#include <stdbool.h>
#include <stdint.h>
#include "cb_hooks.h"

void (*g_hook_tx_complete)(uint32_t fifo_count_at_call);
void (*g_hook_line_state)(int dtr);
uint32_t (*g_hook_tx_fifo_count)(void);

void tud_cdc_tx_complete_cb(uint8_t itf)
{
    (void)itf;
    if (g_hook_tx_complete != 0) {
        g_hook_tx_complete(g_hook_tx_fifo_count != 0 ? g_hook_tx_fifo_count() : 0u);
    }
}

void tud_cdc_line_state_cb(uint8_t itf, bool dtr, bool rts)
{
    (void)itf;
    (void)rts;
    if (g_hook_line_state != 0) {
        g_hook_line_state(dtr ? 1 : 0);
    }
}
