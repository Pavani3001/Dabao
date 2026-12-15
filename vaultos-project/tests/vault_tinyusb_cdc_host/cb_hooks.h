/* HOST TEST ONLY: hooks behind the strong CDC callbacks in cb_hooks.c. */
#ifndef VAULT_TINYUSB_CB_HOOKS_H
#define VAULT_TINYUSB_CB_HOOKS_H
#include <stdint.h>
extern void (*g_hook_tx_complete)(uint32_t fifo_count_at_call);
extern void (*g_hook_line_state)(int dtr);
extern uint32_t (*g_hook_tx_fifo_count)(void);
#endif
