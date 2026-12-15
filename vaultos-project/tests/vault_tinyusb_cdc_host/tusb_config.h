/*
 * HOST TEST ONLY: TinyUSB configuration for tests/vault_tinyusb_cdc_host.
 * Mirrors examples/vaultos_usb/tusb_config.h for everything the CDC class
 * driver and the FIFO use (high speed, 512-byte FIFOs and endpoint buffers,
 * no RTOS). CFG_TUD_CDC_SCRUB and CFG_TUD_CDC_SCRUB_EPIN come from the
 * compiler command line so that both the VaultOS setting (1/1) and the
 * upstream default (0/0) are built and run.
 */
#ifndef _TUSB_CONFIG_H_
#define _TUSB_CONFIG_H_
#define CFG_TUSB_MCU             OPT_MCU_NONE
#define CFG_TUSB_OS              OPT_OS_NONE
#define CFG_TUSB_DEBUG           0
#define CFG_TUD_ENABLED          1
#define CFG_TUH_ENABLED          0
#define CFG_TUD_MAX_SPEED        OPT_MODE_HIGH_SPEED
#define CFG_TUD_ENDPOINT0_SIZE   64
#define CFG_TUSB_MEM_SECTION
#define CFG_TUSB_MEM_ALIGN       __attribute__((aligned(4)))
#define CFG_TUD_CDC              1
#define CFG_TUD_MSC              0
#define CFG_TUD_HID              0
#define CFG_TUD_MIDI             0
#define CFG_TUD_VENDOR           0
#define CFG_TUD_CDC_RX_BUFSIZE   512
#define CFG_TUD_CDC_TX_BUFSIZE   512
#define CFG_TUD_CDC_EP_BUFSIZE   512
#define TUP_DCD_ENDPOINT_MAX     8      /* OPT_MCU_NONE has no default */
#ifndef CFG_TUD_CDC_SCRUB
#error "build with -DCFG_TUD_CDC_SCRUB=0 or 1"
#endif
#ifndef CFG_TUD_CDC_SCRUB_EPIN
#error "build with -DCFG_TUD_CDC_SCRUB_EPIN=0 or 1"
#endif
#endif
