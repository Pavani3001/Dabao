/*
 * main.c - USB serial port (CDC) demo
 *
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * The Dabao's USB port becomes a serial port on the PC that speaks the
 * VOSP/2 command protocol (vault_proto2.h) through vault_cdc_transport.c.
 * Batch 3B: the VaultOS session, storage and recovery modules are wired in
 * through vault_app.c, with the bounded RRAM adapter as the storage backend.
 * Received bytes are fed to the parser and only its replies are sent back;
 * nothing is echoed. The UART console reports what the USB side is doing and
 * never prints command text or any secret.
 *
 * Build options:
 *   -DVAULTOS_PROTOCOL_VOSP1   the Milestone 4D VOSP/1 demo protocol instead
 *                              (backend disabled, NOT_IMPLEMENTED); VOSP/1 and
 *                              VOSP/2 cannot share one stream (same command
 *                              names, different grammar)
 *   -DVAULTOS_TIME_RELIABLE=1  declare millis() a reliable monotonic clock,
 *                              enabling the 5-minute idle lock and the
 *                              authentication back-off. Default 0: the tick
 *                              timer's rate has not been verified on hardware.
 *
 * Storage behaviour on real RRAM is NOT validated. The RRAM erased state is
 * not characterised, so first-install FORMAT and PROV are refused (311) by
 * the approved data-presence rules; startup only reads the VaultOS area.
 *
 * USB runs on TinyUSB with the Corigine UDC driver written by the
 * MicroPython contributors (third_party/tinyusb). The controller is
 * polled from the main loop, so no interrupt is used.
 *
 * While this program runs the USB port is no longer boot1's. Press RESET
 * to get the boot1 port back for flashing.
 *
 * Wiring:
 *   USB    --> PC
 *   PB14   --> USB-serial RX (console)
 */

#include "bao.h"
#include "tusb.h"
#include "dcd_corigine_udc.h"
#include "vault_cdc_transport.h"
#if !defined(VAULTOS_PROTOCOL_VOSP1)
#include "hardware/trng.h"
#include "vault_app.h"
#include "vault_rram_adapter.h"
#endif

#if defined(VAULTOS_SIM_ERASED_FF) || defined(VAULTOS_HOST_TEST)
#error "host-simulator options must never be built into the firmware"
#endif
#if !defined(VAULTOS_TIME_RELIABLE)
#define VAULTOS_TIME_RELIABLE 0
#endif

/* pid.codes test pair, for bench testing only. It is not unique and must
 * not ship in a product. Use your own VID and PID there. */
#define USB_VID   0x1209
#define USB_PID   0x0001
#define USB_BCD   0x0200

enum {
    ITF_NUM_CDC = 0,
    ITF_NUM_CDC_DATA,
    ITF_NUM_TOTAL
};

#define EPNUM_CDC_NOTIF   0x81
#define EPNUM_CDC_OUT     0x02
#define EPNUM_CDC_IN      0x82

#define CONFIG_TOTAL_LEN  (TUD_CONFIG_DESC_LEN + TUD_CDC_DESC_LEN)

static const tusb_desc_device_t desc_device = {
    .bLength            = sizeof(tusb_desc_device_t),
    .bDescriptorType    = TUSB_DESC_DEVICE,
    .bcdUSB             = USB_BCD,
    .bDeviceClass       = TUSB_CLASS_MISC,
    .bDeviceSubClass    = MISC_SUBCLASS_COMMON,
    .bDeviceProtocol    = MISC_PROTOCOL_IAD,
    .bMaxPacketSize0    = CFG_TUD_ENDPOINT0_SIZE,
    .idVendor           = USB_VID,
    .idProduct          = USB_PID,
    .bcdDevice          = 0x0100,
    .iManufacturer      = 0x01,
    .iProduct           = 0x02,
    .iSerialNumber      = 0x03,
    .bNumConfigurations = 0x01
};

static const uint8_t desc_fs_configuration[] = {
    TUD_CONFIG_DESCRIPTOR(1, ITF_NUM_TOTAL, 0, CONFIG_TOTAL_LEN, 0x00, 100),
    TUD_CDC_DESCRIPTOR(ITF_NUM_CDC, 4, EPNUM_CDC_NOTIF, 8, EPNUM_CDC_OUT, EPNUM_CDC_IN, 64),
};

static const uint8_t desc_hs_configuration[] = {
    TUD_CONFIG_DESCRIPTOR(1, ITF_NUM_TOTAL, 0, CONFIG_TOTAL_LEN, 0x00, 100),
    TUD_CDC_DESCRIPTOR(ITF_NUM_CDC, 4, EPNUM_CDC_NOTIF, 8, EPNUM_CDC_OUT, EPNUM_CDC_IN, 512),
};

static const tusb_desc_device_qualifier_t desc_device_qualifier = {
    .bLength            = sizeof(tusb_desc_device_qualifier_t),
    .bDescriptorType    = TUSB_DESC_DEVICE_QUALIFIER,
    .bcdUSB             = USB_BCD,
    .bDeviceClass       = TUSB_CLASS_MISC,
    .bDeviceSubClass    = MISC_SUBCLASS_COMMON,
    .bDeviceProtocol    = MISC_PROTOCOL_IAD,
    .bMaxPacketSize0    = CFG_TUD_ENDPOINT0_SIZE,
    .bNumConfigurations = 0x01,
    .bReserved          = 0x00
};

static const char *const string_desc[] = {
    "Rovari",
    "Dabao USB Serial",
    "DABAO0001",
    "Dabao CDC",
};

static uint8_t  desc_other_speed[CONFIG_TOTAL_LEN];
static uint16_t desc_string[32 + 1];

const uint8_t *tud_descriptor_device_cb(void)
{
    return (const uint8_t *)&desc_device;
}

const uint8_t *tud_descriptor_device_qualifier_cb(void)
{
    return (const uint8_t *)&desc_device_qualifier;
}

const uint8_t *tud_descriptor_configuration_cb(uint8_t index)
{
    (void)index;
    return (tud_speed_get() == TUSB_SPEED_HIGH) ? desc_hs_configuration
                                                : desc_fs_configuration;
}

const uint8_t *tud_descriptor_other_speed_configuration_cb(uint8_t index)
{
    (void)index;
    const uint8_t *src = (tud_speed_get() == TUSB_SPEED_HIGH) ? desc_fs_configuration
                                                              : desc_hs_configuration;
    for (uint32_t i = 0; i < CONFIG_TOTAL_LEN; i++)
        desc_other_speed[i] = src[i];
    desc_other_speed[1] = TUSB_DESC_OTHER_SPEED_CONFIG;
    return desc_other_speed;
}

const uint16_t *tud_descriptor_string_cb(uint8_t index, uint16_t langid)
{
    (void)langid;
    uint32_t count = 0;

    if (index == 0) {
        desc_string[1] = 0x0409;
        count = 1;
    } else {
        if (index > sizeof(string_desc) / sizeof(string_desc[0]))
            return NULL;
        const char *str = string_desc[index - 1];
        while (str[count] != 0 && count < 32) {
            desc_string[1 + count] = (uint16_t)str[count];
            count++;
        }
    }
    desc_string[0] = (uint16_t)((TUSB_DESC_STRING << 8) | (2 * count + 2));
    return desc_string;
}

uint32_t tusb_time_millis_api(void)
{
    return (uint32_t)millis();
}

#if defined(VAULTOS_PROTOCOL_VOSP1)
static vosp_cdc_t g_vosp;   /* static: about 2.3 KB, kept off the 8 KiB stack */
#else
static vault_app_t g_app;   /* static: about 23 KiB, kept off the 8 KiB stack */
#endif

/* The TinyUSB device callbacks below run inside tud_task(), which the main
 * loop calls between dcd_corigine_poll_pending_events() and vault_app_poll():
 * the same thread as the application, never an interrupt (the controller is
 * polled; CPU interrupts are not enabled). vault_app_link_down() and the
 * Stage 7B transmit-gate calls rely on that and are not ISR-safe.
 * vault_app_link_down() only latches the event and clears the CDC TX FIFO;
 * the disconnect itself runs in the next vault_app_poll(). */
void tud_mount_cb(void)
{
    /* Stage 7B: (re)configured, TinyUSB reset its endpoint state and FIFOs,
     * so no transfer of ours is outstanding: reopen the transmit gate. */
#if defined(VAULTOS_PROTOCOL_VOSP1)
    vosp_cdc_tx_reset(&g_vosp);
#else
    vault_app_tx_reset(&g_app);
#endif
    mini_printf("USB: configured by the host, %s speed\r\n",
                tud_speed_get() == TUSB_SPEED_HIGH ? "high" : "full");
}

void tud_umount_cb(void)
{
#if defined(VAULTOS_PROTOCOL_VOSP1)
    vosp_cdc_tx_reset(&g_vosp);             /* endpoints were closed */
#else
    vault_app_tx_reset(&g_app);             /* endpoints were closed */
    vault_app_link_down(&g_app);            /* R3-1: unplug / unconfigure */
#endif
    mini_printf("USB: unconfigured\r\n");
}

/* Stage 7B (R-USB3): TinyUSB calls this for every completion of the CDC IN
 * endpoint (success, failure, zero-length), before it flushes the TX FIFO
 * again (cdc_device.c cdcd_xfer_cb). It only updates the transmit gate. */
void tud_cdc_tx_complete_cb(uint8_t itf)
{
    (void)itf;
#if defined(VAULTOS_PROTOCOL_VOSP1)
    vosp_cdc_tx_complete(&g_vosp);
#else
    vault_app_tx_complete(&g_app);
#endif
}

void tud_cdc_line_state_cb(uint8_t itf, bool dtr, bool rts)
{
    (void)itf;
#if !defined(VAULTOS_PROTOCOL_VOSP1)
    if (!dtr) {
        vault_app_link_down(&g_app);        /* R3-1: DTR falling edge, latched */
    }
#endif
    mini_printf("USB: line state DTR %u RTS %u\r\n", dtr, rts);
}

/* TinyUSB CDC callbacks for the VOSP/1 transport. Thin wrappers only. */
static int cdc_connected(void *ctx)            { (void)ctx; return tud_cdc_connected(); }
static uint32_t cdc_rx_available(void *ctx)    { (void)ctx; return tud_cdc_available(); }
static int32_t cdc_rx_read_char(void *ctx)     { (void)ctx; return tud_cdc_read_char(); }
static uint32_t cdc_tx_available(void *ctx)    { (void)ctx; return tud_cdc_write_available(); }
static void cdc_tx_flush(void *ctx)            { (void)ctx; (void)tud_cdc_write_flush(); }
static void cdc_rx_flush(void *ctx)            { (void)ctx; tud_cdc_read_flush(); }
static void cdc_tx_clear(void *ctx)            { (void)ctx; (void)tud_cdc_n_write_clear(0); }
static uint32_t cdc_tx_write(void *ctx, const uint8_t *data, uint32_t len)
{
    (void)ctx;
    return tud_cdc_write(data, len);
}

static const vosp_cdc_ops_t g_cdc_ops = {
    .ctx = NULL,
    .connected = cdc_connected,
    .rx_available = cdc_rx_available,
    .rx_read_char = cdc_rx_read_char,
    .tx_available = cdc_tx_available,
    .tx_write = cdc_tx_write,
    .tx_flush = cdc_tx_flush,
    .rx_flush = cdc_rx_flush,
    .tx_clear = cdc_tx_clear,
};

#if defined(VAULTOS_PROTOCOL_VOSP1)
/* g_vosp is declared above the TinyUSB callbacks. */
#else
/* g_app is declared above the TinyUSB callbacks. */

/* FORMAT entropy for the format ID: TRNG words, fails closed on any error. */
static int vault_entropy(void *ctx, uint8_t *out, uint32_t n)
{
    uint32_t w[8];
    int rc;
    (void)ctx;
    if (out == NULL || n == 0 || n > sizeof(w)) {
        return -1;
    }
    rc = trng_generate(w, (n + 3u) / 4u);
    if (rc == 0) {
        for (uint32_t i = 0; i < n; i++) {
            out[i] = (uint8_t)(w[i / 4u] >> (8u * (i % 4u)));
        }
    }
    for (uint32_t i = 0; i < sizeof(w) / sizeof(w[0]); i++) {
        ((volatile uint32_t *)w)[i] = 0;
    }
    return rc == 0 ? 0 : -1;
}

/* Milliseconds since boot, truncated; all users are 32-bit wrap safe. */
static uint32_t vault_now_ms(void *ctx)
{
    (void)ctx;
    return (uint32_t)millis();
}
#endif

int main(void)
{
    bao_init();

#if defined(VAULTOS_PROTOCOL_VOSP1)
    mini_printf("\r\n========================================\r\n");
    mini_printf("  VaultOS USB, VOSP/1 (backend disabled)\r\n");
    mini_printf("========================================\r\n");

    if (vosp_cdc_init(&g_vosp, &g_cdc_ops) != 0) {
        mini_printf("VOSP: transport init failed\r\n");
        while (1) {}
    }
    (void)vosp_cdc_set_tx_gate(&g_vosp, 1);     /* Stage 7B: stop-and-wait TX */
#else
    mini_printf("\r\n========================================\r\n");
    mini_printf("  VaultOS USB, VOSP/2 (hardware unverified)\r\n");
    mini_printf("========================================\r\n");

    trng_init();            /* record nonces and format IDs need the TRNG */
    {
        vault_backend_t backend;
        int rc;
        if (vault_rram_adapter_get_backend(&backend) != 0) {
            mini_printf("VaultOS: backend unavailable, halted\r\n");
            while (1) {}
        }
        rc = vault_app_init(&g_app, &g_cdc_ops, &backend, vault_entropy, NULL,
                            vault_now_ms, NULL, VAULTOS_TIME_RELIABLE);
        if (rc == VL_E_BACKEND) {
            mini_printf("VaultOS: storage unreadable, RECOVERY_REQUIRED\r\n");
        } else if (rc != 0) {
            mini_printf("VaultOS: init failed (%d), halted\r\n", rc);
            while (1) {}
        }
        (void)vault_app_set_tx_gate(&g_app, 1); /* Stage 7B: stop-and-wait TX */
        mini_printf("VaultOS: session %s, layout %u, idle lock %s\r\n",
                    g_app.sess.state == VSESS_LOCKED ? "LOCKED" : "RECOVERY_REQUIRED",
                    (unsigned)g_app.sess.scan.state,
                    VAULTOS_TIME_RELIABLE ? "on" : "off (clock not verified)");
    }
#endif

    tusb_rhport_init_t dev_init = {
        .role  = TUSB_ROLE_DEVICE,
        .speed = TUSB_SPEED_AUTO
    };
    if (!tusb_init(0, &dev_init)) {
        mini_printf("USB: controller did not start\r\n");
        while (1) {}
    }
    mini_printf("USB: controller started, waiting for the host\r\n");

    while (1) {
        dcd_corigine_poll_pending_events(0);
        tud_task();
#if defined(VAULTOS_PROTOCOL_VOSP1)
        vosp_cdc_poll(&g_vosp);
#else
        vault_app_poll(&g_app);
#endif
    }
}