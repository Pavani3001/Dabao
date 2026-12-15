/*
 * VaultOS physical RRAM read-only scanner.
 *
 * Scans only the VaultOS allocation [0x60210000, 0x60310000), reports byte
 * class counts and the first non-0xFF address, and never outputs raw RRAM
 * contents. No receive path, write, erase, FORMAT or provisioning operation
 * exists in this image. Hardware use requires a separately approved plan.
 */
#include "bao.h"
#include "hardware/rram.h"
#include "tusb.h"
#include "dcd_corigine_udc.h"

#define USB_VID 0x1209
#define USB_PID 0x0001
#define USB_BCD 0x0200

enum {
    ITF_NUM_CDC = 0,
    ITF_NUM_CDC_DATA,
    ITF_NUM_TOTAL
};

#define EPNUM_CDC_NOTIF  0x81
#define EPNUM_CDC_OUT    0x02
#define EPNUM_CDC_IN     0x82
#define CONFIG_TOTAL_LEN (TUD_CONFIG_DESC_LEN + TUD_CDC_DESC_LEN)

#define VAULT_SCAN_BASE       0x60210000UL
#define VAULT_SCAN_END        0x60310000UL
#define VAULT_SCAN_CHUNK      4096UL
#define NO_ADDRESS            0xFFFFFFFFUL

_Static_assert(VAULT_SCAN_BASE >= RRAM_USER_BASE,
               "scan starts below the RRAM user area");
_Static_assert(VAULT_SCAN_END <= RRAM_USER_TOP,
               "scan ends above the RRAM user area");
_Static_assert(VAULT_SCAN_BASE < VAULT_SCAN_END,
               "empty scan range");
_Static_assert(((VAULT_SCAN_END - VAULT_SCAN_BASE) % VAULT_SCAN_CHUNK) == 0,
               "scan range must contain complete chunks");

static const tusb_desc_device_t desc_device = {
    .bLength = sizeof(tusb_desc_device_t),
    .bDescriptorType = TUSB_DESC_DEVICE,
    .bcdUSB = USB_BCD,
    .bDeviceClass = TUSB_CLASS_MISC,
    .bDeviceSubClass = MISC_SUBCLASS_COMMON,
    .bDeviceProtocol = MISC_PROTOCOL_IAD,
    .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE,
    .idVendor = USB_VID,
    .idProduct = USB_PID,
    .bcdDevice = 0x0100,
    .iManufacturer = 0x01,
    .iProduct = 0x02,
    .iSerialNumber = 0x03,
    .bNumConfigurations = 0x01
};

static const uint8_t desc_fs_configuration[] = {
    TUD_CONFIG_DESCRIPTOR(1, ITF_NUM_TOTAL, 0, CONFIG_TOTAL_LEN, 0x00, 100),
    TUD_CDC_DESCRIPTOR(ITF_NUM_CDC, 4, EPNUM_CDC_NOTIF, 8,
                       EPNUM_CDC_OUT, EPNUM_CDC_IN, 64),
};

static const uint8_t desc_hs_configuration[] = {
    TUD_CONFIG_DESCRIPTOR(1, ITF_NUM_TOTAL, 0, CONFIG_TOTAL_LEN, 0x00, 100),
    TUD_CDC_DESCRIPTOR(ITF_NUM_CDC, 4, EPNUM_CDC_NOTIF, 8,
                       EPNUM_CDC_OUT, EPNUM_CDC_IN, 512),
};

static const tusb_desc_device_qualifier_t desc_device_qualifier = {
    .bLength = sizeof(tusb_desc_device_qualifier_t),
    .bDescriptorType = TUSB_DESC_DEVICE_QUALIFIER,
    .bcdUSB = USB_BCD,
    .bDeviceClass = TUSB_CLASS_MISC,
    .bDeviceSubClass = MISC_SUBCLASS_COMMON,
    .bDeviceProtocol = MISC_PROTOCOL_IAD,
    .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE,
    .bNumConfigurations = 0x01,
    .bReserved = 0x00
};

static const char *const string_desc[] = {
    "VaultOS",
    "VaultOS RRAM Vault Scan",
    "DABAO0001",
    "VaultOS RRAM Scan CDC"
};

static uint8_t desc_other_speed[CONFIG_TOTAL_LEN];
static uint16_t desc_string[32 + 1];
static uint8_t scan_buffer[VAULT_SCAN_CHUNK];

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
    return tud_speed_get() == TUSB_SPEED_HIGH ? desc_hs_configuration
                                               : desc_fs_configuration;
}

const uint8_t *tud_descriptor_other_speed_configuration_cb(uint8_t index)
{
    (void)index;
    const uint8_t *src = tud_speed_get() == TUSB_SPEED_HIGH
                             ? desc_fs_configuration
                             : desc_hs_configuration;
    for (uint32_t i = 0; i < CONFIG_TOTAL_LEN; i++) {
        desc_other_speed[i] = src[i];
    }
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
        if (index > sizeof(string_desc) / sizeof(string_desc[0])) {
            return NULL;
        }
        const char *str = string_desc[index - 1];
        while (count < 32 && str[count] != '\0') {
            desc_string[1 + count] = (uint16_t)str[count];
            count++;
        }
    }
    desc_string[0] = (uint16_t)((TUSB_DESC_STRING << 8) | (2u * count + 2u));
    return desc_string;
}

uint32_t tusb_time_millis_api(void)
{
    return (uint32_t)millis();
}

void tud_mount_cb(void) {}
void tud_umount_cb(void) {}
void tud_cdc_line_state_cb(uint8_t itf, bool dtr, bool rts)
{
    (void)itf;
    (void)dtr;
    (void)rts;
}

static void usb_service(void)
{
    dcd_corigine_poll_pending_events(0);
    tud_task();
}

static void usb_send(const char *message)
{
    while (*message != '\0') {
        usb_service();
        if (!tud_cdc_connected() || tud_cdc_write_available() == 0) {
            continue;
        }
        uint32_t written = tud_cdc_write(message, 1);
        if (written != 0) {
            message += written;
            tud_cdc_write_flush();
        }
    }
}

static void usb_send_u32(uint32_t value)
{
    char buf[11];
    uint32_t n = 0;
    if (value == 0) {
        usb_send("0");
        return;
    }
    while (value != 0) {
        buf[n++] = (char)('0' + (value % 10u));
        value /= 10u;
    }
    while (n != 0) {
        char out[2] = { buf[--n], '\0' };
        usb_send(out);
    }
}

static void usb_send_hex32(uint32_t value)
{
    static const char hex[] = "0123456789ABCDEF";
    char out[11] = "0x00000000";
    for (uint32_t i = 0; i < 8; i++) {
        out[9u - i] = hex[(value >> (4u * i)) & 0xFu];
    }
    usb_send(out);
}

int main(void)
{
    uint32_t ff_count = 0;
    uint32_t zero_count = 0;
    uint32_t other_count = 0;
    uint32_t non_ff_chunks = 0;
    uint32_t first_non_ff = NO_ADDRESS;

    bao_init();
    tusb_rhport_init_t dev_init = {
        .role = TUSB_ROLE_DEVICE,
        .speed = TUSB_SPEED_AUTO
    };
    if (!tusb_init(0, &dev_init)) {
        while (1) {
            usb_service();
        }
    }
    while (!tud_mounted()) {
        usb_service();
    }
    while (!tud_cdc_connected()) {
        usb_service();
    }
    /* Windows can drop bytes emitted in the same instant that DTR rises. */
    {
        uint32_t settle = (uint32_t)millis();
        while ((uint32_t)millis() - settle < 500u) {
            usb_service();
        }
    }

    usb_send("VAULT_RRAM_SCAN/1\r\n");
    usb_send("range=");
    usb_send_hex32(VAULT_SCAN_BASE);
    usb_send("-");
    usb_send_hex32(VAULT_SCAN_END);
    usb_send(" end_exclusive\r\n");
    usb_send("security_floor=");
    usb_send_hex32(RRAM_USER_TOP);
    usb_send(" not_accessed=1\r\n");
    usb_send("chunk_bytes=");
    usb_send_u32(VAULT_SCAN_CHUNK);
    usb_send(" chunks=");
    usb_send_u32((VAULT_SCAN_END - VAULT_SCAN_BASE) / VAULT_SCAN_CHUNK);
    usb_send("\r\n");

    for (uint32_t addr = VAULT_SCAN_BASE; addr < VAULT_SCAN_END;
         addr += VAULT_SCAN_CHUNK) {
        uint32_t chunk_non_ff = 0;
        rram_read(addr, scan_buffer, VAULT_SCAN_CHUNK);
        for (uint32_t i = 0; i < VAULT_SCAN_CHUNK; i++) {
            uint8_t v = scan_buffer[i];
            if (v == 0xFFu) {
                ff_count++;
            } else {
                chunk_non_ff = 1;
                if (first_non_ff == NO_ADDRESS) {
                    first_non_ff = addr + i;
                }
                if (v == 0) {
                    zero_count++;
                } else {
                    other_count++;
                }
            }
        }
        non_ff_chunks += chunk_non_ff;
        for (uint32_t i = 0; i < VAULT_SCAN_CHUNK; i++) {
            ((volatile uint8_t *)scan_buffer)[i] = 0;
        }
    }

    usb_send("bytes=");
    usb_send_u32(VAULT_SCAN_END - VAULT_SCAN_BASE);
    usb_send(" ff=");
    usb_send_u32(ff_count);
    usb_send(" zero=");
    usb_send_u32(zero_count);
    usb_send(" other=");
    usb_send_u32(other_count);
    usb_send("\r\nnon_ff_chunks=");
    usb_send_u32(non_ff_chunks);
    usb_send("\r\nfirst_non_ff=");
    if (first_non_ff == NO_ADDRESS) {
        usb_send("NONE");
    } else {
        usb_send_hex32(first_non_ff);
    }
    usb_send("\r\nwrite_calls=0 erase_calls=0 raw_data_output=0\r\n");
    usb_send(ff_count == (VAULT_SCAN_END - VAULT_SCAN_BASE)
                 ? "RESULT=ALL_FF\r\n"
                 : "RESULT=NON_FF\r\n");
    usb_send("END\r\n");
    tud_cdc_write_flush();

    while (1) {
        usb_service();
    }
}
