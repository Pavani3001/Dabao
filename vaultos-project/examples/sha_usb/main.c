
#include "bao.h"
#include "hardware/sha.h"
#include "tusb.h"
#include "dcd_corigine_udc.h"

#define USB_VID 0x1209
#define USB_PID 0x0001
#define USB_BCD 0x0200

enum
{
    ITF_NUM_CDC = 0,
    ITF_NUM_CDC_DATA,
    ITF_NUM_TOTAL
};

#define EPNUM_CDC_NOTIF 0x81
#define EPNUM_CDC_OUT 0x02
#define EPNUM_CDC_IN 0x82
#define CONFIG_TOTAL_LEN (TUD_CONFIG_DESC_LEN + TUD_CDC_DESC_LEN)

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
    .bNumConfigurations = 0x01};

static const uint8_t desc_fs_configuration[] = {
    TUD_CONFIG_DESCRIPTOR(
        1, ITF_NUM_TOTAL, 0, CONFIG_TOTAL_LEN, 0x00, 100),
    TUD_CDC_DESCRIPTOR(
        ITF_NUM_CDC, 4, EPNUM_CDC_NOTIF, 8,
        EPNUM_CDC_OUT, EPNUM_CDC_IN, 64),
};

static const uint8_t desc_hs_configuration[] = {
    TUD_CONFIG_DESCRIPTOR(
        1, ITF_NUM_TOTAL, 0, CONFIG_TOTAL_LEN, 0x00, 100),
    TUD_CDC_DESCRIPTOR(
        ITF_NUM_CDC, 4, EPNUM_CDC_NOTIF, 8,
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
    .bReserved = 0x00};

static const char *const string_desc[] = {
    "VaultOS",
    "VaultOS SHA-256 Test",
    "DABAO0001",
    "VaultOS CDC"};

static uint8_t desc_other_speed[CONFIG_TOTAL_LEN];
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

    return (tud_speed_get() == TUSB_SPEED_HIGH)
               ? desc_hs_configuration
               : desc_fs_configuration;
}

const uint8_t *tud_descriptor_other_speed_configuration_cb(uint8_t index)
{
    (void)index;

    const uint8_t *src =
        (tud_speed_get() == TUSB_SPEED_HIGH)
            ? desc_fs_configuration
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

    if (index == 0)
    {
        desc_string[1] = 0x0409;
        count = 1;
    }
    else
    {
        if (index > sizeof(string_desc) / sizeof(string_desc[0]))
            return NULL;

        const char *str = string_desc[index - 1];

        while (count < 32 && str[count] != '\0')
        {
            desc_string[1 + count] = (uint16_t)str[count];
            count++;
        }
    }

    desc_string[0] =
        (uint16_t)((TUSB_DESC_STRING << 8) | (2 * count + 2));

    return desc_string;
}

uint32_t tusb_time_millis_api(void)
{
    return (uint32_t)millis();
}

void tud_mount_cb(void)
{
    mini_printf("USB configured\r\n");
}

void tud_umount_cb(void)
{
    mini_printf("USB unconfigured\r\n");
}

void tud_cdc_line_state_cb(uint8_t itf, bool dtr, bool rts)
{
    (void)itf;
    mini_printf("USB DTR=%u RTS=%u\r\n", dtr, rts);
}

static void usb_service(void)
{
    dcd_corigine_poll_pending_events(0);
    tud_task();
}

static void usb_send(const char *message)
{
    while (*message)
    {
        usb_service();

        if (!tud_cdc_connected())
            continue;

        if (tud_cdc_write_available() == 0)
            continue;

        uint32_t written = tud_cdc_write(message, 1);

        if (written > 0)
        {
            message += written;
            tud_cdc_write_flush();
        }
    }
}

static void print_hex(const uint8_t *data, uint32_t len)
{
    const char hex[] = "0123456789abcdef";

    for (uint32_t i = 0; i < len; i++)
    {
        char output[3];

        output[0] = hex[(data[i] >> 4) & 0x0F];
        output[1] = hex[data[i] & 0x0F];
        output[2] = '\0';

        usb_send(output);
    }
}

int main(void)
{
    bao_init();

    tusb_rhport_init_t dev_init = {
        .role = TUSB_ROLE_DEVICE,
        .speed = TUSB_SPEED_AUTO};

    if (!tusb_init(0, &dev_init))
    {
        while (1)
            usb_service();
    }

    while (!tud_mounted())
        usb_service();

    while (!tud_cdc_connected())
        usb_service();

    /* Windows can drop bytes emitted in the same instant that DTR rises. */
    {
        uint32_t settle = (uint32_t)millis();
        while ((uint32_t)millis() - settle < 500u)
            usb_service();
    }

    uint8_t digest[SHA256_DIGEST_SIZE];
    int test1_pass = 0;
    int test2_pass = 0;

    const uint8_t expected_empty[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55};

    const uint8_t expected_abc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};

    usb_send("\r\nVaultOS SHA-256 Hardware Test\r\n");

    // Test 1: Empty message
    sha256_init();
    sha256_hash((const uint8_t *)"", 0, digest);

    usb_send("\r\n[Test 1] SHA-256 empty string\r\nGot:    ");
    print_hex(digest, 32);
    usb_send("\r\nExpect: ");
    print_hex(expected_empty, 32);

    test1_pass = 1;
    for (int i = 0; i < 32; i++)
    {
        if (digest[i] != expected_empty[i])
        {
            test1_pass = 0;
            break;
        }
    }

    usb_send(test1_pass ? "\r\nResult: PASS\r\n" : "\r\nResult: FAIL\r\n");

    // Test 2: "abc"
    sha256_init();
    sha256_hash((const uint8_t *)"abc", 3, digest);

    usb_send("\r\n[Test 2] SHA-256 abc\r\nGot:    ");
    print_hex(digest, 32);
    usb_send("\r\nExpect: ");
    print_hex(expected_abc, 32);

    test2_pass = 1;
    for (int i = 0; i < 32; i++)
    {
        if (digest[i] != expected_abc[i])
        {
            test2_pass = 0;
            break;
        }
    }

    usb_send(test2_pass ? "\r\nResult: PASS\r\n" : "\r\nResult: FAIL\r\n");

    usb_send("\r\nSHA-256 hardware test: ");
    usb_send((test1_pass && test2_pass) ? "PASS\r\n" : "FAIL\r\n");

    while (1)
        usb_service();
}
