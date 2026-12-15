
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
    "VaultOS HMAC Test",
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

static int compare_digest(
    const uint8_t *actual,
    const uint8_t *expected,
    uint32_t length)
{
    for (uint32_t i = 0; i < length; i++)
    {
        if (actual[i] != expected[i])
            return 0;
    }

    return 1;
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

    const uint8_t key[20] = {
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b};

    const uint8_t message[] = "Hi There";

    const uint8_t expected_sha256[32] = {
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
        0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
        0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
        0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7};

    const uint8_t expected_sha512[64] = {
        0x87, 0xaa, 0x7c, 0xde, 0xa5, 0xef, 0x61, 0x9d,
        0x4f, 0xf0, 0xb4, 0x24, 0x1a, 0x1d, 0x6c, 0xb0,
        0x23, 0x79, 0xf4, 0xe2, 0xce, 0x4e, 0xc2, 0x78,
        0x7a, 0xd0, 0xb3, 0x05, 0x45, 0xe1, 0x7c, 0xde,
        0xda, 0xa8, 0x33, 0xb7, 0xd6, 0xb8, 0xa7, 0x02,
        0x03, 0x8b, 0x27, 0x4e, 0xae, 0xa3, 0xf4, 0xe4,
        0xbe, 0x9d, 0x91, 0x4e, 0xeb, 0x61, 0xf1, 0x70,
        0x2e, 0x69, 0x6c, 0x20, 0x3a, 0x12, 0x68, 0x54};

    uint8_t digest256[32] = {0};
    uint8_t digest512[64] = {0};

    usb_send("\r\nVaultOS HMAC Hardware Test\r\n");
    usb_send("RFC 4231 Test Case 1\r\n");

    usb_send("\r\nKey: 20 bytes of 0x0b\r\n");
    usb_send("Message: Hi There\r\n");

    // Test 1: HMAC-SHA256
    int rc256 = hmac_sha256(
        key, sizeof(key),
        message, sizeof(message) - 1,
        digest256);

    int test256_pass = 0;

    usb_send("\r\n[Test 1] HMAC-SHA256\r\nGot:    ");
    print_hex(digest256, 32);

    usb_send("\r\nExpect: ");
    print_hex(expected_sha256, 32);

    if (rc256 == SHA_OK &&
        compare_digest(digest256, expected_sha256, 32))
    {
        test256_pass = 1;
    }

    usb_send(test256_pass
                 ? "\r\nResult: PASS\r\n"
                 : "\r\nResult: FAIL\r\n");

    // Test 2: HMAC-SHA512
    int rc512 = hmac_sha512(
        key, sizeof(key),
        message, sizeof(message) - 1,
        digest512);

    int test512_pass = 0;

    usb_send("\r\n[Test 2] HMAC-SHA512\r\nGot:    ");
    print_hex(digest512, 64);

    usb_send("\r\nExpect: ");
    print_hex(expected_sha512, 64);

    if (rc512 == SHA_OK &&
        compare_digest(digest512, expected_sha512, 64))
    {
        test512_pass = 1;
    }

    usb_send(test512_pass
                 ? "\r\nResult: PASS\r\n"
                 : "\r\nResult: FAIL\r\n");

    usb_send("\r\nOverall HMAC hardware test: ");
    usb_send((test256_pass && test512_pass)
                 ? "PASS\r\n"
                 : "FAIL\r\n");

    while (1)
        usb_service();
}
