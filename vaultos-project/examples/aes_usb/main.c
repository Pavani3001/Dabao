
#include "bao.h"
#include "hardware/aes.h"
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
    .bReserved = 0x00};

static const char *const string_desc[] = {
    "VaultOS",
    "VaultOS AES Test",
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

    const uint8_t *src = (tud_speed_get() == TUSB_SPEED_HIGH)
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

        uint32_t available = tud_cdc_write_available();

        if (available == 0)
            continue;

        uint32_t written = tud_cdc_write(message, 1);

        if (written > 0)
        {
            message += written;
            tud_cdc_write_flush();
        }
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

    // Keep USB alive until the host configures the device
    while (!tud_mounted())
        usb_service();

    // Wait for the PC to open the CDC serial port
    while (!tud_cdc_connected())
        usb_service();

    usb_send("\r\nVaultOS AES-128 Hardware Test\r\n");
    usb_send("Running AES encryption and decryption...\r\n");

    const uint8_t key[16] = {
        0x2b, 0x7e, 0x15, 0x16,
        0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88,
        0x09, 0xcf, 0x4f, 0x3c};

    const uint8_t plain[16] = {
        0x32, 0x43, 0xf6, 0xa8,
        0x88, 0x5a, 0x30, 0x8d,
        0x31, 0x31, 0x98, 0xa2,
        0xe0, 0x37, 0x07, 0x34};

    const uint8_t expected[16] = {
        0x39, 0x25, 0x84, 0x1d,
        0x02, 0xdc, 0x09, 0xfb,
        0xdc, 0x11, 0x85, 0x97,
        0x19, 0x6a, 0x0b, 0x32};

    uint8_t cipher[16];
    uint8_t decrypted[16];

    aes_set_key((uint8_t *)key, 16);
    aes_encrypt((uint8_t *)plain, cipher, 16);
    aes_decrypt(cipher, decrypted, 16);

    int match = 1;

    for (int i = 0; i < 16; i++)
    {
        if (cipher[i] != expected[i] || decrypted[i] != plain[i])
        {
            match = 0;
            break;
        }
    }

    usb_send(match
                 ? "AES-128 encryption: PASS\r\nAES-128 decryption: PASS\r\n"
                 : "AES-128 test: FAIL\r\n");

    while (1)
        usb_service();
}
