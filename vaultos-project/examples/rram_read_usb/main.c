
#include "bao.h"
#include "hardware/rram.h"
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
    "VaultOS RRAM Read Test",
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

#define VAULTOS_TEST_ADDR 0x601A0000UL
#define VAULTOS_TEST_SIZE 4096UL

    static uint8_t buffer[VAULTOS_TEST_SIZE];
    int all_erased = 1;

    usb_send("\r\nVaultOS RRAM Region Inspection\r\n");
    usb_send("Address: 0x601A0000\r\n");
    usb_send("Length: 4096 bytes\r\n");

    /* Read-only inspection: no write or erase operations. */
    rram_read(VAULTOS_TEST_ADDR, buffer, VAULTOS_TEST_SIZE);

    for (uint32_t i = 0; i < VAULTOS_TEST_SIZE; i++)
    {
        if (buffer[i] != 0xFF)
        {
            all_erased = 0;
            break;
        }
    }

    usb_send("\r\nRRAM read operation: COMPLETED\r\n");

    if (all_erased)
        usb_send("Status: All bytes are 0xFF\r\n");
    else
        usb_send("Status: Existing data detected\r\n");

    usb_send("No RRAM writes or erases performed\r\n");
    usb_send("VaultOS region inspection: COMPLETE\r\n");

    while (1)
        usb_service();
}