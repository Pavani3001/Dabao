/*
 * VaultOS target cryptography self-test and interactive live demo.
 * Synthetic public test data and ephemeral RAM-only keys only. No RRAM calls.
 */
#include "bao.h"
#include "hardware/aes.h"
#include "hardware/hkdf.h"
#include "hardware/sha.h"
#include "hardware/trng.h"
#include "tusb.h"
#include "dcd_corigine_udc.h"
#include "vault_keys.h"
#include "vault_record.h"

#define USB_VID 0x1209
#define USB_PID 0x0001
#define USB_BCD 0x0200

enum { ITF_NUM_CDC = 0, ITF_NUM_CDC_DATA, ITF_NUM_TOTAL };
#define EPNUM_CDC_NOTIF 0x81
#define EPNUM_CDC_OUT   0x02
#define EPNUM_CDC_IN    0x82
#define CONFIG_TOTAL_LEN (TUD_CONFIG_DESC_LEN + TUD_CDC_DESC_LEN)

static const tusb_desc_device_t desc_device = {
    .bLength = sizeof(tusb_desc_device_t), .bDescriptorType = TUSB_DESC_DEVICE,
    .bcdUSB = USB_BCD, .bDeviceClass = TUSB_CLASS_MISC,
    .bDeviceSubClass = MISC_SUBCLASS_COMMON, .bDeviceProtocol = MISC_PROTOCOL_IAD,
    .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE, .idVendor = USB_VID,
    .idProduct = USB_PID, .bcdDevice = 0x0100, .iManufacturer = 1,
    .iProduct = 2, .iSerialNumber = 3, .bNumConfigurations = 1
};
static const uint8_t desc_fs_configuration[] = {
    TUD_CONFIG_DESCRIPTOR(1, ITF_NUM_TOTAL, 0, CONFIG_TOTAL_LEN, 0, 100),
    TUD_CDC_DESCRIPTOR(ITF_NUM_CDC, 4, EPNUM_CDC_NOTIF, 8,
                       EPNUM_CDC_OUT, EPNUM_CDC_IN, 64),
};
static const uint8_t desc_hs_configuration[] = {
    TUD_CONFIG_DESCRIPTOR(1, ITF_NUM_TOTAL, 0, CONFIG_TOTAL_LEN, 0, 100),
    TUD_CDC_DESCRIPTOR(ITF_NUM_CDC, 4, EPNUM_CDC_NOTIF, 8,
                       EPNUM_CDC_OUT, EPNUM_CDC_IN, 512),
};
static const tusb_desc_device_qualifier_t desc_device_qualifier = {
    .bLength = sizeof(tusb_desc_device_qualifier_t),
    .bDescriptorType = TUSB_DESC_DEVICE_QUALIFIER, .bcdUSB = USB_BCD,
    .bDeviceClass = TUSB_CLASS_MISC, .bDeviceSubClass = MISC_SUBCLASS_COMMON,
    .bDeviceProtocol = MISC_PROTOCOL_IAD,
    .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE, .bNumConfigurations = 1
};
static const char *const string_desc[] = {
    "VaultOS", "VaultOS Crypto Self Test", "DABAO0001", "VaultOS Crypto CDC"
};
static uint8_t desc_other_speed[CONFIG_TOTAL_LEN];
static uint16_t desc_string[33];

static uint8_t plaintext[VAULT_RECORD_MAX_PLAINTEXT];
static uint8_t recovered[VAULT_RECORD_MAX_PLAINTEXT];
static uint8_t record_buf[VAULT_RECORD_MAX_RECORD];

#define DEMO_PREFIX              "DEMO "
#define DEMO_PREFIX_LEN          5u
#define DEMO_MAX_PLAINTEXT       64u
#define DEMO_NONCE_OFFSET        1u
#define DEMO_TX_TIMEOUT_MS       3000u
#define DEMO_CLEANUP_CHUNK       128u
#define DEMO_LINE_CAPACITY       (DEMO_PREFIX_LEN + DEMO_MAX_PLAINTEXT)
#define DEMO_RECORD_CAPACITY     (VAULT_RECORD_HEADER_SIZE + \
                                  DEMO_MAX_PLAINTEXT + \
                                  VAULT_RECORD_TAG_SIZE)

_Static_assert(DEMO_MAX_PLAINTEXT <= VAULT_RECORD_MAX_PLAINTEXT,
               "demo plaintext exceeds record limit");
_Static_assert(DEMO_RECORD_CAPACITY <= VAULT_RECORD_MAX_RECORD,
               "demo record exceeds record buffer");

static uint8_t demo_line[DEMO_LINE_CAPACITY];
static uint8_t demo_plaintext[DEMO_MAX_PLAINTEXT];
static uint8_t demo_recovered[DEMO_MAX_PLAINTEXT];
static uint8_t demo_record[DEMO_RECORD_CAPACITY];
static uint8_t demo_tampered[DEMO_RECORD_CAPACITY];
static uint32_t demo_entropy[16];
static uint8_t demo_master[VAULT_KEYS_MASTER_SECRET_SIZE];
static uint8_t demo_salt[VAULT_KEYS_SALT_SIZE];
static uint8_t demo_verifier[VAULT_KEYS_VERIFIER_SIZE];
static uint32_t demo_line_len;
static uint8_t demo_line_error;
static uint8_t demo_ignore_lf;
static uint8_t demo_announced;
static uint8_t demo_cleanup_pending;
static uint8_t demo_cleanup_phase;
static uint32_t demo_cleanup_offset;
static uint8_t demo_cleanup_zero_ok;

static void demo_start_cleanup(void);
static void demo_request_cleanup(void);
static void demo_cleanup_poll(void);

const uint8_t *tud_descriptor_device_cb(void) { return (const uint8_t *)&desc_device; }
const uint8_t *tud_descriptor_device_qualifier_cb(void) { return (const uint8_t *)&desc_device_qualifier; }
const uint8_t *tud_descriptor_configuration_cb(uint8_t index)
{ (void)index; return tud_speed_get() == TUSB_SPEED_HIGH ? desc_hs_configuration : desc_fs_configuration; }
const uint8_t *tud_descriptor_other_speed_configuration_cb(uint8_t index)
{
    (void)index;
    const uint8_t *src = tud_speed_get() == TUSB_SPEED_HIGH ? desc_fs_configuration : desc_hs_configuration;
    for (uint32_t i = 0; i < CONFIG_TOTAL_LEN; i++) desc_other_speed[i] = src[i];
    desc_other_speed[1] = TUSB_DESC_OTHER_SPEED_CONFIG;
    return desc_other_speed;
}
const uint16_t *tud_descriptor_string_cb(uint8_t index, uint16_t langid)
{
    (void)langid;
    uint32_t n = 0;
    if (index == 0) { desc_string[1] = 0x0409; n = 1; }
    else {
        if (index > sizeof(string_desc) / sizeof(string_desc[0])) return NULL;
        const char *s = string_desc[index - 1];
        while (n < 32 && s[n]) { desc_string[n + 1] = (uint16_t)s[n]; n++; }
    }
    desc_string[0] = (uint16_t)((TUSB_DESC_STRING << 8) | (2u * n + 2u));
    return desc_string;
}
uint32_t tusb_time_millis_api(void) { return (uint32_t)millis(); }
void tud_mount_cb(void) {}
void tud_umount_cb(void) { demo_request_cleanup(); }
void tud_cdc_line_state_cb(uint8_t itf, bool dtr, bool rts)
{
    (void)itf;
    (void)rts;
    if (!dtr) demo_request_cleanup();
}
static void usb_service(void)
{
    dcd_corigine_poll_pending_events(0);
    tud_task();
    demo_cleanup_poll();
}
static void usb_send(const char *s)
{
    while (*s) {
        usb_service();
        if (!tud_cdc_connected() || tud_cdc_write_available() == 0) continue;
        uint32_t n = tud_cdc_write(s, 1);
        if (n) { s += n; tud_cdc_write_flush(); }
    }
}
static int equal(const uint8_t *a, const uint8_t *b, uint32_t n)
{ uint8_t d = 0; for (uint32_t i = 0; i < n; i++) d |= a[i] ^ b[i]; return d == 0; }
static int zeroed(const uint8_t *a, uint32_t n)
{ uint8_t d = 0; for (uint32_t i = 0; i < n; i++) d |= a[i]; return d == 0; }
static void fill(uint8_t *a, uint32_t n)
{ for (uint32_t i = 0; i < n; i++) a[i] = (uint8_t)(i * 37u + 11u); }
static uint32_t failures;
static void report(const char *name, int pass)
{
    usb_send(name); usb_send(pass ? "=PASS\r\n" : "=FAIL\r\n");
    if (!pass) failures++;
}

static void demo_wipe(void *ptr, uint32_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len != 0) {
        *p++ = 0;
        len--;
    }
}

static int demo_send(const char *s)
{
    uint32_t last_progress = (uint32_t)millis();
    while (*s) {
        usb_service();
        if (demo_cleanup_pending || !tud_cdc_connected()) return 0;
        if (tud_cdc_write_available() == 0) {
            if ((uint32_t)millis() - last_progress > DEMO_TX_TIMEOUT_MS)
                return 0;
            continue;
        }
        uint32_t n = tud_cdc_write(s, 1);
        if (n) {
            s += n;
            last_progress = (uint32_t)millis();
        } else if ((uint32_t)millis() - last_progress > DEMO_TX_TIMEOUT_MS) {
            return 0;
        }
        tud_cdc_write_flush();
    }
    return 1;
}

static int demo_send_u32(uint32_t value)
{
    char buf[11];
    uint32_t n = 0;
    if (value == 0) return demo_send("0");
    while (value != 0) {
        buf[n++] = (char)('0' + value % 10u);
        value /= 10u;
    }
    while (n != 0) {
        char out[2] = { buf[--n], '\0' };
        if (!demo_send(out)) return 0;
    }
    return 1;
}

static int demo_send_i32(int32_t value)
{
    uint32_t magnitude;
    if (value >= 0) return demo_send_u32((uint32_t)value);
    if (!demo_send("-")) return 0;
    magnitude = (uint32_t)(-(value + 1)) + 1u;
    return demo_send_u32(magnitude);
}

static int demo_send_hex(const uint8_t *data, uint32_t len)
{
    static const char hex[] = "0123456789ABCDEF";
    for (uint32_t i = 0; i < len; i++) {
        char out[3];
        out[0] = hex[data[i] >> 4];
        out[1] = hex[data[i] & 0x0Fu];
        out[2] = '\0';
        if (!demo_send(out)) return 0;
    }
    return 1;
}

static int demo_send_ascii(const uint8_t *data, uint32_t len)
{
    for (uint32_t i = 0; i < len; i++) {
        char out[2] = { (char)data[i], '\0' };
        if (!demo_send(out)) return 0;
    }
    return 1;
}

static int demo_buffers_zero(void)
{
    return zeroed(demo_line, sizeof(demo_line)) &&
           zeroed((const uint8_t *)demo_entropy, sizeof(demo_entropy)) &&
           zeroed(demo_master, sizeof(demo_master)) &&
           zeroed(demo_salt, sizeof(demo_salt)) &&
           zeroed(demo_verifier, sizeof(demo_verifier)) &&
           zeroed(demo_plaintext, sizeof(demo_plaintext)) &&
           zeroed(demo_recovered, sizeof(demo_recovered)) &&
           zeroed(demo_record, sizeof(demo_record)) &&
           zeroed(demo_tampered, sizeof(demo_tampered));
}

static int demo_keys_locked(void)
{
    const uint8_t *key = NULL;
    uint32_t key_len = 0;
    int enc = vault_keys_get_encryption_key(&key, &key_len);
    int auth = vault_keys_get_authentication_key(&key, &key_len);
    return !vault_keys_is_unlocked() && enc != 0 && auth != 0;
}

static void demo_reset_parser(void)
{
    demo_wipe(demo_line, sizeof(demo_line));
    demo_line_len = 0;
    demo_line_error = 0;
    demo_ignore_lf = 0;
}

static void demo_start_cleanup(void)
{
    demo_wipe(demo_line, sizeof(demo_line));
    demo_line_len = 0;
    demo_line_error = 0;
    if (!demo_cleanup_pending) {
        demo_cleanup_pending = 1;
        demo_cleanup_phase = 0;
        demo_cleanup_offset = 0;
        demo_cleanup_zero_ok = 1;
    }
}

static void demo_request_cleanup(void)
{
    demo_reset_parser();
    demo_announced = 0;
    demo_start_cleanup();
}

static int demo_cleanup_region(uint8_t phase, uint8_t **ptr, uint32_t *len)
{
    switch (phase) {
    case 1:
        *ptr = (uint8_t *)demo_entropy;
        *len = sizeof(demo_entropy);
        return 1;
    case 2:
        *ptr = demo_master;
        *len = sizeof(demo_master);
        return 1;
    case 3:
        *ptr = demo_salt;
        *len = sizeof(demo_salt);
        return 1;
    case 4:
        *ptr = demo_verifier;
        *len = sizeof(demo_verifier);
        return 1;
    case 5:
        *ptr = demo_plaintext;
        *len = sizeof(demo_plaintext);
        return 1;
    case 6:
        *ptr = demo_recovered;
        *len = sizeof(demo_recovered);
        return 1;
    case 7:
        *ptr = demo_record;
        *len = sizeof(demo_record);
        return 1;
    case 8:
        *ptr = demo_tampered;
        *len = sizeof(demo_tampered);
        return 1;
    default:
        return 0;
    }
}

static void demo_cleanup_poll(void)
{
    uint8_t *ptr;
    uint32_t len;
    uint32_t count;

    if (!demo_cleanup_pending) return;
    if (demo_cleanup_phase == 0) {
        vault_keys_lock();
        demo_cleanup_phase = 1;
        return;
    }
    if (!demo_cleanup_region(demo_cleanup_phase, &ptr, &len)) {
        demo_cleanup_pending = 0;
        return;
    }
    count = len - demo_cleanup_offset;
    if (count > DEMO_CLEANUP_CHUNK) count = DEMO_CLEANUP_CHUNK;
    demo_wipe(ptr + demo_cleanup_offset, count);
    if (!zeroed(ptr + demo_cleanup_offset, count)) demo_cleanup_zero_ok = 0;
    demo_cleanup_offset += count;
    if (demo_cleanup_offset == len) {
        demo_cleanup_phase++;
        demo_cleanup_offset = 0;
        if (demo_cleanup_phase > 8) demo_cleanup_pending = 0;
    }
}

static void demo_cleanup_wait(void)
{
    while (demo_cleanup_pending) {
        demo_cleanup_poll();
        if (demo_cleanup_pending) usb_service();
    }
}

static void demo_wipe_selftest_buffers(void)
{
    uint8_t *buffers[] = { plaintext, recovered, record_buf };
    const uint32_t lengths[] = {
        sizeof(plaintext), sizeof(recovered), sizeof(record_buf)
    };
    for (uint32_t b = 0; b < 3; b++) {
        uint32_t offset = 0;
        while (offset < lengths[b]) {
            uint32_t count = lengths[b] - offset;
            if (count > DEMO_CLEANUP_CHUNK) count = DEMO_CLEANUP_CHUNK;
            demo_wipe(buffers[b] + offset, count);
            offset += count;
            usb_service();
        }
    }
}

static int demo_prepare_keys(void)
{
    const uint8_t *bytes;
    vault_keys_lock();
    int rc = trng_generate(demo_entropy, 16);
    if (rc != 0) return rc;
    bytes = (const uint8_t *)demo_entropy;
    for (uint32_t i = 0; i < 32; i++) {
        demo_master[i] = bytes[i];
        demo_salt[i] = bytes[32u + i];
    }
    rc = vault_keys_create_verifier(demo_master, sizeof(demo_master),
                                    demo_salt, sizeof(demo_salt),
                                    demo_verifier, sizeof(demo_verifier));
    if (rc == 0) {
        rc = vault_keys_unlock(demo_master, sizeof(demo_master),
                               demo_salt, sizeof(demo_salt),
                               demo_verifier, sizeof(demo_verifier));
    }
    demo_wipe(demo_entropy, sizeof(demo_entropy));
    demo_wipe(demo_master, sizeof(demo_master));
    demo_wipe(demo_salt, sizeof(demo_salt));
    demo_wipe(demo_verifier, sizeof(demo_verifier));
    return rc;
}

static void demo_error(const char *stage, int32_t rc)
{
    int keys_locked;
    int buffers_wiped;
    demo_start_cleanup();
    demo_cleanup_wait();
    keys_locked = demo_keys_locked();
    buffers_wiped = demo_cleanup_zero_ok && demo_buffers_zero();
    if (!tud_cdc_connected()) return;
    if (!demo_send("DEMO_ERROR stage=")) return;
    if (!demo_send(stage)) return;
    if (!demo_send(" rc=")) return;
    if (!demo_send_i32(rc)) return;
    if (!demo_send(keys_locked ? "\r\nKEYS LOCKED: PASS\r\n"
                               : "\r\nKEYS LOCKED: FAIL\r\n")) return;
    if (!demo_send(buffers_wiped ? "BUFFERS WIPED: PASS\r\n"
                                 : "BUFFERS WIPED: FAIL\r\n")) return;
    (void)demo_send(keys_locked && buffers_wiped
                        ? "DEMO_DONE\r\nDEMO_READY\r\n"
                        : "DEMO_FAILED\r\n");
}

static void demo_run(const uint8_t *input, uint32_t input_len)
{
    uint32_t record_len = 0;
    uint32_t recovered_len = 0;
    uint32_t tampered_len = 0;
    int rc;
    int roundtrip;
    int tamper_ok;
    int keys_locked;
    int buffers_wiped;

    if (demo_cleanup_pending || !tud_cdc_connected()) return;
    if (input == NULL || input_len == 0 || input_len > DEMO_MAX_PLAINTEXT) {
        demo_error("INPUT_BOUNDS", VAULT_RECORD_ERR_ARG);
        return;
    }
    for (uint32_t i = 0; i < input_len; i++) demo_plaintext[i] = input[i];

    if (!demo_send("================================\r\n"
                   "VAULTOS \xE2\x80\x94 LIVE ENCRYPTION DEMO\r\n"
                   "================================\r\n\r\n"
                   "STEP 1 \xE2\x80\x94 INPUT\r\n\r\n"
                   "Plaintext: ")) goto disconnected;
    if (!demo_send_ascii(demo_plaintext, input_len)) goto disconnected;
    if (!demo_send("\r\nSynthetic input: YES\r\n\r\n")) goto disconnected;

    rc = demo_prepare_keys();
    if (rc != 0) { demo_error("KEY_SETUP", rc); return; }

    rc = vault_record_encrypt(demo_plaintext, input_len,
                              demo_record, sizeof(demo_record), &record_len);
    if (rc != VAULT_RECORD_OK) { demo_error("ENCRYPT", rc); return; }
    if (record_len != VAULT_RECORD_HEADER_SIZE + input_len +
                      VAULT_RECORD_TAG_SIZE) {
        demo_error("RECORD_SIZE", VAULT_RECORD_ERR_FORMAT);
        return;
    }

    if (!demo_send("STEP 2 \xE2\x80\x94 ENCRYPTED RECORD\r\n\r\n"
                   "Generated by Baochip hardware AES-256-CTR, TRNG and HMAC-SHA256\r\n"
                   "Nonce: ")) goto disconnected;
    if (!demo_send_hex(demo_record + DEMO_NONCE_OFFSET,
                       VAULT_RECORD_NONCE_SIZE)) goto disconnected;
    if (!demo_send("\r\nCiphertext:\r\n")) goto disconnected;
    if (!demo_send_hex(demo_record + VAULT_RECORD_HEADER_SIZE, input_len)) goto disconnected;
    if (!demo_send("\r\nHMAC-SHA256:\r\n")) goto disconnected;
    if (!demo_send_hex(demo_record + VAULT_RECORD_HEADER_SIZE + input_len,
                       VAULT_RECORD_TAG_SIZE)) goto disconnected;
    if (!demo_send("\r\n\r\nSTEP 3 \xE2\x80\x94 DECRYPTION\r\n\r\n")) goto disconnected;

    rc = vault_record_decrypt(demo_record, record_len,
                              demo_recovered, sizeof(demo_recovered),
                              &recovered_len);
    roundtrip = rc == VAULT_RECORD_OK && recovered_len == input_len &&
                equal(demo_plaintext, demo_recovered, input_len);
    if (!roundtrip) {
        demo_error("ROUNDTRIP", rc == VAULT_RECORD_OK ? VAULT_RECORD_ERR_CRYPTO : rc);
        return;
    }
    if (!demo_send("Decrypted plaintext: ")) goto disconnected;
    if (!demo_send_ascii(demo_recovered, recovered_len)) goto disconnected;
    if (!demo_send("\r\n\r\nROUNDTRIP: PASS\r\n\r\n"
                   "STEP 4 \xE2\x80\x94 TAMPER TEST\r\n\r\n"
                   "One ciphertext byte is modified.\r\n\r\n")) goto disconnected;

    tampered_len = record_len;
    for (uint32_t i = 0; i < tampered_len; i++) demo_tampered[i] = demo_record[i];
    demo_tampered[VAULT_RECORD_HEADER_SIZE] ^= 0x01u;
    for (uint32_t i = 0; i < sizeof(demo_recovered); i++)
        demo_recovered[i] = 0xA5u;
    recovered_len = 0xFFFFFFFFu;
    rc = vault_record_decrypt(demo_tampered, tampered_len,
                              demo_recovered, sizeof(demo_recovered),
                              &recovered_len);
    tamper_ok = rc == VAULT_RECORD_ERR_AUTH && recovered_len == 0 &&
                zeroed(demo_recovered, sizeof(demo_recovered));
    if (!tamper_ok) {
        demo_error("TAMPER_CHECK", rc);
        return;
    }
    if (!demo_send("AUTHENTICATION FAILED\r\n\r\n"
                   "TAMPER DETECTION: PASS\r\n"
                   "FAILED OUTPUT ZEROIZATION: PASS\r\n")) goto disconnected;

    demo_start_cleanup();
    demo_cleanup_wait();
    keys_locked = demo_keys_locked();
    buffers_wiped = demo_cleanup_zero_ok && demo_buffers_zero();
    if (!demo_send(keys_locked ? "KEYS LOCKED: PASS\r\n"
                               : "KEYS LOCKED: FAIL\r\n")) return;
    if (!demo_send(buffers_wiped ? "BUFFERS WIPED: PASS\r\n"
                                 : "BUFFERS WIPED: FAIL\r\n")) return;
    if (keys_locked && buffers_wiped) {
        (void)demo_send("\r\nDEMO_DONE\r\n\r\nDEMO_READY\r\n");
    } else {
        (void)demo_send("\r\nDEMO_FAILED\r\n");
    }
    return;

disconnected:
    demo_request_cleanup();
}

static void demo_process_line(void)
{
    uint32_t payload_len;
    if (demo_cleanup_pending || !tud_cdc_connected()) return;
    if (demo_line_error == 2u) {
        (void)demo_send("ERR INPUT_TOO_LONG\r\nDEMO_READY\r\n");
        return;
    }
    if (demo_line_error != 0u) {
        (void)demo_send("ERR INVALID_CHARACTER\r\nDEMO_READY\r\n");
        return;
    }
    if (demo_line_len < DEMO_PREFIX_LEN) {
        (void)demo_send("ERR UNSUPPORTED_COMMAND\r\nDEMO_READY\r\n");
        return;
    }
    for (uint32_t i = 0; i < DEMO_PREFIX_LEN; i++) {
        if (demo_line[i] != (uint8_t)DEMO_PREFIX[i]) {
            (void)demo_send("ERR UNSUPPORTED_COMMAND\r\nDEMO_READY\r\n");
            return;
        }
    }
    payload_len = demo_line_len - DEMO_PREFIX_LEN;
    if (payload_len == 0) {
        (void)demo_send("ERR EMPTY_INPUT\r\nDEMO_READY\r\n");
        return;
    }
    demo_run(demo_line + DEMO_PREFIX_LEN, payload_len);
}

static void demo_poll(void)
{
    uint32_t budget = 128u;
    if (demo_cleanup_pending || !tud_cdc_connected()) return;
    while (budget-- != 0 && tud_cdc_available() != 0) {
        int32_t ch = tud_cdc_read_char();
        if (ch < 0) return;
        if (demo_ignore_lf) {
            demo_ignore_lf = 0;
            if ((uint8_t)ch == '\n') continue;
        }
        if ((uint8_t)ch == '\r' || (uint8_t)ch == '\n') {
            if ((uint8_t)ch == '\r') demo_ignore_lf = 1;
            demo_process_line();
            demo_wipe(demo_line, sizeof(demo_line));
            demo_line_len = 0;
            demo_line_error = 0;
            continue;
        }
        if ((uint8_t)ch < 0x20u || (uint8_t)ch > 0x7Eu) {
            if (demo_line_error == 0) demo_line_error = 1;
            continue;
        }
        if (demo_line_error != 0) continue;
        if (demo_line_len >= sizeof(demo_line)) {
            demo_line_error = 2;
            continue;
        }
        demo_line[demo_line_len++] = (uint8_t)ch;
    }
}

static void demo_ready(void)
{
    if (demo_cleanup_pending || demo_announced || !tud_cdc_connected()) return;
    {
        uint32_t settle = (uint32_t)millis();
        while (tud_cdc_connected() &&
               (uint32_t)millis() - settle < 500u) usb_service();
    }
    if (demo_cleanup_pending || !tud_cdc_connected()) return;
    if (demo_send("\r\n================================\r\n"
                  "VAULTOS \xE2\x80\x94 LIVE ENCRYPTION DEMO\r\n"
                  "================================\r\n"
                  "SYNTHETIC INPUT ONLY\r\n"
                  "Command: DEMO <1-64 printable ASCII bytes>\r\n"
                  "DEMO_READY\r\n")) demo_announced = 1;
}

static void test_primitives(void)
{
    static const uint8_t key256[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F };
    static const uint8_t pt[16] = { 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF };
    static const uint8_t ct_expected[16] = { 0x8E,0xA2,0xB7,0xCA,0x51,0x67,0x45,0xBF,0xEA,0xFC,0x49,0x90,0x4B,0x49,0x60,0x89 };
    static const uint8_t sha_abc[32] = { 0xBA,0x78,0x16,0xBF,0x8F,0x01,0xCF,0xEA,0x41,0x41,0x40,0xDE,0x5D,0xAE,0x22,0x23,0xB0,0x03,0x61,0xA3,0x96,0x17,0x7A,0x9C,0xB4,0x10,0xFF,0x61,0xF2,0x00,0x15,0xAD };
    static const uint8_t hmac_expected[32] = { 0xB0,0x34,0x4C,0x61,0xD8,0xDB,0x38,0x53,0x5C,0xA8,0xAF,0xCE,0xAF,0x0B,0xF1,0x2B,0x88,0x1D,0xC2,0x00,0xC9,0x83,0x3D,0xA7,0x26,0xE9,0x37,0x6C,0x2E,0x32,0xCF,0xF7 };
    static const uint8_t hkdf_prk_expected[32] = { 0x07,0x77,0x09,0x36,0x2C,0x2E,0x32,0xDF,0x0D,0xDC,0x3F,0x0D,0xC4,0x7B,0xBA,0x63,0x90,0xB6,0xC7,0x3B,0xB5,0x0F,0x9C,0x31,0x22,0xEC,0x84,0x4A,0xD7,0xC2,0xB3,0xE5 };
    static const uint8_t hkdf_okm_expected[42] = { 0x3C,0xB2,0x5F,0x25,0xFA,0xAC,0xD5,0x7A,0x90,0x43,0x4F,0x64,0xD0,0x36,0x2F,0x2A,0x2D,0x2D,0x0A,0x90,0xCF,0x1A,0x5A,0x4C,0x5D,0xB0,0x2D,0x56,0xEC,0xC4,0xC5,0xBF,0x34,0x00,0x72,0x08,0xD5,0xB8,0x87,0x18,0x58,0x65 };
    uint8_t out[64], back[16], key20[20], ikm[22], salt[13], info[10], prk[32], okm[42], okm2[42];
    for (uint32_t i=0;i<20;i++) key20[i]=0x0B;
    for (uint32_t i=0;i<22;i++) ikm[i]=0x0B;
    for (uint32_t i=0;i<13;i++) salt[i]=(uint8_t)i;
    for (uint32_t i=0;i<10;i++) info[i]=(uint8_t)(0xF0u+i);

    int rc = aes_set_key(key256, AES_KEY_256);
    rc |= aes_encrypt(pt, out, 16);
    rc |= aes_decrypt(out, back, 16);
    report("AES256_ECB_KAT", rc == 0 && equal(out, ct_expected, 16) && equal(back, pt, 16));

    sha256_init(); rc = sha256_hash((const uint8_t *)"abc", 3, out);
    report("SHA256_KAT", rc == SHA_OK && equal(out, sha_abc, 32));
    rc = hmac_sha256(key20, 20, (const uint8_t *)"Hi There", 8, out);
    report("HMAC_SHA256_KAT", rc == SHA_OK && equal(out, hmac_expected, 32));
    rc = hkdf_sha256_extract(salt, 13, ikm, 22, prk);
    rc |= hkdf_sha256_expand(prk, 32, info, 10, okm, 42);
    report("HKDF_RFC5869_CASE1", rc == SHA_OK && equal(prk, hkdf_prk_expected, 32) && equal(okm, hkdf_okm_expected, 42));
    info[0] ^= 1u;
    rc = hkdf_sha256_expand(prk, 32, info, 10, okm2, 42);
    report("HKDF_CONTEXT_SEPARATION", rc == SHA_OK && !equal(okm, okm2, 42));
}

static void test_vault_path(void)
{
    uint8_t master[32], salt[32], verifier[32], binding[32], context[24];
    uint8_t first_nonce[12], first_ct[32];
    const uint8_t *enc = NULL, *auth = NULL;
    uint32_t enc_len = 0, auth_len = 0, record_len = 0, out_len = 0;
    static const uint32_t sizes[] = {0,1,15,16,17,4096,VAULT_RECORD_MAX_PLAINTEXT};
    fill(master, sizeof(master));
    for (uint32_t i=0;i<sizeof(salt);i++) salt[i]=(uint8_t)(0xA5u ^ i);
    fill(context, sizeof(context));

    int rc = vault_keys_create_verifier(master, 32, salt, 32, verifier, 32);
    rc |= vault_keys_unlock(master, 32, salt, 32, verifier, 32);
    rc |= vault_keys_get_encryption_key(&enc, &enc_len);
    rc |= vault_keys_get_authentication_key(&auth, &auth_len);
    report("KEY_DERIVATION_SEPARATION", rc == 0 && enc_len == 32 && auth_len == 32 && !equal(enc, auth, 32));

    rc = vault_keys_create_binding(context, sizeof(context), binding, 32);
    int good = rc == 0 && vault_keys_verify_binding(context, sizeof(context), binding, 32) == 0;
    binding[0] ^= 1u;
    good = good && vault_keys_verify_binding(context, sizeof(context), binding, 32) == VAULT_KEYS_ERR_VERIFY;
    report("BINDING_TAMPER_REJECT", good);

    int boundary_ok = 1;
    for (uint32_t s=0;s<sizeof(sizes)/sizeof(sizes[0]);s++) {
        uint32_t n = sizes[s];
        fill(plaintext, n);
        record_len = out_len = 0;
        rc = vault_record_encrypt(plaintext, n, record_buf, sizeof(record_buf), &record_len);
        if (rc != 0 || vault_record_decrypt(record_buf, record_len, recovered, n, &out_len) != 0 || out_len != n || !equal(plaintext, recovered, n)) boundary_ok = 0;
    }
    report("RECORD_BOUNDARIES_0_1_15_16_17_4096_65536", boundary_ok);

    fill(plaintext, 32);
    rc = vault_record_encrypt(plaintext, 32, record_buf, sizeof(record_buf), &record_len);
    for (uint32_t i=0;i<12;i++) first_nonce[i]=record_buf[1+i];
    for (uint32_t i=0;i<32;i++) first_ct[i]=record_buf[VAULT_RECORD_HEADER_SIZE+i];
    rc |= vault_record_encrypt(plaintext, 32, record_buf, sizeof(record_buf), &record_len);
    report("NONCE_DISTINCT", rc == 0 && !equal(first_nonce, record_buf+1, 12));
    report("CIPHERTEXT_DISTINCT", rc == 0 && !equal(first_ct, record_buf+VAULT_RECORD_HEADER_SIZE, 32));

    record_buf[VAULT_RECORD_HEADER_SIZE] ^= 1u;
    for (uint32_t i=0;i<64;i++) recovered[i]=0xA5;
    out_len=99;
    rc = vault_record_decrypt(record_buf, record_len, recovered, 64, &out_len);
    report("TAMPER_CIPHERTEXT_REJECT", rc == VAULT_RECORD_ERR_AUTH && out_len == 0 && zeroed(recovered,64));
    record_buf[VAULT_RECORD_HEADER_SIZE] ^= 1u;
    record_buf[record_len-1] ^= 1u;
    for (uint32_t i=0;i<64;i++) recovered[i]=0xA5;
    out_len=99;
    rc = vault_record_decrypt(record_buf, record_len, recovered, 64, &out_len);
    report("TAMPER_TAG_REJECT", rc == VAULT_RECORD_ERR_AUTH && out_len == 0 && zeroed(recovered,64));

    vault_keys_lock();
    enc = auth = NULL; enc_len = auth_len = 0;
    int locked = !vault_keys_is_unlocked() && vault_keys_get_encryption_key(&enc,&enc_len) != 0 && vault_keys_get_authentication_key(&auth,&auth_len) != 0;
    report("LOCK_CLEARS_KEY_ACCESS", locked);
}

int main(void)
{
    bao_init();
    tusb_rhport_init_t init = { .role=TUSB_ROLE_DEVICE, .speed=TUSB_SPEED_AUTO };
    if (!tusb_init(0,&init)) while(1) usb_service();
    while(!tud_mounted()) usb_service();
    while(!tud_cdc_connected()) usb_service();
    uint32_t settle=(uint32_t)millis(); while((uint32_t)millis()-settle<500u) usb_service();

    usb_send("VAULT_CRYPTO_SELFTEST/1\r\n");
    sha256_init(); trng_init();
    test_primitives();
    test_vault_path();
    usb_send(failures == 0 ? "RESULT=PASS failures=0\r\n" : "RESULT=FAIL\r\n");
    usb_send("END\r\n");
    tud_cdc_write_flush();

    demo_request_cleanup();
    demo_cleanup_wait();
    demo_wipe_selftest_buffers();

    if (failures != 0) {
        (void)demo_send("DEMO_DISABLED self_test_failed\r\n");
        while (1) usb_service();
    }

    demo_announced = 0;
    demo_ready();
    while (1) {
        usb_service();
        if (demo_cleanup_pending) continue;
        demo_ready();
        demo_poll();
    }
}
