/*
 * Test-only software AES model. It stands in for src/bao1x/hardware_aes/aes.c
 * and mimics the documented driver contract (whole 16-byte blocks, IV loaded
 * after the key, counter state carried across calls, only the last 32 bits
 * of the counter increment and wrap without carry). It does NOT exercise the
 * SCE hardware.
 */
#include "hardware/aes.h"
#include "aes_reference.h"
#include <string.h>

static uint8_t sbox[256];
static int sbox_ready;

static uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0)); }

static uint8_t gmul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    while (b) {
        if (b & 1) r ^= a;
        a = xtime(a);
        b >>= 1;
    }
    return r;
}

static void init_sbox(void)
{
    if (sbox_ready) return;
    for (int x = 0; x < 256; x++) {
        uint8_t inv = 0;
        if (x) {
            for (int y = 1; y < 256; y++) {
                if (gmul((uint8_t)x, (uint8_t)y) == 1) { inv = (uint8_t)y; break; }
            }
        }
        uint8_t s = inv, r = inv;
        for (int i = 0; i < 4; i++) {
            r = (uint8_t)((r << 1) | (r >> 7));
            s ^= r;
        }
        sbox[x] = s ^ 0x63;
    }
    sbox_ready = 1;
}

static void expand_key(const uint8_t key[32], uint8_t rk[240])
{
    uint8_t rcon = 1;
    memcpy(rk, key, 32);
    for (int i = 8; i < 60; i++) {
        uint8_t t[4];
        memcpy(t, rk + 4 * (i - 1), 4);
        if (i % 8 == 0) {
            uint8_t k = t[0];
            t[0] = sbox[t[1]] ^ rcon;
            t[1] = sbox[t[2]];
            t[2] = sbox[t[3]];
            t[3] = sbox[k];
            rcon = xtime(rcon);
        } else if (i % 8 == 4) {
            for (int j = 0; j < 4; j++) t[j] = sbox[t[j]];
        }
        for (int j = 0; j < 4; j++) rk[4 * i + j] = rk[4 * (i - 8) + j] ^ t[j];
    }
}

static void encrypt_block(const uint8_t rk[240], const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
    for (int round = 1; round <= 14; round++) {
        uint8_t t[16];
        for (int i = 0; i < 16; i++) t[i] = sbox[s[i]];
        /* ShiftRows (column-major state) */
        for (int c = 0; c < 4; c++)
            for (int r = 0; r < 4; r++)
                s[4 * c + r] = t[4 * ((c + r) % 4) + r];
        if (round != 14) {
            for (int c = 0; c < 4; c++) {
                uint8_t *p = s + 4 * c;
                uint8_t a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
                p[0] = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
                p[1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
                p[2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
                p[3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
            }
        }
        for (int i = 0; i < 16; i++) s[i] ^= rk[16 * round + i];
    }
    memcpy(out, s, 16);
}

void aes_host_ecb_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16])
{
    uint8_t rk[240];
    init_sbox();
    expand_key(key, rk);
    encrypt_block(rk, in, out);
}

/* ---- driver model ---- */
static uint8_t cur_key[32];
static uint8_t cur_rk[240];
static int key_set;
static uint8_t counter[16];
static uint32_t calls[4];
static enum aes_host_op fail_op;
static int fail_code;
static uint32_t fail_skip;
static int wrapped;

void aes_host_reset(void)
{
    memset(cur_key, 0, sizeof(cur_key));
    memset(cur_rk, 0, sizeof(cur_rk));
    memset(counter, 0, sizeof(counter));
    memset(calls, 0, sizeof(calls));
    key_set = 0;
    fail_op = 0;
    fail_code = 0;
    fail_skip = 0;
    wrapped = 0;
}
void aes_host_fail_after(enum aes_host_op op, uint32_t skip, int code) { fail_op = op; fail_code = code; fail_skip = skip; }
void aes_host_fail_next(enum aes_host_op op, int code) { aes_host_fail_after(op, 0, code); }
uint32_t aes_host_calls(enum aes_host_op op) { return calls[op]; }
int aes_host_counter_wrapped(void) { return wrapped; }
int aes_host_key_is_zero(void)
{
    for (int i = 0; i < 32; i++) if (cur_key[i]) return 0;
    return key_set;
}

static int injected(enum aes_host_op op, int *code)
{
    calls[op]++;
    if (fail_op == op && fail_skip > 0) {
        fail_skip--;
    } else if (fail_op == op) {
        fail_op = 0;
        *code = fail_code;
        return 1;
    }
    return 0;
}

int aes_set_key(const uint8_t *key, uint32_t key_len)
{
    int code;
    if (injected(AES_HOST_SET_KEY, &code)) return code;
    if (key == NULL || key_len != AES_KEY_256) return -1; /* model supports 256 only */
    init_sbox();
    memcpy(cur_key, key, 32);
    expand_key(cur_key, cur_rk);
    memset(counter, 0, sizeof(counter)); /* IV area shares the key buffer */
    key_set = 1;
    return 0;
}

int aes_set_iv(const uint8_t *iv)
{
    int code;
    if (injected(AES_HOST_SET_IV, &code)) return code;
    memcpy(counter, iv, 16);
    return 0;
}

int aes_encrypt_mode(uint32_t mode, const uint8_t *in, uint8_t *out, uint32_t len)
{
    int code;
    if (injected(AES_HOST_CRYPT, &code)) return code;
    if (len % 16 != 0 || len == 0 || mode > AES_MODE_CFB || !key_set ||
        mode != AES_MODE_CTR) {
        return -1;
    }
    for (uint32_t off = 0; off < len; off += 16) {
        uint8_t ks[16];
        encrypt_block(cur_rk, counter, ks);
        for (int i = 0; i < 16; i++) out[off + i] = in[off + i] ^ ks[i];
        /* increment last 32 bits big-endian, wrap without carry */
        uint32_t c = ((uint32_t)counter[12] << 24) | ((uint32_t)counter[13] << 16) |
                     ((uint32_t)counter[14] << 8) | counter[15];
        if (c == 0xFFFFFFFFu) wrapped = 1;
        c++;
        counter[12] = (uint8_t)(c >> 24); counter[13] = (uint8_t)(c >> 16);
        counter[14] = (uint8_t)(c >> 8);  counter[15] = (uint8_t)c;
    }
    return 0;
}

/* The module must not use the hardware inverse cipher for CTR. */
int aes_decrypt_mode(uint32_t mode, const uint8_t *in, uint8_t *out, uint32_t len)
{
    (void)mode; (void)in; (void)out; (void)len;
    return -99;
}
int aes_encrypt(const uint8_t *in, uint8_t *out, uint32_t len) { (void)in; (void)out; (void)len; return -99; }
int aes_decrypt(const uint8_t *in, uint8_t *out, uint32_t len) { (void)in; (void)out; (void)len; return -99; }
