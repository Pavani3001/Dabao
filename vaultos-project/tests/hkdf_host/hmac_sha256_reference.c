/*
 * Test-only software SHA-256/HMAC-SHA256 backend.
 *
 * This file supplies the SDK HMAC symbols for native HKDF tests. It is not
 * linked into firmware and does not exercise the SCE hardware driver.
 */

#include "hardware/sha.h"
#include "hmac_sha256_reference.h"

#include <string.h>

#define HOST_HMAC_MAGIC 0x484D4143u

static enum hkdf_host_hmac_operation failure_operation;
static uint32_t failure_call;
static int failure_code;
static uint32_t operation_calls[4];

static const uint32_t sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t rotate_right(uint32_t value, uint32_t amount)
{
    return (value >> amount) | (value << (32u - amount));
}

static uint32_t load_be32(const uint8_t *bytes)
{
    return ((uint32_t)bytes[0] << 24) |
           ((uint32_t)bytes[1] << 16) |
           ((uint32_t)bytes[2] << 8) |
           (uint32_t)bytes[3];
}

static void store_be32(uint8_t *bytes, uint32_t value)
{
    bytes[0] = (uint8_t)(value >> 24);
    bytes[1] = (uint8_t)(value >> 16);
    bytes[2] = (uint8_t)(value >> 8);
    bytes[3] = (uint8_t)value;
}

static void sha256_compress(uint32_t state[8], const uint8_t block[64])
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;

    for (uint32_t i = 0; i < 16; i++) {
        w[i] = load_be32(block + i * 4u);
    }
    for (uint32_t i = 16; i < 64; i++) {
        uint32_t s0 = rotate_right(w[i - 15], 7) ^
                      rotate_right(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotate_right(w[i - 2], 17) ^
                      rotate_right(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = state[0];
    b = state[1];
    c = state[2];
    d = state[3];
    e = state[4];
    f = state[5];
    g = state[6];
    h = state[7];

    for (uint32_t i = 0; i < 64; i++) {
        uint32_t sum1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^
                        rotate_right(e, 25);
        uint32_t choice = (e & f) ^ (~e & g);
        uint32_t temp1 = h + sum1 + choice + sha256_k[i] + w[i];
        uint32_t sum0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^
                        rotate_right(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = sum0 + majority;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

static void reference_sha256_init(sha2_stream_t *state)
{
    memset(state, 0, sizeof(*state));
    state->state[0] = 0x6a09e667u;
    state->state[1] = 0xbb67ae85u;
    state->state[2] = 0x3c6ef372u;
    state->state[3] = 0xa54ff53au;
    state->state[4] = 0x510e527fu;
    state->state[5] = 0x9b05688cu;
    state->state[6] = 0x1f83d9abu;
    state->state[7] = 0x5be0cd19u;
}

static void sha256_update(sha2_stream_t *state,
                          const uint8_t *data,
                          uint32_t len)
{
    state->total += len;

    if (state->buf_len > 0) {
        uint32_t take = 64u - state->buf_len;
        if (take > len) {
            take = len;
        }
        memcpy(state->buf + state->buf_len, data, take);
        state->buf_len += take;
        data += take;
        len -= take;
        if (state->buf_len == 64u) {
            sha256_compress(state->state, state->buf);
            state->buf_len = 0;
        }
    }

    while (len >= 64u) {
        sha256_compress(state->state, data);
        data += 64;
        len -= 64;
    }

    if (len > 0) {
        memcpy(state->buf, data, len);
        state->buf_len = len;
    }
}

static void sha256_final(sha2_stream_t *state, uint8_t digest[32])
{
    uint64_t bit_length = state->total * 8u;
    uint32_t used = state->buf_len;

    state->buf[used++] = 0x80u;
    if (used > 56u) {
        memset(state->buf + used, 0, 64u - used);
        sha256_compress(state->state, state->buf);
        used = 0;
    }
    memset(state->buf + used, 0, 56u - used);
    for (uint32_t i = 0; i < 8; i++) {
        state->buf[63u - i] = (uint8_t)(bit_length >> (i * 8u));
    }
    sha256_compress(state->state, state->buf);

    for (uint32_t i = 0; i < 8; i++) {
        store_be32(digest + i * 4u, state->state[i]);
    }
}

static void secure_zero(void *ptr, size_t len)
{
    volatile uint8_t *bytes = (volatile uint8_t *)ptr;

    while (len > 0) {
        *bytes++ = 0;
        len--;
    }
}

static int injected_failure(enum hkdf_host_hmac_operation operation)
{
    int rc;

    operation_calls[operation]++;
    if (failure_operation != operation ||
        operation_calls[operation] != failure_call) {
        return SHA_OK;
    }

    rc = failure_code;
    failure_operation = 0;
    failure_call = 0;
    failure_code = SHA_OK;
    return rc;
}

void hkdf_host_hmac_reset(void)
{
    failure_operation = 0;
    failure_call = 0;
    failure_code = SHA_OK;
    memset(operation_calls, 0, sizeof(operation_calls));
}

void hkdf_host_hmac_fail_next(enum hkdf_host_hmac_operation operation,
                              int error_code)
{
    hkdf_host_hmac_fail_on(operation, operation_calls[operation] + 1,
                           error_code);
}

void hkdf_host_hmac_fail_on(enum hkdf_host_hmac_operation operation,
                            uint32_t call_number,
                            int error_code)
{
    failure_operation = operation;
    failure_call = call_number;
    failure_code = error_code;
}

int hmac_sha256_init(hmac_sha256_ctx_t *ctx,
                     const uint8_t *key,
                     uint32_t key_len)
{
    uint8_t normalized_key[SHA256_BLOCK_SIZE] = {0};
    uint8_t key_digest[SHA256_DIGEST_SIZE];
    uint8_t ipad[SHA256_BLOCK_SIZE];
    int rc = injected_failure(HKDF_HOST_HMAC_INIT);

    if (rc != SHA_OK) {
        return rc;
    }
    if (ctx == NULL || (key_len > 0 && key == NULL)) {
        return SHA_ERR_ARG;
    }

    if (key_len > SHA256_BLOCK_SIZE) {
        sha2_stream_t key_state;
        reference_sha256_init(&key_state);
        sha256_update(&key_state, key, key_len);
        sha256_final(&key_state, key_digest);
        memcpy(normalized_key, key_digest, sizeof(key_digest));
        secure_zero(&key_state, sizeof(key_state));
    } else if (key_len > 0) {
        memcpy(normalized_key, key, key_len);
    }

    memset(ctx, 0, sizeof(*ctx));
    memcpy(ctx->key, normalized_key, sizeof(normalized_key));
    reference_sha256_init(&ctx->s);
    for (uint32_t i = 0; i < SHA256_BLOCK_SIZE; i++) {
        ipad[i] = (uint8_t)(((const uint8_t *)ctx->key)[i] ^ 0x36u);
    }
    sha256_update(&ctx->s, ipad, sizeof(ipad));
    ctx->s.flags = HOST_HMAC_MAGIC;

    secure_zero(normalized_key, sizeof(normalized_key));
    secure_zero(key_digest, sizeof(key_digest));
    secure_zero(ipad, sizeof(ipad));
    return SHA_OK;
}

int hmac_sha256_update(hmac_sha256_ctx_t *ctx,
                       const uint8_t *data,
                       uint32_t len)
{
    int rc = injected_failure(HKDF_HOST_HMAC_UPDATE);

    if (rc != SHA_OK) {
        return rc;
    }
    if (ctx == NULL || ctx->s.flags != HOST_HMAC_MAGIC) {
        return SHA_ERR_STATE;
    }
    if (len == 0) {
        return SHA_OK;
    }
    if (data == NULL) {
        return SHA_ERR_ARG;
    }

    sha256_update(&ctx->s, data, len);
    return SHA_OK;
}

int hmac_sha256_final(hmac_sha256_ctx_t *ctx, uint8_t *mac)
{
    uint8_t inner_digest[SHA256_DIGEST_SIZE];
    uint8_t opad[SHA256_BLOCK_SIZE];
    sha2_stream_t outer;
    int rc = injected_failure(HKDF_HOST_HMAC_FINAL);

    if (rc != SHA_OK) {
        return rc;
    }
    if (ctx == NULL || ctx->s.flags != HOST_HMAC_MAGIC) {
        return SHA_ERR_STATE;
    }
    if (mac == NULL) {
        return SHA_ERR_ARG;
    }

    sha256_final(&ctx->s, inner_digest);
    reference_sha256_init(&outer);
    for (uint32_t i = 0; i < SHA256_BLOCK_SIZE; i++) {
        opad[i] = (uint8_t)(((const uint8_t *)ctx->key)[i] ^ 0x5cu);
    }
    sha256_update(&outer, opad, sizeof(opad));
    sha256_update(&outer, inner_digest, sizeof(inner_digest));
    sha256_final(&outer, mac);

    secure_zero(inner_digest, sizeof(inner_digest));
    secure_zero(opad, sizeof(opad));
    secure_zero(&outer, sizeof(outer));
    secure_zero(ctx, sizeof(*ctx));
    return SHA_OK;
}

int hmac_sha256(const uint8_t *key, uint32_t key_len,
                const uint8_t *msg, uint32_t msg_len,
                uint8_t *mac)
{
    hmac_sha256_ctx_t ctx;
    int rc;

    if (mac == NULL || (msg_len > 0 && msg == NULL)) {
        return SHA_ERR_ARG;
    }

    rc = hmac_sha256_init(&ctx, key, key_len);
    if (rc == SHA_OK) {
        rc = hmac_sha256_update(&ctx, msg, msg_len);
    }
    if (rc == SHA_OK) {
        rc = hmac_sha256_final(&ctx, mac);
    }
    secure_zero(&ctx, sizeof(ctx));
    return rc;
}
