/* HOST test for vault_keys_create_binding / verify_binding (Batch 1 R2). */
#include "vault_keys.h"
#include "hardware/hkdf.h"
#include "hmac_sha256_reference.h"
#include <stdio.h>
#include <string.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "    failure at line %d: %s\n", __LINE__, #c); return 0; } } while (0)
static uint8_t master[32], master2[32], salt[32], ver[32], ver2[32];
static int unlock(const uint8_t *m, const uint8_t *v)
{
    return vault_keys_unlock(m, 32, salt, 32, v, 32) == 0;
}
static int init(void)
{
    for (int i = 0; i < 32; i++) { master[i] = (uint8_t)(i + 3); master2[i] = (uint8_t)(i + 77); salt[i] = (uint8_t)(200 - i); }
    vault_keys_lock();
    hkdf_host_hmac_reset();
    return vault_keys_create_verifier(master, 32, salt, 32, ver, 32) == 0 &&
           vault_keys_create_verifier(master2, 32, salt, 32, ver2, 32) == 0;
}
static int t_roundtrip(void)
{
    uint8_t ctx[40], tag[32], tag2[32];
    CHECK(init());
    for (int i = 0; i < 40; i++) ctx[i] = (uint8_t)i;
    CHECK(vault_keys_create_binding(ctx, 40, tag, 32) != 0);     /* locked */
    CHECK(unlock(master, ver));
    CHECK(vault_keys_create_binding(ctx, 40, tag, 32) == 0);
    CHECK(vault_keys_create_binding(ctx, 40, tag2, 32) == 0 && memcmp(tag, tag2, 32) == 0);
    CHECK(vault_keys_verify_binding(ctx, 40, tag, 32) == 0);
    ctx[17] ^= 1;
    CHECK(vault_keys_verify_binding(ctx, 40, tag, 32) == VAULT_KEYS_ERR_VERIFY);
    ctx[17] ^= 1;
    tag[31] ^= 0x80;
    CHECK(vault_keys_verify_binding(ctx, 40, tag, 32) == VAULT_KEYS_ERR_VERIFY);
    tag[31] ^= 0x80;
    /* different master secret: same context gives a different tag */
    vault_keys_lock();
    CHECK(vault_keys_verify_binding(ctx, 40, tag, 32) != 0);     /* locked */
    CHECK(unlock(master2, ver2));
    CHECK(vault_keys_verify_binding(ctx, 40, tag, 32) == VAULT_KEYS_ERR_VERIFY);
    vault_keys_lock();
    return 1;
}
static int t_args_and_domain(void)
{
    uint8_t ctx[8] = {1, 2, 3, 4, 5, 6, 7, 8}, tag[32], hm[32];
    const uint8_t *ak; uint32_t akl;
    CHECK(init() && unlock(master, ver));
    CHECK(vault_keys_create_binding(NULL, 8, tag, 32) != 0);
    CHECK(vault_keys_create_binding(ctx, 0, tag, 32) != 0);
    CHECK(vault_keys_create_binding(ctx, 8, NULL, 32) != 0);
    CHECK(vault_keys_create_binding(ctx, 8, tag, 31) != 0);
    CHECK(vault_keys_verify_binding(ctx, 8, NULL, 32) != 0);
    CHECK(vault_keys_verify_binding(ctx, 8, tag, 33) != 0);
    /* the binding tag is not a plain HMAC under the record authentication key */
    CHECK(vault_keys_create_binding(ctx, 8, tag, 32) == 0);
    CHECK(vault_keys_get_authentication_key(&ak, &akl) == 0);
    CHECK(hmac_sha256(ak, akl, ctx, 8, hm) == 0 && memcmp(hm, tag, 32) != 0);
    /* HMAC failure fails closed: tag zeroed, no OK */
    hkdf_host_hmac_fail_next(HKDF_HOST_HMAC_FINAL, -9);
    memset(tag, 0xEE, 32);
    CHECK(vault_keys_create_binding(ctx, 8, tag, 32) != 0);
    for (int i = 0; i < 32; i++) CHECK(tag[i] == 0);
    hkdf_host_hmac_reset();
    vault_keys_lock();
    return 1;
}
int main(void)
{
    int p = 0, n = 2;
    printf("HOST tests: vault_keys metadata binding\n");
    int a = t_roundtrip(); printf("%s: roundtrip, tamper, other secret\n", a ? "PASS" : "FAIL"); p += a;
    a = t_args_and_domain(); printf("%s: arguments, domain separation, HMAC failure\n", a ? "PASS" : "FAIL"); p += a;
    printf("%d/%d tests passed\n", p, n);
    return p == n ? 0 : 1;
}