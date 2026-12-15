/*
 * HOST tests for vault_rram_adapter (Milestone 4B). Not hardware validation.
 *
 * The adapter's calls into the SDK RRAM driver are satisfied by recording
 * STUBS defined in this file. They store nothing and touch no hardware; the
 * physical driver (rram.c) is neither compiled nor linked here. The tests
 * prove that the adapter refuses every out-of-bounds, unaligned, zero-length
 * or overflowing access BEFORE it reaches the driver.
 */
#define RRAM_DRIVER_IMPL            /* define the stubs without the guard macros */
#include "hardware/rram.h"
#undef RRAM_DRIVER_IMPL
#include "vault_rram_adapter.h"
#include <stdio.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "    failure at line %d: %s\n", __LINE__, #c); return 0; } } while (0)

static uint32_t read_calls, write_calls, last_read_addr, last_read_len, last_write_addr;
static int stub_write_rc;

/* ---- recording stand-ins for the SDK driver (no hardware) ---- */
void rram_read(uint32_t addr, uint8_t *buf, uint32_t len)
{
    read_calls++;
    last_read_addr = addr;
    last_read_len = len;
    memset(buf, 0x5A, len);
}
int rram_write_page(uint32_t page_addr, const uint8_t *data)
{
    (void)data;
    write_calls++;
    last_write_addr = page_addr;
    return stub_write_rc;
}

static void reset(void)
{
    read_calls = write_calls = last_read_addr = last_read_len = last_write_addr = 0;
    stub_write_rc = 0;
}

#define BASE 0x60210000u
#define END  0x60310000u

static int test_range_checks(void)
{
    static const uint32_t bad_addr[] = {
        0u, 0x60000000u, 0x60060000u, 0x60160000u, 0x60180000u, 0x601A0000u,
        0x601FFFFFu, 0x60200000u, 0x6020FFFFu,
        END, END + 1u, END + 0x1000u, 0x603D9FFFu, 0x603DA000u, 0x603DB000u,
        0x603E0000u, 0x603FFFFFu, 0x60400000u, 0x7FFFFFFFu, 0xFFFFFFE0u, 0xFFFFFFFFu};
    for (size_t i = 0; i < sizeof(bad_addr) / sizeof(bad_addr[0]); i++) {
        CHECK(!vault_rram_adapter_range_ok(bad_addr[i], 1));
        CHECK(!vault_rram_adapter_range_ok(bad_addr[i], 32));
        CHECK(!vault_rram_adapter_page_ok(bad_addr[i] & ~31u));
    }
    CHECK(!vault_rram_adapter_range_ok(BASE, 0));                /* zero length */
    CHECK(!vault_rram_adapter_range_ok(BASE - 1u, 2));           /* straddles the start */
    CHECK(!vault_rram_adapter_range_ok(END - 1u, 2));            /* straddles the end */
    CHECK(!vault_rram_adapter_range_ok(BASE, 0x100001u));        /* one byte too long */
    CHECK(!vault_rram_adapter_range_ok(BASE, 0xFFFFFFFFu));      /* overflow-sized */
    CHECK(!vault_rram_adapter_range_ok(0xFFFFFFF0u, 0x20u));     /* wraps past 2^32 */
    CHECK(vault_rram_adapter_range_ok(BASE, 1));
    CHECK(vault_rram_adapter_range_ok(END - 1u, 1));
    CHECK(vault_rram_adapter_range_ok(BASE, 0x100000u));         /* the whole interval */
    CHECK(vault_rram_adapter_range_ok(END - 32u, 32));
    /* pages */
    CHECK(vault_rram_adapter_page_ok(BASE));
    CHECK(vault_rram_adapter_page_ok(END - 32u));
    CHECK(!vault_rram_adapter_page_ok(END - 16u));               /* unaligned, crosses END */
    CHECK(!vault_rram_adapter_page_ok(BASE + 1u));
    CHECK(!vault_rram_adapter_page_ok(BASE + 31u));
    CHECK(!vault_rram_adapter_page_ok(END));
    CHECK(!vault_rram_adapter_page_ok(BASE - 32u));
    return 1;
}

static int test_exhaustive_page_sweep(void)
{
    /* Every page of the whole 4 MiB RRAM: the adapter reaches the driver
     * stub for exactly the pages inside [BASE, END), and no others. */
    uint8_t page[32] = {0};
    uint32_t allowed = 0, reached = 0;
    reset();
    for (uint32_t a = 0x60000000u; a < 0x60400000u; a += 32u) {
        int inside = (a >= BASE && a < END);
        uint32_t before = write_calls;
        int rc = vault_rram_adapter_write_page(NULL, a, page);
        if (inside) {
            allowed++;
            CHECK(rc == 0 && write_calls == before + 1 && last_write_addr == a);
            reached++;
        } else {
            CHECK(rc == -1 && write_calls == before);            /* driver never called */
        }
    }
    CHECK(allowed == 0x100000u / 32u && reached == allowed && write_calls == allowed);
    /* reads: every 4 KiB boundary and its neighbours across all 4 MiB */
    reset();
    {
        uint8_t b[64];
        for (uint32_t a = 0x60000000u; a < 0x60400000u; a += 0x1000u) {
            static const int32_t d[] = {-32, -1, 0, 1, 31};
            for (size_t k = 0; k < sizeof(d) / sizeof(d[0]); k++) {
                uint32_t addr = a + (uint32_t)d[k];
                uint32_t before = read_calls;
                int rc = vault_rram_adapter_read(NULL, addr, b, 32);
                int ok = (addr >= BASE && addr < END && 32u <= END - addr);
                CHECK((rc == 0) == ok);
                CHECK(read_calls == before + (ok ? 1u : 0u));
            }
        }
    }
    return 1;
}

static int test_callbacks(void)
{
    uint8_t page[32] = {0}, buf[64];
    vault_store_backend_t be;
    reset();
    /* NULL buffers and bad ranges never reach the driver */
    CHECK(vault_rram_adapter_read(NULL, BASE, NULL, 8) == -1);
    CHECK(vault_rram_adapter_read(NULL, BASE, buf, 0) == -1);
    CHECK(vault_rram_adapter_write_page(NULL, BASE, NULL) == -1);
    CHECK(vault_rram_adapter_write_page(NULL, BASE + 4u, page) == -1);
    CHECK(vault_rram_adapter_read(NULL, 0x603DA000u, buf, 1) == -1);
    CHECK(vault_rram_adapter_write_page(NULL, 0x603DA000u, page) == -1);
    CHECK(read_calls == 0 && write_calls == 0);
    /* accepted accesses reach the driver with the exact arguments */
    CHECK(vault_rram_adapter_read(NULL, BASE + 40u, buf, 17) == 0);
    CHECK(read_calls == 1 && last_read_addr == BASE + 40u && last_read_len == 17);
    CHECK(vault_rram_adapter_write_page(NULL, BASE + 64u, page) == 0);
    CHECK(write_calls == 1 && last_write_addr == BASE + 64u);
    /* driver return codes map to the store's backend contract */
    stub_write_rc = 0;  CHECK(vault_rram_adapter_write_page(NULL, BASE, page) == 0);
    stub_write_rc = -2; CHECK(vault_rram_adapter_write_page(NULL, BASE, page) == -2);
    stub_write_rc = -1; CHECK(vault_rram_adapter_write_page(NULL, BASE, page) == -1);
    stub_write_rc = -9; CHECK(vault_rram_adapter_write_page(NULL, BASE, page) == -1);
    /* building the backend descriptor touches no hardware */
    reset();
    memset(&be, 0, sizeof(be));
    CHECK(vault_rram_adapter_get_backend(&be) == 0);
    CHECK(be.ctx == NULL && be.read == vault_rram_adapter_read &&
          be.write_page == vault_rram_adapter_write_page);
    CHECK(vault_rram_adapter_get_backend(NULL) == -1);
    CHECK(read_calls == 0 && write_calls == 0);
    return 1;
}

static int test_limits_match_storage_layout(void)
{
    CHECK(VAULT_RRAM_ADAPTER_BASE == VAULT_STORE_CELL_AREA_BASE);
    CHECK(VAULT_RRAM_ADAPTER_END == VAULT_STORE_CELL_AREA_END);
    CHECK(VAULT_RRAM_ADAPTER_END <= RRAM_USER_TOP);
    CHECK(VAULT_RRAM_ADAPTER_BASE >= RRAM_USER_BASE + 0xA0000UL);
    CHECK(VAULT_RRAM_ADAPTER_END - VAULT_RRAM_ADAPTER_BASE ==
          (2u + VAULT_STORE_MAX_SLOTS * VAULT_STORE_CELLS_PER_SLOT) * VAULT_STORE_CELL_SIZE);
    return 1;
}

static int run(const char *name, int (*t)(void))
{
    if (!t()) { fprintf(stderr, "FAIL: %s\n", name); return 0; }
    printf("PASS: %s\n", name);
    return 1;
}

int main(void)
{
    int p = 0, n = 0;
#define T(name, fn) do { n++; p += run(name, fn); } while (0)
    printf("HOST tests for the RRAM adapter (driver is a recording stub)\n");
    T("range and page checks", test_range_checks);
    T("exhaustive page sweep over all 4 MiB", test_exhaustive_page_sweep);
    T("callbacks, return mapping, backend descriptor", test_callbacks);
    T("limits match storage layout and SDK limits", test_limits_match_storage_layout);
    printf("%d/%d tests passed\n", p, n);
    return p == n ? 0 : 1;
}
