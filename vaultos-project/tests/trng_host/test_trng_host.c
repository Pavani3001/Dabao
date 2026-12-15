#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Keep this translation unit independent of target-only SDK definitions. */
#define _BAO_STDLIB_H
#define _BAO_PLATFORM_H
#define _HARDWARE_REGS_ADDRESSMAP_H
#define _HARDWARE_REGS_SCE_H
#define SEVS_RUNTIME_H

/* Milestone 4G: caller propagation uses the real vault_record over the real
 * TRNG driver (below) and the existing host AES/HMAC references. */
#include "vault_record.h"
#include "vault_keys.h"
#include "aes_reference.h"
#include "hmac_sha256_reference.h"

enum fifo_operation {
    FIFO_OP_CLEAR,
    FIFO_OP_DISABLE,
    FIFO_OP_ENABLE
};

enum fifo_mode {
    FIFO_MODE_SHORT,
    FIFO_MODE_READY
};

enum clock_mode {
    CLOCK_MODE_STILL,
    CLOCK_MODE_TIMEOUT
};

enum trng_ar_event {
    TRNG_AR_EVENT_START,
    TRNG_AR_EVENT_STOP,
    TRNG_AR_EVENT_OTHER
};

enum mock_event {
    MOCK_EVENT_FIFO_CLEAR,
    MOCK_EVENT_TRNG_START,
    MOCK_EVENT_TRNG_STOP,
    MOCK_EVENT_TRNG_OTHER,
    MOCK_EVENT_FIFO_DISABLE,
    MOCK_EVENT_FIFO_ENABLE
};

#define MOCK_HISTORY_CAPACITY 32

static volatile uint32_t mock_trng_crsrc;
static volatile uint32_t mock_trng_crana;
static volatile uint32_t mock_trng_postproc;
static volatile uint32_t mock_trng_opt;
static volatile uint32_t mock_trng_ar_value;
static volatile uint32_t mock_trng_chain0;
static volatile uint32_t mock_trng_chain1;
static volatile uint32_t mock_rng_buffer_words[8];
static volatile uint32_t *mock_rng_buffer = mock_rng_buffer_words;
static volatile uint32_t mock_fifo_enable;
static volatile uint32_t mock_fifo_clear;

static volatile uint32_t mock_fifo_queries;
static volatile uint32_t mock_millis_calls;
static uint32_t mock_requested_count;
static uint32_t mock_ready_query;
static uint32_t mock_partial_count;
static enum fifo_mode mock_fifo_mode;
static enum clock_mode mock_clock_mode;
static enum fifo_operation mock_fifo_operations[MOCK_HISTORY_CAPACITY];
static size_t mock_fifo_operation_count;
static enum trng_ar_event mock_trng_ar_history[MOCK_HISTORY_CAPACITY];
static size_t mock_trng_ar_history_count;
static enum mock_event mock_event_history[MOCK_HISTORY_CAPACITY];
static size_t mock_event_history_count;
static int mock_trng_ar_write_pending;

static void record_event(enum mock_event event)
{
    if (mock_event_history_count < MOCK_HISTORY_CAPACITY) {
        mock_event_history[mock_event_history_count++] = event;
    }
}

static void record_fifo_operation(enum fifo_operation operation)
{
    if (mock_fifo_operation_count < MOCK_HISTORY_CAPACITY) {
        mock_fifo_operations[mock_fifo_operation_count++] = operation;
    }
}

static volatile uint32_t *mock_trng_ar_register(void)
{
    mock_trng_ar_write_pending = 1;
    return &mock_trng_ar_value;
}

/*
 * TRNG_AR is an lvalue in the production driver. Capture its volatile store
 * at the next mock hook; timeout returns are flushed by the test after return.
 */
static void capture_pending_trng_ar_write(void)
{
    uint32_t value;
    enum trng_ar_event ar_event;
    enum mock_event event;

    if (!mock_trng_ar_write_pending) {
        return;
    }

    value = mock_trng_ar_value;
    if (value == 0x5Au) {
        ar_event = TRNG_AR_EVENT_START;
        event = MOCK_EVENT_TRNG_START;
    } else if (value == 0xA5u) {
        ar_event = TRNG_AR_EVENT_STOP;
        event = MOCK_EVENT_TRNG_STOP;
    } else {
        ar_event = TRNG_AR_EVENT_OTHER;
        event = MOCK_EVENT_TRNG_OTHER;
    }

    if (mock_trng_ar_history_count < MOCK_HISTORY_CAPACITY) {
        mock_trng_ar_history[mock_trng_ar_history_count++] = ar_event;
    }
    record_event(event);
    mock_trng_ar_write_pending = 0;
}

static uint32_t mock_fifo5_count(void)
{
    capture_pending_trng_ar_write();
    mock_fifo_queries++;
    if (mock_fifo_mode == FIFO_MODE_READY &&
        mock_fifo_queries >= mock_ready_query) {
        return mock_requested_count;
    }
    return mock_partial_count;
}

static void mock_fifo5_clear(void)
{
    mock_fifo_clear = 0x0000FF05u;
    record_fifo_operation(FIFO_OP_CLEAR);
    record_event(MOCK_EVENT_FIFO_CLEAR);
}

static void mock_fifo5_disable(void)
{
    capture_pending_trng_ar_write();
    mock_fifo_enable &= ~0x20u;
    record_fifo_operation(FIFO_OP_DISABLE);
    record_event(MOCK_EVENT_FIFO_DISABLE);
}

static void mock_fifo5_enable(void)
{
    mock_fifo_enable |= 0x20u;
    record_fifo_operation(FIFO_OP_ENABLE);
    record_event(MOCK_EVENT_FIFO_ENABLE);
}

static void mock_memory_fence(void)
{
    capture_pending_trng_ar_write();
}

static uint64_t millis(void)
{
    mock_millis_calls++;
    if (mock_clock_mode == CLOCK_MODE_TIMEOUT && mock_millis_calls > 1) {
        return 1001;
    }
    return 0;
}

#define TRNG_CRSRC mock_trng_crsrc
#define TRNG_CRANA mock_trng_crana
#define TRNG_POSTPROC mock_trng_postproc
#define TRNG_OPT mock_trng_opt
#define TRNG_AR (*mock_trng_ar_register())
#define TRNG_CHAIN0 mock_trng_chain0
#define TRNG_CHAIN1 mock_trng_chain1
#define RNG_BUF_B mock_rng_buffer
#define FIFO5_ENABLE() mock_fifo5_enable()
#define FIFO5_DISABLE() mock_fifo5_disable()
#define FIFO5_CLEAR() mock_fifo5_clear()
#define FIFO5_COUNT() mock_fifo5_count()
#define memory_fence() mock_memory_fence()
#define SEVS_ASSERT(expression) ((void)(expression))
#define SEVS_INVARIANT(expression) ((void)(expression))
#define SEVS_REQUIRE_NOT_NULL(pointer) ((void)(pointer))

/* Compile the production implementation itself, not a test copy. */
#include "trng.c"

static void reset_mocks(enum fifo_mode fifo_mode,
                        enum clock_mode clock_mode,
                        uint32_t requested_count,
                        uint32_t ready_query)
{
    size_t i;

    trng_init();                      /* required since 4G; its mock events are cleared below */
    mock_trng_crsrc = 0;
    mock_trng_crana = 0;
    mock_trng_postproc = 0;
    mock_trng_opt = 0;
    mock_trng_ar_value = 0;
    mock_trng_chain0 = 0;
    mock_trng_chain1 = 0;
    mock_fifo_enable = 0;
    mock_fifo_clear = 0;
    mock_fifo_queries = 0;
    mock_millis_calls = 0;
    mock_requested_count = requested_count;
    mock_ready_query = ready_query;
    mock_partial_count = 0;
    mock_fifo_mode = fifo_mode;
    mock_clock_mode = clock_mode;
    mock_fifo_operation_count = 0;
    mock_trng_ar_history_count = 0;
    mock_event_history_count = 0;
    mock_trng_ar_write_pending = 0;
    mock_rng_buffer = mock_rng_buffer_words;

    for (i = 0; i < MOCK_HISTORY_CAPACITY; i++) {
        mock_fifo_operations[i] = FIFO_OP_CLEAR;
        mock_trng_ar_history[i] = TRNG_AR_EVENT_OTHER;
        mock_event_history[i] = MOCK_EVENT_TRNG_OTHER;
    }
    for (i = 0; i < sizeof(mock_rng_buffer_words) /
                        sizeof(mock_rng_buffer_words[0]); i++) {
        mock_rng_buffer_words[i] = 0xA5000000u + (uint32_t)i;
    }
}

static int fifo_operations_are(const enum fifo_operation *expected,
                              size_t expected_count)
{
    size_t i;

    if (mock_fifo_operation_count != expected_count) {
        return 0;
    }
    for (i = 0; i < expected_count; i++) {
        if (mock_fifo_operations[i] != expected[i]) {
            return 0;
        }
    }
    return 1;
}

static int trng_ar_history_is(const enum trng_ar_event *expected,
                              size_t expected_count)
{
    size_t i;

    if (mock_trng_ar_history_count != expected_count) {
        return 0;
    }
    for (i = 0; i < expected_count; i++) {
        if (mock_trng_ar_history[i] != expected[i]) {
            return 0;
        }
    }
    return 1;
}

static int event_history_is(const enum mock_event *expected,
                            size_t expected_count)
{
    size_t i;

    if (mock_event_history_count != expected_count) {
        return 0;
    }
    for (i = 0; i < expected_count; i++) {
        if (mock_event_history[i] != expected[i]) {
            return 0;
        }
    }
    return 1;
}

#define TEST_CHECK(passed, condition)                                      \
    do {                                                                   \
        if (!(condition)) {                                                \
            fprintf(stderr, "    check failed at line %d: %s\n",          \
                    __LINE__, #condition);                                \
            (passed) = 0;                                                  \
        }                                                                  \
    } while (0)

static int test_success_after_polling(void)
{
    static const enum fifo_operation expected[] = {
        FIFO_OP_CLEAR, FIFO_OP_DISABLE, FIFO_OP_ENABLE
    };
    static const enum trng_ar_event expected_ar[] = {
        TRNG_AR_EVENT_START, TRNG_AR_EVENT_STOP
    };
    static const enum mock_event expected_events[] = {
        MOCK_EVENT_FIFO_CLEAR, MOCK_EVENT_TRNG_START, MOCK_EVENT_TRNG_STOP,
        MOCK_EVENT_FIFO_DISABLE, MOCK_EVENT_FIFO_ENABLE
    };
    uint32_t output[4] = {0, 0, 0, 0xDEADBEEFu};
    int result;
    int passed;

    reset_mocks(FIFO_MODE_READY, CLOCK_MODE_STILL, 3, 4);
    result = trng_generate(output, 3);
    capture_pending_trng_ar_write();
    passed = result == 0 &&
             output[0] == 0xA5000000u &&
             output[1] == 0xA5000001u &&
             output[2] == 0xA5000002u &&
             output[3] == 0xDEADBEEFu &&
             mock_fifo_queries == 5 &&
             mock_fifo_clear == 0x0000FF05u &&
             mock_fifo_enable == 0x20u &&
             mock_trng_ar_value == 0xA5u &&
             fifo_operations_are(expected, sizeof(expected) / sizeof(expected[0])) &&
             trng_ar_history_is(expected_ar, sizeof(expected_ar) / sizeof(expected_ar[0])) &&
             event_history_is(expected_events, sizeof(expected_events) / sizeof(expected_events[0]));
    printf("%s: successful generation after polling\n",
           passed ? "PASS" : "FAIL");
    return passed;
}

static int test_timeout_with_partial_fifo(void)
{
    static const enum fifo_operation expected[] = {FIFO_OP_CLEAR};
    static const enum trng_ar_event expected_ar[] = {
        TRNG_AR_EVENT_START, TRNG_AR_EVENT_STOP
    };
    static const enum mock_event expected_events[] = {
        MOCK_EVENT_FIFO_CLEAR, MOCK_EVENT_TRNG_START, MOCK_EVENT_TRNG_STOP
    };
    uint32_t output[2] = {0x11223344u, 0x55667788u};
    int result;
    int passed;

    reset_mocks(FIFO_MODE_SHORT, CLOCK_MODE_TIMEOUT, 2, 0);
    mock_partial_count = 1;
    result = trng_generate(output, 2);
    capture_pending_trng_ar_write();
    passed = result == -2 &&
             output[0] == 0x11223344u &&
             output[1] == 0x55667788u &&
             mock_trng_ar_value == 0xA5u &&
             mock_millis_calls == 2 &&
             mock_fifo_queries == 1 &&
             fifo_operations_are(expected, sizeof(expected) / sizeof(expected[0])) &&
             trng_ar_history_is(expected_ar, sizeof(expected_ar) / sizeof(expected_ar[0])) &&
             event_history_is(expected_events, sizeof(expected_events) / sizeof(expected_events[0]));
    printf("%s: timeout with partial FIFO preserves output and issues stop\n",
           passed ? "PASS" : "FAIL");
    return passed;
}

static int run_iteration_limit_guard_child(void)
{
    /* 4G: the generator is now stopped on this path too (it used to be left running). */
    static const enum trng_ar_event expected_ar[] = {
        TRNG_AR_EVENT_START, TRNG_AR_EVENT_STOP
    };
    static const enum mock_event expected_events[] = {
        MOCK_EVENT_FIFO_CLEAR, MOCK_EVENT_TRNG_START, MOCK_EVENT_TRNG_STOP
    };
    SYSTEM_INFO system_info;
    uint32_t output[2] = {0x11223344u, 0x55667788u};
    int result;
    int passed;
    void *no_access_page;

    GetSystemInfo(&system_info);
    no_access_page = VirtualAlloc(NULL, system_info.dwPageSize,
                                  MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    if (no_access_page == NULL) {
        return 10;
    }

    reset_mocks(FIFO_MODE_SHORT, CLOCK_MODE_STILL, 2, 0);
    mock_partial_count = 1;
    mock_rng_buffer = (volatile uint32_t *)no_access_page;
    result = trng_generate(output, 2);
    capture_pending_trng_ar_write();
    passed = result == -2 &&
             output[0] == 0x11223344u &&
             output[1] == 0x55667788u &&
             mock_fifo_queries == 10000001u &&
             mock_millis_calls == 10000001u &&
             trng_ar_history_is(expected_ar, sizeof(expected_ar) / sizeof(expected_ar[0])) &&
             event_history_is(expected_events, sizeof(expected_events) / sizeof(expected_events[0])) &&
             fifo_operations_are((const enum fifo_operation[]){FIFO_OP_CLEAR}, 1);

    VirtualFree(no_access_page, 0, MEM_RELEASE);
    return passed ? 0 : 11;
}

static int test_iteration_limit_exhaustion(void)
{
    char executable[MAX_PATH];
    char command_line[MAX_PATH + 32];
    DWORD length;
    STARTUPINFOA startup_info;
    PROCESS_INFORMATION process_info;
    DWORD child_exit_code = 1;
    int passed = 0;

    length = GetModuleFileNameA(NULL, executable, MAX_PATH);
    if (length == 0 || length >= MAX_PATH ||
        snprintf(command_line, sizeof(command_line),
                 "\"%s\" --iteration-limit-guard-child", executable) < 0) {
        printf("FAIL: unable to launch protected-buffer probe\n");
        return 0;
    }

    memset(&startup_info, 0, sizeof(startup_info));
    startup_info.cb = sizeof(startup_info);
    memset(&process_info, 0, sizeof(process_info));
    if (CreateProcessA(executable, command_line, NULL, NULL, FALSE,
                       CREATE_NO_WINDOW, NULL, NULL,
                       &startup_info, &process_info)) {
        WaitForSingleObject(process_info.hProcess, INFINITE);
        if (GetExitCodeProcess(process_info.hProcess, &child_exit_code)) {
            passed = child_exit_code == 0;
        }
        CloseHandle(process_info.hThread);
        CloseHandle(process_info.hProcess);
    }

    printf("%s: iteration-limit exhaustion returns -2, preserves output, "
           "stops the generator, and does not read RNG buffer\n", passed ? "PASS" : "FAIL");
    return passed;
}

static int test_immediate_success_regression(void)
{
    static const enum fifo_operation expected[] = {
        FIFO_OP_CLEAR, FIFO_OP_DISABLE, FIFO_OP_ENABLE
    };
    static const enum trng_ar_event expected_ar[] = {
        TRNG_AR_EVENT_START, TRNG_AR_EVENT_STOP
    };
    static const enum mock_event expected_events[] = {
        MOCK_EVENT_FIFO_CLEAR, MOCK_EVENT_TRNG_START, MOCK_EVENT_TRNG_STOP,
        MOCK_EVENT_FIFO_DISABLE, MOCK_EVENT_FIFO_ENABLE
    };
    uint32_t output[2] = {0, 0};
    int result;
    int passed;

    reset_mocks(FIFO_MODE_READY, CLOCK_MODE_STILL, 2, 1);
    result = trng_generate(output, 2);
    capture_pending_trng_ar_write();
    passed = result == 0 &&
             output[0] == 0xA5000000u &&
             output[1] == 0xA5000001u &&
             mock_fifo_queries == 2 &&
             mock_fifo_clear == 0x0000FF05u &&
             mock_fifo_enable == 0x20u &&
             mock_trng_ar_value == 0xA5u &&
             fifo_operations_are(expected, sizeof(expected) / sizeof(expected[0])) &&
             trng_ar_history_is(expected_ar, sizeof(expected_ar) / sizeof(expected_ar[0])) &&
             event_history_is(expected_events, sizeof(expected_events) / sizeof(expected_events[0]));
    printf("%s: immediate-success regression and exact FIFO controls\n",
           passed ? "PASS" : "FAIL");
    return passed;
}

static int test_invalid_arguments(void)
{
    uint32_t output[1] = {0xCAFEBABEu};
    int passed = 1;
    int zero_result;
    int oversized_result;

    reset_mocks(FIFO_MODE_SHORT, CLOCK_MODE_STILL, 1, 0);
    zero_result = trng_generate(output, 0);
    oversized_result = trng_generate(output, 257);
    TEST_CHECK(passed, zero_result == -1);
    TEST_CHECK(passed, oversized_result == -1);
    TEST_CHECK(passed, output[0] == 0xCAFEBABEu);
    TEST_CHECK(passed, mock_fifo_queries == 0);
    TEST_CHECK(passed, mock_fifo_operation_count == 0);
    TEST_CHECK(passed, mock_trng_ar_history_count == 0);

    printf("%s: invalid word counts return -1 "
           "(assertions are stubbed; target assertion behavior is untested)\n",
           passed ? "PASS" : "FAIL");
    return passed;
}

static int test_repeated_call_after_failure(void)
{
    static const enum fifo_operation expected_fifo[] = {
        FIFO_OP_CLEAR, FIFO_OP_CLEAR, FIFO_OP_DISABLE, FIFO_OP_ENABLE
    };
    static const enum trng_ar_event expected_ar[] = {
        TRNG_AR_EVENT_START, TRNG_AR_EVENT_STOP,
        TRNG_AR_EVENT_START, TRNG_AR_EVENT_STOP
    };
    static const enum mock_event expected_events[] = {
        MOCK_EVENT_FIFO_CLEAR, MOCK_EVENT_TRNG_START, MOCK_EVENT_TRNG_STOP,
        MOCK_EVENT_FIFO_CLEAR, MOCK_EVENT_TRNG_START, MOCK_EVENT_TRNG_STOP,
        MOCK_EVENT_FIFO_DISABLE, MOCK_EVENT_FIFO_ENABLE
    };
    uint32_t failed_output[2] = {0x11223344u, 0x55667788u};
    uint32_t successful_output[2] = {0, 0};
    int first_result;
    int second_result;
    int passed;

    reset_mocks(FIFO_MODE_SHORT, CLOCK_MODE_TIMEOUT, 2, 0);
    mock_partial_count = 1;
    first_result = trng_generate(failed_output, 2);
    capture_pending_trng_ar_write();

    mock_fifo_mode = FIFO_MODE_READY;
    mock_clock_mode = CLOCK_MODE_STILL;
    mock_requested_count = 2;
    mock_ready_query = 1;
    mock_partial_count = 0;
    mock_fifo_queries = 0;
    mock_millis_calls = 0;
    second_result = trng_generate(successful_output, 2);
    capture_pending_trng_ar_write();

    passed = first_result == -2 &&
             failed_output[0] == 0x11223344u &&
             failed_output[1] == 0x55667788u &&
             second_result == 0 &&
             successful_output[0] == 0xA5000000u &&
             successful_output[1] == 0xA5000001u &&
             fifo_operations_are(expected_fifo,
                                 sizeof(expected_fifo) / sizeof(expected_fifo[0])) &&
             trng_ar_history_is(expected_ar, sizeof(expected_ar) / sizeof(expected_ar[0])) &&
             event_history_is(expected_events, sizeof(expected_events) / sizeof(expected_events[0])) &&
             mock_event_history[3] == MOCK_EVENT_FIFO_CLEAR &&
             mock_event_history[4] == MOCK_EVENT_TRNG_START;
    printf("%s: repeated call clears FIFO before restarting after failure "
           "(host mock only)\n", passed ? "PASS" : "FAIL");
    return passed;
}

/* ===================== Milestone 4G additions =====================
 * HOST SIMULATION ONLY. The mocks above replace the TRNG registers and FIFO.
 * Nothing here says anything about the real entropy source or its quality;
 * words such as 0xA5000000+i are fixed test patterns, not random data. */

static uint8_t g_master[32], g_salt[32], g_verifier[32];
static uint8_t g_plain[16], g_record[16 + VAULT_RECORD_OVERHEAD + 8];

static int unlock_for_caller_tests(void)
{
    for (int i = 0; i < 32; i++) {
        g_master[i] = (uint8_t)(0x31 + i);
        g_salt[i] = (uint8_t)(0xA7 - i);
    }
    for (int i = 0; i < 16; i++) g_plain[i] = (uint8_t)(i + 1);
    vault_keys_lock();
    hkdf_host_hmac_reset();
    aes_host_reset();
    return vault_keys_create_verifier(g_master, 32, g_salt, 32, g_verifier, 32) == 0 &&
           vault_keys_unlock(g_master, 32, g_salt, 32, g_verifier, 32) == 0;
}

static int record_is_zero(uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) if (g_record[i] != 0) return 0;
    return 1;
}

/* Must run before anything calls trng_init(): the ready flag starts at 0. */
static int test_generate_before_init(void)
{
    uint32_t output[3] = {0x11223344u, 0x55667788u, 0x99AABBCCu};
    uint32_t rlen = 77;
    int passed = 1;
    int rc;

    rc = trng_generate(output, 3);
    capture_pending_trng_ar_write();
    TEST_CHECK(passed, rc == TRNG_ERR_NOT_INIT);
    TEST_CHECK(passed, output[0] == 0x11223344u && output[1] == 0x55667788u &&
                       output[2] == 0x99AABBCCu);
    /* refused before any hardware access */
    TEST_CHECK(passed, mock_fifo_queries == 0 && mock_millis_calls == 0);
    TEST_CHECK(passed, mock_fifo_operation_count == 0 && mock_trng_ar_history_count == 0);
    TEST_CHECK(passed, mock_trng_postproc == 0 && mock_trng_opt == 0);
    /* the invalid-count error is reported first, whatever the init state */
    TEST_CHECK(passed, trng_generate(output, 0) == TRNG_ERR_ARG);
    TEST_CHECK(passed, trng_generate(output, 257) == TRNG_ERR_ARG);
    TEST_CHECK(passed, trng_random() == 0);                       /* documented: 0 on failure */

    /* the real vault_record must turn that into its RANDOM error, without
     * using the AES engine or leaving ciphertext behind */
    TEST_CHECK(passed, unlock_for_caller_tests());
    memset(g_record, 0xEE, sizeof(g_record));
    rc = vault_record_encrypt(g_plain, 16, g_record, sizeof(g_record), &rlen);
    TEST_CHECK(passed, rc == VAULT_RECORD_ERR_RANDOM && rlen == 0);
    TEST_CHECK(passed, record_is_zero(16 + VAULT_RECORD_OVERHEAD));
    TEST_CHECK(passed, aes_host_calls(AES_HOST_SET_KEY) == 0);
    TEST_CHECK(passed, mock_fifo_queries == 0 && mock_trng_ar_history_count == 0);
    vault_keys_lock();

    printf("%s: generation before trng_init fails closed, no hardware access, "
           "caller sees RANDOM (host simulation)\n", passed ? "PASS" : "FAIL");
    return passed;
}

static int test_init_semantics(void)
{
    static const enum fifo_operation one[] = {FIFO_OP_ENABLE};
    static const enum fifo_operation two[] = {FIFO_OP_ENABLE, FIFO_OP_ENABLE};
    uint32_t output[2] = {0, 0};
    int passed = 1;

    reset_mocks(FIFO_MODE_READY, CLOCK_MODE_STILL, 2, 1);
    mock_fifo_enable = 0;
    mock_fifo_operation_count = 0;
    trng_init();
    TEST_CHECK(passed, mock_fifo_enable == 0x20u);                /* only the FIFO-5 enable bit */
    TEST_CHECK(passed, fifo_operations_are(one, 1));
    TEST_CHECK(passed, mock_trng_ar_history_count == 0 && mock_fifo_queries == 0);
    TEST_CHECK(passed, mock_trng_postproc == 0 && mock_trng_opt == 0);   /* generator not configured */
    trng_init();                                                  /* repeated init is harmless */
    TEST_CHECK(passed, mock_fifo_enable == 0x20u);
    TEST_CHECK(passed, fifo_operations_are(two, 2));
    TEST_CHECK(passed, trng_generate(output, 2) == 0);
    TEST_CHECK(passed, output[0] == 0xA5000000u && output[1] == 0xA5000001u);
    printf("%s: trng_init sets only the enable bit and is repeatable (host simulation)\n",
           passed ? "PASS" : "FAIL");
    return passed;
}

static int test_degenerate_output_rejected(void)
{
    static const enum fifo_operation expected_fifo[] = {FIFO_OP_CLEAR, FIFO_OP_DISABLE, FIFO_OP_ENABLE};
    static const enum trng_ar_event expected_ar[] = {TRNG_AR_EVENT_START, TRNG_AR_EVENT_STOP};
    uint32_t output[8];
    int passed = 1;

    /* a request of 4 identical words: rejected, output zeroed, generator stopped, FIFO cycled */
    reset_mocks(FIFO_MODE_READY, CLOCK_MODE_STILL, 4, 1);
    for (int i = 0; i < 8; i++) mock_rng_buffer_words[i] = 0x12345678u;
    memset(output, 0xEE, sizeof(output));
    TEST_CHECK(passed, trng_generate(output, 4) == TRNG_ERR_DEGENERATE);
    capture_pending_trng_ar_write();
    TEST_CHECK(passed, output[0] == 0 && output[1] == 0 && output[2] == 0 && output[3] == 0);
    TEST_CHECK(passed, output[4] == 0xEEEEEEEEu);                 /* nothing beyond the request */
    TEST_CHECK(passed, fifo_operations_are(expected_fifo, 3));
    TEST_CHECK(passed, trng_ar_history_is(expected_ar, 2));

    /* single words: all zeros and all ones are rejected, others pass */
    reset_mocks(FIFO_MODE_READY, CLOCK_MODE_STILL, 1, 1);
    mock_rng_buffer_words[0] = 0x00000000u;
    output[0] = 0xEEEEEEEEu;
    TEST_CHECK(passed, trng_generate(output, 1) == TRNG_ERR_DEGENERATE && output[0] == 0);
    reset_mocks(FIFO_MODE_READY, CLOCK_MODE_STILL, 1, 1);
    mock_rng_buffer_words[0] = 0xFFFFFFFFu;
    TEST_CHECK(passed, trng_generate(output, 1) == TRNG_ERR_DEGENERATE && output[0] == 0);
    reset_mocks(FIFO_MODE_READY, CLOCK_MODE_STILL, 1, 1);
    mock_rng_buffer_words[0] = 0x00000001u;
    TEST_CHECK(passed, trng_generate(output, 1) == 0 && output[0] == 1u);
    reset_mocks(FIFO_MODE_READY, CLOCK_MODE_STILL, 1, 1);
    mock_rng_buffer_words[0] = 0x80000000u;
    TEST_CHECK(passed, trng_generate(output, 1) == 0 && output[0] == 0x80000000u);

    /* two words: identical rejected, different accepted, even if one is 0 */
    reset_mocks(FIFO_MODE_READY, CLOCK_MODE_STILL, 2, 1);
    mock_rng_buffer_words[0] = 7; mock_rng_buffer_words[1] = 7;
    TEST_CHECK(passed, trng_generate(output, 2) == TRNG_ERR_DEGENERATE && output[0] == 0 && output[1] == 0);
    reset_mocks(FIFO_MODE_READY, CLOCK_MODE_STILL, 2, 1);
    mock_rng_buffer_words[0] = 7; mock_rng_buffer_words[1] = 8;
    TEST_CHECK(passed, trng_generate(output, 2) == 0 && output[0] == 7 && output[1] == 8);
    reset_mocks(FIFO_MODE_READY, CLOCK_MODE_STILL, 2, 1);
    mock_rng_buffer_words[0] = 0; mock_rng_buffer_words[1] = 0xFFFFFFFFu;
    TEST_CHECK(passed, trng_generate(output, 2) == 0);
    /* only the last of 8 words differs: still accepted */
    reset_mocks(FIFO_MODE_READY, CLOCK_MODE_STILL, 8, 1);
    for (int i = 0; i < 8; i++) mock_rng_buffer_words[i] = 0x55u;
    mock_rng_buffer_words[7] = 0x56u;
    TEST_CHECK(passed, trng_generate(output, 8) == 0 && output[7] == 0x56u);

    printf("%s: degenerate (stuck) output is rejected and cleared; this is a gross screen "
           "only, not a health test (host simulation)\n", passed ? "PASS" : "FAIL");
    return passed;
}

static int test_failure_modes_leave_output_and_hardware_safe(void)
{
    static const enum trng_ar_event start_stop[] = {TRNG_AR_EVENT_START, TRNG_AR_EVENT_STOP};
    uint32_t output[3] = {0x11223344u, 0x55667788u, 0x99AABBCCu};
    int passed = 1;

    /* FIFO never fills, clock keeps running: timeout, buffer untouched, generator stopped */
    reset_mocks(FIFO_MODE_SHORT, CLOCK_MODE_TIMEOUT, 3, 0);
    mock_partial_count = 2;                                       /* short by one word */
    TEST_CHECK(passed, trng_generate(output, 3) == TRNG_ERR_TIMEOUT);
    capture_pending_trng_ar_write();
    TEST_CHECK(passed, output[0] == 0x11223344u && output[1] == 0x55667788u && output[2] == 0x99AABBCCu);
    TEST_CHECK(passed, trng_ar_history_is(start_stop, 2));

    /* FIFO full only after the clock check fires: still a failure, never a partial read */
    reset_mocks(FIFO_MODE_READY, CLOCK_MODE_TIMEOUT, 3, 1000);
    TEST_CHECK(passed, trng_generate(output, 3) == TRNG_ERR_TIMEOUT);
    capture_pending_trng_ar_write();
    TEST_CHECK(passed, output[0] == 0x11223344u);

    /* the driver can be used again after every kind of failure (no other recovery exists) */
    reset_mocks(FIFO_MODE_READY, CLOCK_MODE_STILL, 3, 1);
    TEST_CHECK(passed, trng_generate(output, 3) == 0);
    TEST_CHECK(passed, output[0] == 0xA5000000u && output[2] == 0xA5000002u);

    printf("%s: failures never write the output buffer; generator is stopped; later call works "
           "(host simulation)\n", passed ? "PASS" : "FAIL");
    return passed;
}

static int test_caller_propagation(void)
{
    uint32_t rlen = 77;
    int passed = 1;
    int rc;

    TEST_CHECK(passed, unlock_for_caller_tests());

    /* FIFO times out: the real vault_record returns RANDOM, zero record, no AES use */
    reset_mocks(FIFO_MODE_SHORT, CLOCK_MODE_TIMEOUT, 3, 0);
    memset(g_record, 0xEE, sizeof(g_record));
    rc = vault_record_encrypt(g_plain, 16, g_record, sizeof(g_record), &rlen);
    capture_pending_trng_ar_write();
    TEST_CHECK(passed, rc == VAULT_RECORD_ERR_RANDOM && rlen == 0);
    TEST_CHECK(passed, record_is_zero(16 + VAULT_RECORD_OVERHEAD));
    TEST_CHECK(passed, aes_host_calls(AES_HOST_SET_KEY) == 0);

    /* stuck output (three identical words): RANDOM, nothing derived from it */
    reset_mocks(FIFO_MODE_READY, CLOCK_MODE_STILL, 3, 1);
    for (int i = 0; i < 8; i++) mock_rng_buffer_words[i] = 0xDEADBEEFu;
    memset(g_record, 0xEE, sizeof(g_record));
    rc = vault_record_encrypt(g_plain, 16, g_record, sizeof(g_record), &rlen);
    TEST_CHECK(passed, rc == VAULT_RECORD_ERR_RANDOM && rlen == 0);
    TEST_CHECK(passed, record_is_zero(16 + VAULT_RECORD_OVERHEAD));
    TEST_CHECK(passed, aes_host_calls(AES_HOST_SET_KEY) == 0);

    /* good words reach the record's nonce, big endian, unchanged */
    reset_mocks(FIFO_MODE_READY, CLOCK_MODE_STILL, 3, 1);
    rc = vault_record_encrypt(g_plain, 16, g_record, sizeof(g_record), &rlen);
    capture_pending_trng_ar_write();
    TEST_CHECK(passed, rc == VAULT_RECORD_OK && rlen == 16 + VAULT_RECORD_OVERHEAD);
    TEST_CHECK(passed, g_record[1] == 0xA5 && g_record[2] == 0x00 && g_record[4] == 0x00 &&
                       g_record[5] == 0xA5 && g_record[8] == 0x01 && g_record[9] == 0xA5 &&
                       g_record[12] == 0x02);
    vault_keys_lock();

    printf("%s: TRNG failures reach the real vault_record as RANDOM; good words become the nonce "
           "(host simulation)\n", passed ? "PASS" : "FAIL");
    return passed;
}

int main(int argc, char **argv)
{
    int passed = 1;

    if (argc == 2 && strcmp(argv[1], "--iteration-limit-guard-child") == 0) {
        return run_iteration_limit_guard_child();
    }

    passed &= test_generate_before_init();       /* first: the driver must still be uninitialised */
    passed &= test_init_semantics();
    passed &= test_success_after_polling();
    passed &= test_iteration_limit_exhaustion();
    passed &= test_timeout_with_partial_fifo();
    passed &= test_immediate_success_regression();
    passed &= test_invalid_arguments();
    passed &= test_repeated_call_after_failure();
    passed &= test_degenerate_output_rejected();
    passed &= test_failure_modes_leave_output_and_hardware_safe();
    passed &= test_caller_propagation();
    printf("%s: host TRNG tests\n", passed ? "ALL PASS" : "TEST FAILURE");
    return passed ? 0 : 1;
}
