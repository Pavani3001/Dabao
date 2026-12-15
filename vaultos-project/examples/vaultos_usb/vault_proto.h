/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VOSP/1: VaultOS line-oriented command protocol (Milestone 4C).
 *
 * STATUS OF THIS MODULE: protocol parsing and response formatting ONLY.
 * It is isolated from the vault. It includes no vault_keys, vault_record,
 * vault_store or hardware header, calls no crypto, storage or RRAM function,
 * and keeps no vault state. UNLOCK, STORE, GET, LIST and VERIFY are parsed
 * and validated, then answered with ERR 200 NOT_IMPLEMENTED. It is the
 * transport's built-in default parser (vault_cdc_transport.c) and the USB CDC
 * protocol of a -DVAULTOS_PROTOCOL_VOSP1 firmware build (main.c). The default
 * firmware build speaks VOSP/2 instead (vault_proto2.h).
 *
 * REQUEST GRAMMAR (ASCII)
 *   request  = *SP command *(1*SP arg) *SP EOL
 *   command  = 1*VCHAR            (matched case-insensitively, ASCII only)
 *   arg      = 1*VCHAR            (case-sensitive; never echoed or retained)
 *   VCHAR    = %x21-7E,  SP = %x20,  EOL = CR / LF / CRLF
 *
 *   - Line length: at most VOSP_MAX_LINE (128) bytes before EOL. A longer
 *     line is rejected with ERR 101 (never truncated, never partly parsed).
 *   - Bytes other than SP, VCHAR, CR and LF (NUL, TAB, other controls, DEL,
 *     and bytes >= 0x80) reject the whole line with ERR 102.
 *   - Tokens are separated by one or more SP. Leading and trailing SP are
 *     ignored. Max VOSP_MAX_TOKENS (4) tokens including the command, max
 *     VOSP_MAX_TOKEN_LEN (32) bytes per token.
 *   - EOL: CR, LF and CRLF each end exactly one line. An LF that comes
 *     directly after a CR (even in a later feed call) belongs to that CR.
 *     So "\r\r\n" is two lines, "\n\n" is two lines, "\r\n" is one.
 *   - Errors are found in this order. Byte-level errors (BAD_CHAR, and\n *     LINE_TOO_LONG at the 129th byte) are detected while the line arrives,\n *     and the first of them by position wins; the rest of that line is then\n *     discarded up to EOL. Only a line with no byte-level error is\n *     tokenised, and there the first token-level error from the left wins\n *     (TOO_MANY_TOKENS, TOKEN_TOO_LONG), then UNKNOWN_COMMAND,\n *     BAD_ARG_COUNT, BAD_ARGUMENT. Every EOL produces exactly one response.
 *   - Numbers: decimal digits only, no sign, no leading zeros (except "0").
 *
 * COMMANDS (arguments in angle brackets)
 *   HELP                 multi-line help, then "OK HELP"
 *   STATUS               "OK STATUS proto=VOSP/1 backend=disabled
 *                         hardware=unverified vault=not_reported"
 *   LOCK                 "OK LOCK protocol_only vault_state=unchanged"
 *                        Acknowledges the line only. Locks nothing, erases
 *                        nothing.
 *   UNLOCK               NOT_IMPLEMENTED. Takes NO arguments: this protocol
 *                        version never accepts secret material. Any argument
 *                        is rejected as ERR 106 without being inspected.
 *   STORE <slot> <len>   slot 0..127, len 0..4003. Validated only.
 *   GET <slot>           slot 0..127. Validated only.
 *   LIST                 no arguments.
 *   VERIFY [<slot>]      optional slot 0..127. Validated only.
 *
 * RESPONSES. Every request line gets exactly one response made of zero or
 * more data lines "# text" followed by ONE final line that starts with "OK "
 * or "ERR ". Lines end with CR LF. The response never repeats any text from
 * the request.
 *
 *   ERR 100 EMPTY              blank line
 *   ERR 101 LINE_TOO_LONG      more than 128 bytes
 *   ERR 102 BAD_CHAR           NUL / control / non-ASCII byte
 *   ERR 103 TOO_MANY_TOKENS    more than 4 tokens
 *   ERR 104 TOKEN_TOO_LONG     a token over 32 bytes
 *   ERR 105 UNKNOWN_COMMAND
 *   ERR 106 BAD_ARG_COUNT
 *   ERR 107 BAD_ARGUMENT       not a canonical decimal, or out of range
 *   ERR 200 NOT_IMPLEMENTED <COMMAND>   command is valid, backend disabled
 *   ERR 500 INTERNAL           response did not fit (should not happen)
 *
 * The bytes of the request line are zeroed after each line is handled.
 */
#ifndef VAULTOS_VAULT_PROTO_H
#define VAULTOS_VAULT_PROTO_H
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VOSP_VERSION          "VOSP/1"
#define VOSP_MAX_LINE         128u
#define VOSP_MAX_TOKENS       4u
#define VOSP_MAX_TOKEN_LEN    32u
#define VOSP_MAX_RESPONSE     512u   /* upper bound of one write callback */

/* Protocol-level limits for argument validation. They mirror the planned
 * storage limits but are deliberately NOT taken from vault_store.h, so this
 * module stays isolated from the storage code. */
#define VOSP_MAX_SLOT         127u
#define VOSP_MAX_DATA         4003u

#define VOSP_OK                    0
#define VOSP_ERR_EMPTY             100
#define VOSP_ERR_LINE_TOO_LONG     101
#define VOSP_ERR_BAD_CHAR          102
#define VOSP_ERR_TOO_MANY_TOKENS   103
#define VOSP_ERR_TOKEN_TOO_LONG    104
#define VOSP_ERR_UNKNOWN_COMMAND   105
#define VOSP_ERR_BAD_ARG_COUNT     106
#define VOSP_ERR_BAD_ARGUMENT      107
#define VOSP_ERR_NOT_IMPLEMENTED   200
#define VOSP_ERR_INTERNAL          500

typedef enum {
    VOSP_CMD_NONE = 0,
    VOSP_CMD_HELP,
    VOSP_CMD_STATUS,
    VOSP_CMD_UNLOCK,
    VOSP_CMD_LOCK,
    VOSP_CMD_STORE,
    VOSP_CMD_GET,
    VOSP_CMD_LIST,
    VOSP_CMD_VERIFY
} vosp_command_t;

typedef struct {
    vosp_command_t command;
    uint32_t nargs;
    int has_slot;
    uint32_t slot;      /* valid when has_slot */
    int has_length;
    uint32_t length;    /* valid when has_length */
} vosp_request_t;

/* Transport sink. Return 0 on success, non-zero on failure. */
typedef int (*vosp_write_fn)(void *ctx, const uint8_t *data, uint32_t len);

typedef struct {
    vosp_write_fn write;
    void *ctx;
    uint8_t line[VOSP_MAX_LINE];
    uint32_t len;
    int error;            /* pending error for the current line, 0 if none */
    int skip_lf;          /* previous byte was CR */
} vosp_t;

/* Returns 0, or -1 for NULL arguments. */
int vosp_init(vosp_t *p, vosp_write_fn write, void *ctx);

/*
 * Feed received bytes (any chunking). Complete lines are handled at once and
 * their responses sent through the write callback. Returns 0, or -1 if an
 * argument is invalid or any write callback reported failure (the parser
 * state stays consistent either way).
 */
int vosp_feed(vosp_t *p, const uint8_t *data, uint32_t len);

/*
 * Parse one already-terminated line (no EOL bytes, <= VOSP_MAX_LINE bytes,
 * printable ASCII and spaces only is NOT assumed: invalid bytes are rejected).
 * Returns VOSP_OK or a VOSP_ERR_* code. Pure function, no side effects.
 */
int vosp_parse(const uint8_t *line, uint32_t len, vosp_request_t *req);

#ifdef __cplusplus
}
#endif
#endif
