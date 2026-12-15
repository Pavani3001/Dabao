/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VOSP/1 command protocol parser and responder (Milestone 4C).
 * Isolated from the vault: see vault_proto.h. No libc, no allocation, no
 * hardware, crypto, key or storage access.
 */
#include "vault_proto.h"
#include <stddef.h>

typedef struct {
    const char *name;
    vosp_command_t id;
    uint32_t min_args;
    uint32_t max_args;
} cmd_entry_t;

static const cmd_entry_t k_commands[] = {
    {"HELP",   VOSP_CMD_HELP,   0, 0},
    {"STATUS", VOSP_CMD_STATUS, 0, 0},
    {"UNLOCK", VOSP_CMD_UNLOCK, 0, 0},   /* never takes secret material */
    {"LOCK",   VOSP_CMD_LOCK,   0, 0},
    {"STORE",  VOSP_CMD_STORE,  2, 2},
    {"GET",    VOSP_CMD_GET,    1, 1},
    {"LIST",   VOSP_CMD_LIST,   0, 0},
    {"VERIFY", VOSP_CMD_VERIFY, 0, 1},
};
#define N_COMMANDS (sizeof(k_commands) / sizeof(k_commands[0]))

static void zero_bytes(void *ptr, uint32_t n)
{
    volatile uint8_t *b = (volatile uint8_t *)ptr;
    while (n > 0) {
        *b++ = 0;
        n--;
    }
}

static uint8_t upper(uint8_t c)
{
    return (c >= 'a' && c <= 'z') ? (uint8_t)(c - 'a' + 'A') : c;
}

/* Case-insensitive compare of token[0..len) with an upper-case name. */
static int token_is(const uint8_t *tok, uint32_t len, const char *name)
{
    uint32_t i = 0;
    while (i < len && name[i] != 0) {
        if (upper(tok[i]) != (uint8_t)name[i]) {
            return 0;
        }
        i++;
    }
    return i == len && name[i] == 0;
}

/* Canonical decimal: 1..max_digits digits, no leading zero unless "0". */
static int parse_decimal(const uint8_t *tok, uint32_t len, uint32_t max_value,
                         uint32_t *out)
{
    uint32_t v = 0;
    if (len == 0 || len > 5 || (len > 1 && tok[0] == '0')) {
        return 0;
    }
    for (uint32_t i = 0; i < len; i++) {
        if (tok[i] < '0' || tok[i] > '9') {
            return 0;
        }
        v = v * 10u + (uint32_t)(tok[i] - '0');
    }
    if (v > max_value) {
        return 0;
    }
    *out = v;
    return 1;
}

int vosp_parse(const uint8_t *line, uint32_t len, vosp_request_t *req)
{
    uint32_t tok_off[VOSP_MAX_TOKENS], tok_len[VOSP_MAX_TOKENS];
    uint32_t ntok = 0, i = 0;
    const cmd_entry_t *cmd = NULL;
    uint32_t nargs;

    if (req == NULL) {
        return VOSP_ERR_INTERNAL;
    }
    req->command = VOSP_CMD_NONE;
    req->nargs = 0;
    req->has_slot = 0;
    req->slot = 0;
    req->has_length = 0;
    req->length = 0;
    if (line == NULL && len != 0) {
        return VOSP_ERR_INTERNAL;
    }
    if (len > VOSP_MAX_LINE) {
        return VOSP_ERR_LINE_TOO_LONG;
    }

    /* Left-to-right scan: the first error found is the one reported. */
    while (i < len) {
        uint8_t c = line[i];
        if (c == ' ') {
            i++;
            continue;
        }
        if (c < 0x21 || c > 0x7E) {
            return VOSP_ERR_BAD_CHAR;
        }
        if (ntok == VOSP_MAX_TOKENS) {
            return VOSP_ERR_TOO_MANY_TOKENS;
        }
        tok_off[ntok] = i;
        while (i < len && line[i] != ' ') {
            if (line[i] < 0x21 || line[i] > 0x7E) {
                return VOSP_ERR_BAD_CHAR;
            }
            if (i - tok_off[ntok] >= VOSP_MAX_TOKEN_LEN) {
                return VOSP_ERR_TOKEN_TOO_LONG;
            }
            i++;
        }
        tok_len[ntok] = i - tok_off[ntok];
        ntok++;
    }
    if (ntok == 0) {
        return VOSP_ERR_EMPTY;
    }

    for (uint32_t k = 0; k < N_COMMANDS; k++) {
        if (token_is(line + tok_off[0], tok_len[0], k_commands[k].name)) {
            cmd = &k_commands[k];
            break;
        }
    }
    if (cmd == NULL) {
        return VOSP_ERR_UNKNOWN_COMMAND;
    }
    nargs = ntok - 1u;
    if (nargs < cmd->min_args || nargs > cmd->max_args) {
        return VOSP_ERR_BAD_ARG_COUNT;
    }

    switch (cmd->id) {
    case VOSP_CMD_STORE:
        if (!parse_decimal(line + tok_off[1], tok_len[1], VOSP_MAX_SLOT, &req->slot) ||
            !parse_decimal(line + tok_off[2], tok_len[2], VOSP_MAX_DATA, &req->length)) {
            req->slot = 0;
            req->length = 0;
            return VOSP_ERR_BAD_ARGUMENT;
        }
        req->has_slot = 1;
        req->has_length = 1;
        break;
    case VOSP_CMD_GET:
    case VOSP_CMD_VERIFY:
        if (nargs == 1) {
            if (!parse_decimal(line + tok_off[1], tok_len[1], VOSP_MAX_SLOT, &req->slot)) {
                req->slot = 0;
                return VOSP_ERR_BAD_ARGUMENT;
            }
            req->has_slot = 1;
        }
        break;
    default:
        break;
    }
    req->command = cmd->id;
    req->nargs = nargs;
    return VOSP_OK;
}

/* ---- response building: bounded, no libc ---- */

typedef struct {
    uint8_t buf[VOSP_MAX_RESPONSE];
    uint32_t len;
    int overflow;
} resp_t;

static void put_str(resp_t *r, const char *s)
{
    while (*s != 0) {
        if (r->len >= VOSP_MAX_RESPONSE) {
            r->overflow = 1;
            return;
        }
        r->buf[r->len++] = (uint8_t)*s++;
    }
}

static void put_line(resp_t *r, const char *s)
{
    put_str(r, s);
    put_str(r, "\r\n");
}

static void err_line(resp_t *r, int code)
{
    const char *name;
    switch (code) {
    case VOSP_ERR_EMPTY:           name = "ERR 100 EMPTY"; break;
    case VOSP_ERR_LINE_TOO_LONG:   name = "ERR 101 LINE_TOO_LONG"; break;
    case VOSP_ERR_BAD_CHAR:        name = "ERR 102 BAD_CHAR"; break;
    case VOSP_ERR_TOO_MANY_TOKENS: name = "ERR 103 TOO_MANY_TOKENS"; break;
    case VOSP_ERR_TOKEN_TOO_LONG:  name = "ERR 104 TOKEN_TOO_LONG"; break;
    case VOSP_ERR_UNKNOWN_COMMAND: name = "ERR 105 UNKNOWN_COMMAND"; break;
    case VOSP_ERR_BAD_ARG_COUNT:   name = "ERR 106 BAD_ARG_COUNT"; break;
    case VOSP_ERR_BAD_ARGUMENT:    name = "ERR 107 BAD_ARGUMENT"; break;
    default:                       name = "ERR 500 INTERNAL"; break;
    }
    put_line(r, name);
}

static void respond(resp_t *r, int err, const vosp_request_t *req)
{
    if (err != VOSP_OK) {
        err_line(r, err);
        return;
    }
    switch (req->command) {
    case VOSP_CMD_HELP:
        put_line(r, "# VOSP/1 line protocol, lines end CR LF, max 128 bytes");
        put_line(r, "# HELP | STATUS | LOCK     answered by this protocol layer only");
        put_line(r, "# UNLOCK | STORE <slot 0-127> <len 0-4003> | GET <slot> | LIST | VERIFY [<slot>]");
        put_line(r, "# ... valid but NOT_IMPLEMENTED: the backend is disabled");
        put_line(r, "# Commands are case-insensitive. No secrets are accepted by this version.");
        put_line(r, "OK HELP");
        break;
    case VOSP_CMD_STATUS:
        put_line(r, "OK STATUS proto=VOSP/1 backend=disabled hardware=unverified vault=not_reported");
        break;
    case VOSP_CMD_LOCK:
        put_line(r, "OK LOCK protocol_only vault_state=unchanged");
        break;
    case VOSP_CMD_UNLOCK: put_line(r, "ERR 200 NOT_IMPLEMENTED UNLOCK"); break;
    case VOSP_CMD_STORE:  put_line(r, "ERR 200 NOT_IMPLEMENTED STORE"); break;
    case VOSP_CMD_GET:    put_line(r, "ERR 200 NOT_IMPLEMENTED GET"); break;
    case VOSP_CMD_LIST:   put_line(r, "ERR 200 NOT_IMPLEMENTED LIST"); break;
    case VOSP_CMD_VERIFY: put_line(r, "ERR 200 NOT_IMPLEMENTED VERIFY"); break;
    default:              put_line(r, "ERR 500 INTERNAL"); break;
    }
}

int vosp_init(vosp_t *p, vosp_write_fn write, void *ctx)
{
    if (p == NULL || write == NULL) {
        return -1;
    }
    zero_bytes(p, sizeof(*p));
    p->write = write;
    p->ctx = ctx;
    return 0;
}

/* Handle the finished line in p, send one response, reset the line state. */
static int finish_line(vosp_t *p)
{
    resp_t r;
    vosp_request_t req;
    int err, rc;

    r.len = 0;
    r.overflow = 0;
    zero_bytes(&req, sizeof(req));
    err = p->error != 0 ? p->error : vosp_parse(p->line, p->len, &req);
    respond(&r, err, &req);
    if (r.overflow) {
        r.len = 0;
        r.overflow = 0;
        err_line(&r, VOSP_ERR_INTERNAL);
    }
    /* The request bytes may hold anything a caller typed: do not keep them. */
    zero_bytes(p->line, sizeof(p->line));
    zero_bytes(&req, sizeof(req));
    p->len = 0;
    p->error = 0;
    rc = p->write(p->ctx, r.buf, r.len);
    zero_bytes(r.buf, sizeof(r.buf));
    return rc == 0 ? 0 : -1;
}

int vosp_feed(vosp_t *p, const uint8_t *data, uint32_t len)
{
    int failed = 0;

    if (p == NULL || p->write == NULL || (data == NULL && len != 0)) {
        return -1;
    }
    for (uint32_t i = 0; i < len; i++) {
        uint8_t c = data[i];

        if (p->skip_lf) {
            p->skip_lf = 0;
            if (c == '\n') {
                continue;             /* second half of CRLF */
            }
        }
        if (c == '\r' || c == '\n') {
            p->skip_lf = (c == '\r');
            if (finish_line(p) != 0) {
                failed = 1;
            }
            continue;
        }
        if (p->error != 0) {
            continue;                 /* discarding the rest of a bad line */
        }
        if (c != ' ' && (c < 0x21 || c > 0x7E)) {
            p->error = VOSP_ERR_BAD_CHAR;
        } else if (p->len >= VOSP_MAX_LINE) {
            p->error = VOSP_ERR_LINE_TOO_LONG;
        } else {
            p->line[p->len++] = c;
            continue;
        }
        zero_bytes(p->line, sizeof(p->line));   /* drop what was collected */
        p->len = 0;
    }
    return failed ? -1 : 0;
}
