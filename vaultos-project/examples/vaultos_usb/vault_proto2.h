/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VOSP/2: VaultOS line protocol bound to the session (Batch 1 R5).
 * Integration (Batch 3B, re-checked in Batch 3D Stage 7B): VOSP/2 is the
 * DEFAULT firmware protocol. main.c calls vault_app_init(), which installs
 * vosp2_cdc_feed / vosp2_cdc_reset as the transport protocol hook, and the
 * main loop calls vault_app_poll() (vosp_cdc_poll + vosp2_tick). VOSP/1
 * (vault_proto.*) is unchanged and is used only by a -DVAULTOS_PROTOCOL_VOSP1
 * build. Not validated on hardware.
 *
 * Framing (same byte rules as VOSP/1):
 *   - line <= 128 bytes before CR / LF / CRLF; longer lines -> ERR 101
 *   - NUL, TAB, other controls, DEL, bytes >= 0x80 -> ERR 102
 *   - tokens separated by SP, <= 5 tokens (ERR 103), <= 112 bytes each (ERR 104)
 *   - command words are case-insensitive ASCII; arguments are never echoed
 *   - hex arguments: 0-9 a-f A-F, even length, exact length where fixed; else 107
 *   - numbers: canonical decimal (no sign, no leading zero)
 * Responses: zero or more "# " data lines then one final "OK ..." / "ERR <n> <NAME>"
 * line, CRLF line ends, at most 512 bytes in total per request.
 *
 * Discard notice (Batch 3D Option B), VOSP2_DISCARD_NOTICE:
 *   "\r\n" "ERR 308 OUTPUT_DISCARDED" "\r\n"
 *   Sent by the firmware wiring (vault_app.c), never by a command handler, only
 *   when the session LEAVES UNLOCKED (LOCK, idle lock, recovery detected while
 *   unlocked, WIPE VAULT) while earlier output was still queued or in the CDC
 *   FIFO, and that output was discarded. It is never sent when nothing was
 *   discarded, while disconnected, or during a connect/disconnect reset.
 *   Order: surviving bytes, then the notice, then the reply of the command that
 *   caused the discard (if any), then later replies.
 *   The leading CRLF ends a line that was cut mid-way. If the cut fell on a line
 *   boundary it yields an EMPTY line. Hosts MUST ignore empty lines (VOSP/2 sends
 *   them nowhere else).
 *   It does NOT repair a USB transfer that was already in flight: up to one
 *   endpoint buffer of bytes handed to USB before the discard is still delivered,
 *   and a line cut inside it can look like a complete line (for example a
 *   truncated final line "OK GET le"). The notice only marks that a loss happened.
 *   Host rule on "ERR 308 OUTPUT_DISCARDED":
 *     1. It is a session notice, not the reply to any command.
 *     2. Treat the most recently completed reply and every outstanding command as
 *        UNKNOWN (a command whose reply was lost may still have taken effect).
 *     3. Stop sending; wait until no bytes arrive for 200 ms; discard what arrived
 *        after the notice.
 *     4. Send STATUS alone and read its reply. The session is LOCKED or
 *        RECOVERY_REQUIRED (the notice only arises when leaving UNLOCKED).
 *     5. Unlock again if needed and re-check earlier writes (GET) before relying
 *        on them.
 *   A host that sends one command at a time and waits for each full reply sees it
 *   only after an asynchronous lock (idle timeout) or a recovery detected while
 *   its reply was pending; it then pairs with that one outstanding command.
 *
 * Commands:
 *   HELP | STATUS | LOCK
 *   PROV BEGIN <vault_id_hex32> <salt_hex64> | PROV SECRET <master_hex64> | PROV CANCEL
 *   UNLOCK <master_hex64>
 *   STORE <slot 0-126> <hex 2..112> | GET <slot> | LIST <page 0-15> | VERIFY [slot]
 *   FORMAT REQUEST | FORMAT RESUME | FORMAT CONFIRM <code8>
 *   WIPE REQUEST SLOT <slot> | WIPE REQUEST VAULT | WIPE CONFIRM <code8>
 *   RECOVER REQUEST DISCARD|KEEP0|KEEP1 <slot> | RECOVER CONFIRM <code8>
 *   Batch 3A (VOSP/2 extension only; VOSP/1 unchanged):
 *   META REPAIR BEGIN <vault_id_hex32> <salt_hex64> | META REPAIR SECRET <master_hex64>
 *   META REPAIR CONFIRM <code8> | META REPAIR CANCEL
 *   FORMAT AUTH BEGIN <salt_hex64> | FORMAT AUTH SECRET <master_hex64> | FORMAT AUTH CANCEL
 *     (when every data-bearing format ID is proven, FORMAT CONFIRM <code8>)
 * FORMAT RESUME is itself a request; FORMAT CONFIRM executes whichever of
 * FORMAT / RESUME was requested.
 *
 * Errors: 100 EMPTY 101 LINE_TOO_LONG 102 BAD_CHAR 103 TOO_MANY_TOKENS
 *   104 TOKEN_TOO_LONG 105 UNKNOWN_COMMAND 106 BAD_ARG_COUNT 107 BAD_ARGUMENT
 *   301 UNLOCK_FAILED (generic: wrong secret OR metadata binding mismatch)
 *   302 NOT_PROVISIONED 303 WRONG_STATE 304 CONFIRM 305 BUSY 306 RECOVERY_REQUIRED
 *   401 NOT_FOUND 402 CORRUPT 403 AUTH 404 CONFLICT 405 DEGRADED 406 FULL
 *   407 INDETERMINATE 408 NOT_FORMATTED 409 TOO_LARGE 410 BACKEND 411 VERIFY
 *   412 SLOT_RANGE 500 INTERNAL
 *   Batch 3A: 307 PROOF_FAILED (generic) 309 AUTH_REQUIRED 310 RETRY_LATER
 *   311 AREA_UNKNOWN 312 DATA_PRESENT 313 UNPROVABLE_DATA
 *   Batch 3D: 308 OUTPUT_DISCARDED (discard notice only, see above; no command
 *   ever returns it)
 *
 * The line buffer, token copies and decoded secrets are zeroed after every
 * line (best effort; see vault_session.h for what is not covered).
 */
#ifndef VAULTOS_VAULT_PROTO2_H
#define VAULTOS_VAULT_PROTO2_H
#include <stdint.h>
#include "vault_session.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VOSP2_VERSION        "VOSP/2"
#define VOSP2_MAX_LINE       128u
#define VOSP2_MAX_TOKENS     5u
#define VOSP2_MAX_TOKEN_LEN  112u
#define VOSP2_MAX_RESPONSE   512u
#define VOSP2_DISCARD_NOTICE     "\r\nERR 308 OUTPUT_DISCARDED\r\n"
#define VOSP2_DISCARD_NOTICE_LEN 28u

typedef int (*vosp2_write_fn)(void *ctx, const uint8_t *data, uint32_t len);
typedef uint32_t (*vosp2_now_fn)(void *ctx);

typedef struct {
    vsess_t *sess;
    vosp2_write_fn write;
    void *wctx;
    vosp2_now_fn now;
    void *now_ctx;
    uint8_t line[VOSP2_MAX_LINE];
    uint32_t len;
    int error;
    int skip_lf;
    char resp[VOSP2_MAX_RESPONSE];
    uint32_t rlen;
    int overflow;
} vosp2_t;

int vosp2_init(vosp2_t *p, vsess_t *sess, vosp2_write_fn write, void *wctx,
               vosp2_now_fn now, void *now_ctx);

/* Feed received bytes (any chunking). Returns 0, or -1 on argument error or
 * a failed write. */
int vosp2_feed(vosp2_t *p, const uint8_t *data, uint32_t len);

/* Transport hooks (vosp_cdc_set_protocol). reset() drops the partial line,
 * rebinds the writer and LOCKS the session (disconnect semantics). */
int vosp2_cdc_feed(void *pctx, const uint8_t *data, uint32_t len);
void vosp2_cdc_reset(void *pctx, int (*write)(void *, const uint8_t *, uint32_t),
                     void *wctx);

/* Periodic work (FORMAT steps, idle timeout). */
void vosp2_tick(vosp2_t *p);

#ifdef __cplusplus
}
#endif
#endif
