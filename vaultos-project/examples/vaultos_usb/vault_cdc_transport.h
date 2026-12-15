/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * USB CDC transport adapter for the VOSP/1 protocol (Milestone 4D).
 *
 * Connects a CDC byte stream to vault_proto. It is hardware independent: all
 * CDC access goes through the vosp_cdc_ops_t callbacks, so the same code runs
 * on the device (TinyUSB, wired in main.c) and in the host tests (fake CDC).
 *
 * It invokes only the VOSP/1 parser. It includes no vault, crypto, key,
 * storage or RRAM header and calls none of those functions.
 *
 * Behaviour of vosp_cdc_poll(), which never blocks:
 *   - Disconnected (no DTR): pending received bytes are discarded every poll
 *     so stale commands cannot run after a reconnect. When the link drops the
 *     parser's partial line and every queued response are discarded.
 *     On reconnect the session starts again from a clean parser.
 *   - Receive: bytes are taken one at a time, at most VOSP_CDC_RX_BUDGET per
 *     poll, and ONLY while the transmit queue can still hold one maximum
 *     response (VOSP_MAX_RESPONSE). Otherwise bytes stay in the CDC receive
 *     FIFO and the host is slowed by normal USB flow control. A response is
 *     therefore never dropped for lack of space.
 *   - Transmit: queued responses are copied into the CDC transmit FIFO only
 *     as far as it has room. A short or zero write is not an error, the rest
 *     stays queued and is retried on a later poll. A write that makes no
 *     progress ends that poll's transmit pass, so a stalled host cannot make
 *     the firmware spin.
 *   - Received bytes are never echoed. Nothing is logged here.
 *
 * Memory: one vosp_cdc_t, about 2.3 KB, caller-allocated (static in main.c).
 */
#ifndef VAULTOS_VAULT_CDC_TRANSPORT_H
#define VAULTOS_VAULT_CDC_TRANSPORT_H
#include <stdint.h>
#include "vault_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VOSP_CDC_TX_QUEUE     2048u   /* bytes of queued, not yet sent, responses */
#define VOSP_CDC_RX_BUDGET    128u    /* max bytes consumed per vosp_cdc_poll */
/* Batch 3D Stage 7B (R-USB3): with the transmit gate on, at most this many
 * bytes are handed to the CDC per USB transfer. It is below the 512-byte
 * endpoint buffer, and the gate never hands over a multiple of 64 bytes, so a
 * transfer is never a multiple of the bulk packet size (64 or 512) and TinyUSB
 * never queues a zero-length packet after it (cdc_device.c cdcd_xfer_cb). */
#define VOSP_CDC_TX_CHUNK     511u

typedef struct {
    void *ctx;
    int      (*connected)(void *ctx);                   /* host has the port open */
    uint32_t (*rx_available)(void *ctx);                /* bytes waiting */
    int32_t  (*rx_read_char)(void *ctx);                /* one byte, or -1 if none */
    uint32_t (*tx_available)(void *ctx);                /* free bytes in the CDC TX FIFO */
    uint32_t (*tx_write)(void *ctx, const uint8_t *data, uint32_t len); /* bytes accepted */
    void     (*tx_flush)(void *ctx);                    /* start sending what was written */
    void     (*rx_flush)(void *ctx);                    /* discard all received bytes */
    void     (*tx_clear)(void *ctx);                    /* discard all unsent bytes */
} vosp_cdc_ops_t;

/* Batch 1 protocol hook. When set, received bytes go to feed() instead of the
 * VOSP/1 parser, and reset() replaces vosp_init() at every session reset
 * (connect and disconnect). Responses must be written through `write`
 * (vosp_cdc_queue_write) and must not exceed VOSP_MAX_RESPONSE per line. */
typedef int  (*vosp_cdc_feed_fn)(void *pctx, const uint8_t *data, uint32_t len);
typedef void (*vosp_cdc_reset_fn)(void *pctx,
                                  int (*write)(void *, const uint8_t *, uint32_t),
                                  void *wctx);

typedef struct {
    vosp_t proto;
    vosp_cdc_ops_t ops;
    uint8_t tx[VOSP_CDC_TX_QUEUE];
    uint32_t tx_head;            /* index of the oldest queued byte */
    uint32_t tx_count;           /* queued bytes, never above VOSP_CDC_TX_QUEUE */
    int was_connected;
    /* Diagnostics, never reset by a session change */
    uint32_t responses_dropped;  /* response did not fit (should stay 0) */
    uint32_t tx_errors;          /* transport wrote more than offered, or feed failed */
    uint32_t rx_errors;          /* rx_read_char failed although bytes were reported */
    uint32_t sessions;           /* number of (re)connects seen */
    vosp_cdc_feed_fn hook_feed;  /* NULL: VOSP/1 (default) */
    vosp_cdc_reset_fn hook_reset;
    void *hook_ctx;
    void (*on_disconnect)(void *dctx);   /* optional, Batch 1 */
    void *disconnect_ctx;
    /* Batch 3D Stage 4B (VOSP/1 behaviour unchanged). */
    uint32_t tx_fifo_cap;        /* ops.tx_available() just after our own tx_clear:
                                    the empty-FIFO capacity; 0 until first sampled */
    int in_reset;                /* 1 while a reset or a whole disconnect runs
                                    (reset hook and on_disconnect included) */
    /* Batch 3D Stage 4C (R3-1): disconnect-event latch. link_down_events is
     * only incremented (vosp_cdc_link_down); vosp_cdc_poll consumes every
     * pending event by copying it to link_down_seen. Unsigned wrap is fine. */
    uint32_t link_down_events;
    uint32_t link_down_seen;
    /* Batch 3D Stage 7B (R-USB3): stop-and-wait transmit gate, off unless
     * vosp_cdc_set_tx_gate() turns it on (the firmware does; the existing
     * host fakes, which never report completions, keep the old behaviour). */
    int tx_gate;                 /* 1: one CDC IN transfer at a time */
    int tx_inflight;             /* 1: bytes handed to the CDC, transfer not
                                    known to be complete */
    uint32_t tx_arms;            /* diagnostics: hand-overs to the CDC FIFO */
    uint32_t tx_completions;     /* diagnostics: vosp_cdc_tx_complete calls */
    uint32_t tx_resets;          /* diagnostics: vosp_cdc_tx_reset calls */
} vosp_cdc_t;

/* Returns 0, or -1 if an argument or any ops callback is NULL. */
int vosp_cdc_init(vosp_cdc_t *c, const vosp_cdc_ops_t *ops);

/* Select a protocol (Batch 1). feed and reset must both be set, or both NULL
 * to return to VOSP/1. Resets the session. Returns 0 or -1. */
int vosp_cdc_set_protocol(vosp_cdc_t *c, vosp_cdc_feed_fn feed,
                          vosp_cdc_reset_fn reset, void *pctx);

/* Batch 1: optional disconnect callback (NULL to remove). Called once when the
 * link drops, after the session was reset. Kept out of vosp_cdc_ops_t so the
 * existing initialisers are unchanged. VOSP/2 uses it to lock the vault. */
int vosp_cdc_set_disconnect_cb(vosp_cdc_t *c, void (*cb)(void *dctx), void *dctx);

/* Batch 1 correction A: discard every pending response. Zeroes the whole
 * queue, resets the indices and calls ops.tx_clear (which for TinyUSB only
 * resets FIFO indices: endpoint/FIFO memory is NOT claimed to be cleared).
 * The parser state is untouched (VOSP/1 and VOSP/2 keep no queued output).
 * Bytes already handed to the CDC FIFO and sent to the host cannot be
 * recalled. Safe to call repeatedly and from inside a feed callback.
 * Sent bytes are also cleared from the queue by vosp_cdc_poll as soon as
 * tx_write accepts them. _cb is the same with a void* for callbacks. */
void vosp_cdc_discard_tx(vosp_cdc_t *c);
void vosp_cdc_discard_tx_cb(void *c);

/* Batch 3D Stage 4B: the same discard, reporting whether bytes were lost.
 * Returns 1 if, before the discard, the transmit queue held bytes OR the CDC
 * transmit FIFO was not empty; 0 otherwise (also for NULL). FIFO occupancy
 * uses only the existing ops.tx_available(): for TinyUSB that is
 * tud_cdc_n_write_available() = tu_fifo_remaining() = depth - count, which is
 * exactly the depth right after tu_fifo_clear(). The transport samples it after
 * each of its own tx_clear calls (tx_fifo_cap). Until a sample exists, only the
 * queue is considered. Bytes already handed to the USB endpoint (in flight)
 * are neither cleared nor reported: they are not lost, they are sent. */
int vosp_cdc_discard_tx_report(vosp_cdc_t *c);

/* 1 while a session reset (connect, disconnect, protocol change) is running,
 * including inside the protocol reset hook, and for a disconnect also while
 * on_disconnect runs. 0 for NULL. */
int vosp_cdc_in_reset(const vosp_cdc_t *c);

/* Batch 3D Stage 4C (R3-1, R3-1b): record a link-down event (DTR falling
 * edge, USB unmount). It only increments link_down_events and calls
 * ops.tx_clear (for TinyUSB: tud_cdc_n_write_clear -> tu_fifo_clear, FIFO
 * indices only). No session teardown, protocol work, crypto, storage access or
 * blocking happens here; the next vosp_cdc_poll performs the full disconnect
 * even if the link is already up again, then a normal connect.
 * It does NOT cancel a USB transfer that is already armed on the endpoint, and
 * it does not zero FIFO memory.
 * Threading: must be called in the same thread as vosp_cdc_poll (TinyUSB
 * device callbacks run inside tud_task(), called from the firmware main loop,
 * which is polled; no ISR runs TinyUSB callbacks). It is NOT ISR-safe without
 * added synchronisation. Safe before vosp_cdc_init (no-op on NULL ops). */
void vosp_cdc_link_down(vosp_cdc_t *c);

/* Batch 3D Stage 7B (R-USB3): stop-and-wait transmission.
 *
 * vosp_cdc_set_tx_gate(c, 1) turns the gate on (0 turns it off); both clear
 * tx_inflight. Returns 0, or -1 for NULL. With the gate on, vosp_cdc_poll:
 *   - hands bytes to the CDC only when the CDC TX FIFO is empty and no
 *     transfer is outstanding (tx_inflight == 0);
 *   - hands over at most VOSP_CDC_TX_CHUNK contiguous bytes in ONE
 *     ops.tx_write call, then calls ops.tx_flush once and sets tx_inflight;
 *   - while bytes it handed over are still in the FIFO (the endpoint was busy
 *     at the flush), only retries ops.tx_flush and never adds bytes.
 * The FIFO therefore never holds bytes behind an armed transfer, so TinyUSB's
 * completion handler has nothing to chain. Pending output stays in the
 * transport queue, which every discard zeroes.
 *
 * vosp_cdc_tx_complete(c): call from tud_cdc_tx_complete_cb. TinyUSB calls
 * that hook for EVERY completion of the CDC IN endpoint (success, failed,
 * zero-length), before it flushes the FIFO again (cdc_device.c cdcd_xfer_cb).
 * The gate opens only if the FIFO is empty at that point; otherwise TinyUSB
 * chains those bytes and the gate waits for that transfer instead.
 *
 * vosp_cdc_tx_reset(c): call from tud_mount_cb and tud_umount_cb. After a
 * (re)configuration TinyUSB has reset its endpoint state and the CDC FIFOs
 * (usbd.c configuration_reset), so no transfer of ours is outstanding.
 *
 * A DTR drop does NOT reopen the gate: a transfer armed before it is not
 * cancelled (R-USB1) and may still complete later; its completion reopens
 * the gate. Opening it early would let the next session queue bytes behind
 * that transfer. All three are main-loop only, like vosp_cdc_poll; NOT
 * ISR-safe. No-ops on NULL. */
int vosp_cdc_set_tx_gate(vosp_cdc_t *c, int on);
void vosp_cdc_tx_complete(vosp_cdc_t *c);
void vosp_cdc_tx_reset(vosp_cdc_t *c);

/* The transmit-queue sink (all-or-nothing append). ctx is the vosp_cdc_t. */
int vosp_cdc_queue_write(void *ctx, const uint8_t *data, uint32_t len);

/* Service the transport once. Non-blocking, bounded work. */
void vosp_cdc_poll(vosp_cdc_t *c);

#ifdef __cplusplus
}
#endif
#endif
