/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * USB CDC transport adapter for VOSP/1. See vault_cdc_transport.h.
 * Calls only the VOSP/1 parser and the injected CDC callbacks.
 */
#include "vault_cdc_transport.h"
#include <stddef.h>

_Static_assert(VOSP_CDC_TX_QUEUE >= 2u * VOSP_MAX_RESPONSE,
               "the transmit queue must hold at least two maximum responses");

static void zero_bytes(void *ptr, uint32_t n)
{
    volatile uint8_t *b = (volatile uint8_t *)ptr;
    while (n > 0) {
        *b++ = 0;
        n--;
    }
}

/* Parser output sink: all-or-nothing append to the transmit queue. */
static int queue_sink(void *ctx, const uint8_t *data, uint32_t len)
{
    vosp_cdc_t *c = (vosp_cdc_t *)ctx;
    uint32_t pos;

    if (len > VOSP_CDC_TX_QUEUE - c->tx_count) {
        c->responses_dropped++;
        return -1;
    }
    pos = (c->tx_head + c->tx_count) % VOSP_CDC_TX_QUEUE;
    for (uint32_t i = 0; i < len; i++) {
        c->tx[pos] = data[i];
        pos = (pos + 1u) % VOSP_CDC_TX_QUEUE;
    }
    c->tx_count += len;
    return 0;
}

/* Drop the parser state and every queued response. Received bytes are
 * discarded only when asked: at connect time they belong to the new session
 * (a host may send right after it raises DTR), and were already being
 * discarded while the link was down. */
/* After our own tx_clear the FIFO is empty, so tx_available() is its capacity. */
static void sample_fifo_cap(vosp_cdc_t *c)
{
    uint32_t a = c->ops.tx_available(c->ops.ctx);
    if (a > c->tx_fifo_cap) {
        c->tx_fifo_cap = a;
    }
}

static void reset_session(vosp_cdc_t *c, int discard_rx)
{
    const int outer = c->in_reset;       /* a disconnect keeps it set past us */
    c->in_reset = 1;                     /* visible to the reset hook's callbacks */
    if (c->hook_reset != NULL) {
        c->hook_reset(c->hook_ctx, queue_sink, c);
    } else {
        vosp_init(&c->proto, queue_sink, c);
    }
    zero_bytes(c->tx, sizeof(c->tx));
    c->tx_head = 0;
    c->tx_count = 0;
    c->ops.tx_clear(c->ops.ctx);
    sample_fifo_cap(c);
    if (discard_rx) {
        c->ops.rx_flush(c->ops.ctx);
    }
    c->in_reset = outer;
}

/* The whole disconnect: reset (partial line, queue, FIFO, RX) and the
 * disconnect callback, all with in_reset set, so nothing triggered from it
 * (for VOSP/2: the session lock) can queue output such as an ERR 308. */
static void disconnect_session(vosp_cdc_t *c)
{
    c->in_reset = 1;
    reset_session(c, 1);                 /* partial line and unsent output are dropped */
    c->was_connected = 0;
    if (c->on_disconnect != NULL) {
        c->on_disconnect(c->disconnect_ctx);
    }
    c->in_reset = 0;
}

int vosp_cdc_init(vosp_cdc_t *c, const vosp_cdc_ops_t *ops)
{
    if (c == NULL || ops == NULL || ops->connected == NULL ||
        ops->rx_available == NULL || ops->rx_read_char == NULL ||
        ops->tx_available == NULL || ops->tx_write == NULL ||
        ops->tx_flush == NULL || ops->rx_flush == NULL ||
        ops->tx_clear == NULL) {
        return -1;
    }
    zero_bytes(c, sizeof(*c));
    c->ops = *ops;
    vosp_init(&c->proto, queue_sink, c);
    return 0;
}

/* Stage 7B: 1 if the CDC TX FIFO is known to be empty. tx_available() is the
 * free space, so it equals the capacity exactly when the FIFO is empty; the
 * capacity is the largest value seen (sampled after our own clears too). */
static int fifo_empty(vosp_cdc_t *c)
{
    uint32_t a = c->ops.tx_available(c->ops.ctx);
    if (a > c->tx_fifo_cap) {
        c->tx_fifo_cap = a;
    }
    return c->tx_fifo_cap > 0u && a >= c->tx_fifo_cap;
}

/* Stage 7B (R-USB3): stop-and-wait. See vosp_cdc_set_tx_gate in the header. */
static void pump_tx_gated(vosp_cdc_t *c)
{
    uint32_t chunk, contiguous, done;

    if (!fifo_empty(c)) {
        /* Our last hand-over is still in the FIFO (the endpoint was busy when
         * we flushed). Never add bytes behind it; retrying the flush is a
         * no-op while the endpoint is busy. */
        c->ops.tx_flush(c->ops.ctx);
        c->tx_inflight = 1;
        return;
    }
    if (c->tx_inflight || c->tx_count == 0u) {
        return;
    }
    chunk = c->tx_count;
    contiguous = VOSP_CDC_TX_QUEUE - c->tx_head;
    if (chunk > contiguous) {
        chunk = contiguous;
    }
    if (chunk > VOSP_CDC_TX_CHUNK) {
        chunk = VOSP_CDC_TX_CHUNK;
    }
    if (chunk > c->tx_fifo_cap) {
        chunk = c->tx_fifo_cap;
    }
    if ((chunk & 63u) == 0u) {
        chunk--;                         /* >= 64 here: never a ZLP multiple */
    }
    done = c->ops.tx_write(c->ops.ctx, c->tx + c->tx_head, chunk);
    if (done == 0u) {
        return;                          /* no progress: try again next poll */
    }
    if (done > chunk) {
        c->tx_errors++;                  /* transport claims more than offered */
        done = chunk;
    }
    zero_bytes(c->tx + c->tx_head, done);    /* the bytes now belong to the CDC */
    c->tx_head = (c->tx_head + done) % VOSP_CDC_TX_QUEUE;
    c->tx_count -= done;
    c->tx_inflight = 1;
    c->tx_arms++;
    c->ops.tx_flush(c->ops.ctx);
}

/* Move queued bytes into the CDC transmit FIFO as far as it has room. */
static void pump_tx(vosp_cdc_t *c)
{
    int wrote = 0;

    if (c->tx_gate) {
        pump_tx_gated(c);
        return;
    }
    for (uint32_t guard = 0; guard < 8u && c->tx_count > 0; guard++) {
        uint32_t room = c->ops.tx_available(c->ops.ctx);
        uint32_t chunk = c->tx_count;
        uint32_t contiguous = VOSP_CDC_TX_QUEUE - c->tx_head;
        uint32_t done;

        if (room == 0) {
            break;
        }
        if (chunk > room) {
            chunk = room;
        }
        if (chunk > contiguous) {
            chunk = contiguous;
        }
        done = c->ops.tx_write(c->ops.ctx, c->tx + c->tx_head, chunk);
        if (done == 0) {
            break;                       /* no progress: try again next poll */
        }
        if (done > chunk) {
            c->tx_errors++;              /* transport claims more than offered */
            done = chunk;
        }
        /* Batch 1 correction A: the `done` bytes now belong to the CDC FIFO.
         * Clear exactly those queue bytes (they are contiguous, inside
         * [tx_head, tx_head + chunk)); unsent bytes are left untouched. */
        zero_bytes(c->tx + c->tx_head, done);
        c->tx_head = (c->tx_head + done) % VOSP_CDC_TX_QUEUE;
        c->tx_count -= done;
        wrote = 1;
    }
    if (wrote) {
        c->ops.tx_flush(c->ops.ctx);
    }
}

int vosp_cdc_queue_write(void *ctx, const uint8_t *data, uint32_t len)
{
    if (ctx == NULL || (data == NULL && len != 0)) {
        return -1;
    }
    return queue_sink(ctx, data, len);
}

int vosp_cdc_discard_tx_report(vosp_cdc_t *c)
{
    int lost;
    if (c == NULL || c->ops.tx_clear == NULL || c->ops.tx_available == NULL) {
        return 0;
    }
    lost = c->tx_count > 0u ||
           (c->tx_fifo_cap > 0u && c->ops.tx_available(c->ops.ctx) < c->tx_fifo_cap);
    zero_bytes(c->tx, sizeof(c->tx));
    c->tx_head = 0;
    c->tx_count = 0;
    c->ops.tx_clear(c->ops.ctx);
    sample_fifo_cap(c);
    return lost ? 1 : 0;
}

void vosp_cdc_discard_tx(vosp_cdc_t *c)
{
    (void)vosp_cdc_discard_tx_report(c);
}

void vosp_cdc_discard_tx_cb(void *c)
{
    vosp_cdc_discard_tx((vosp_cdc_t *)c);
}

int vosp_cdc_in_reset(const vosp_cdc_t *c)
{
    return c != NULL && c->in_reset;
}

void vosp_cdc_link_down(vosp_cdc_t *c)
{
    if (c == NULL) {
        return;
    }
    c->link_down_events++;               /* latched until vosp_cdc_poll */
    if (c->ops.tx_clear != NULL) {
        c->ops.tx_clear(c->ops.ctx);     /* R3-1b: FIFO indices now; armed transfer untouched */
    }
}

int vosp_cdc_set_tx_gate(vosp_cdc_t *c, int on)
{
    if (c == NULL) {
        return -1;
    }
    c->tx_gate = on ? 1 : 0;
    c->tx_inflight = 0;
    return 0;
}

void vosp_cdc_tx_complete(vosp_cdc_t *c)
{
    if (c == NULL || c->ops.tx_available == NULL) {
        return;
    }
    c->tx_completions++;
    /* TinyUSB flushes the FIFO right after this hook: bytes still in it will
     * become the next transfer, so the gate stays closed for that one. */
    c->tx_inflight = fifo_empty(c) ? 0 : 1;
}

void vosp_cdc_tx_reset(vosp_cdc_t *c)
{
    if (c == NULL) {
        return;
    }
    c->tx_resets++;
    c->tx_inflight = 0;
}

int vosp_cdc_set_disconnect_cb(vosp_cdc_t *c, void (*cb)(void *dctx), void *dctx)
{
    if (c == NULL) {
        return -1;
    }
    c->on_disconnect = cb;
    c->disconnect_ctx = cb != NULL ? dctx : NULL;
    return 0;
}

int vosp_cdc_set_protocol(vosp_cdc_t *c, vosp_cdc_feed_fn feed,
                          vosp_cdc_reset_fn reset, void *pctx)
{
    if (c == NULL || c->ops.connected == NULL || (feed == NULL) != (reset == NULL)) {
        return -1;
    }
    c->hook_feed = feed;
    c->hook_reset = reset;
    c->hook_ctx = feed != NULL ? pctx : NULL;
    reset_session(c, 0);
    return 0;
}

void vosp_cdc_poll(vosp_cdc_t *c)
{
    uint32_t budget, ev;
    int dropped, connected;

    if (c == NULL || c->ops.connected == NULL) {
        return;
    }
    /* R3-1: consume every pending link-down event exactly once (coalesced). */
    ev = c->link_down_events;
    dropped = ev != c->link_down_seen;
    c->link_down_seen = ev;
    connected = c->ops.connected(c->ops.ctx);
    if (dropped || !connected) {
        if (c->was_connected) {
            disconnect_session(c);       /* even if the link is already up again */
        }
        if (!connected) {
            c->ops.rx_flush(c->ops.ctx); /* stale bytes must not run after reconnect */
            return;
        }
    }
    if (!c->was_connected) {
        reset_session(c, 0);             /* new session starts clean, input kept */
        c->was_connected = 1;
        c->sessions++;
    }

    pump_tx(c);

    budget = VOSP_CDC_RX_BUDGET;
    while (budget > 0u) {
        uint8_t b;
        int32_t ch;

        /* Take input only while a maximum-size response still fits. */
        if (VOSP_CDC_TX_QUEUE - c->tx_count < VOSP_MAX_RESPONSE) {
            break;
        }
        if (c->ops.rx_available(c->ops.ctx) == 0) {
            break;
        }
        ch = c->ops.rx_read_char(c->ops.ctx);
        if (ch < 0) {
            c->rx_errors++;
            break;
        }
        b = (uint8_t)ch;
        if ((c->hook_feed != NULL ? c->hook_feed(c->hook_ctx, &b, 1)
                                  : vosp_feed(&c->proto, &b, 1)) != 0) {
            c->tx_errors++;
        }
        b = 0;                           /* do not keep the received byte */
        budget--;
    }
    pump_tx(c);
}
