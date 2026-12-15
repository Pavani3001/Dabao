/*
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 *
 * VaultOS record storage, Batch 1 R1 (cell format v2). HOST/SOFTWARE ONLY.
 * No physical RRAM function is referenced. See vault_layout.h for the map.
 *
 * Record cell (4096 bytes), integers big-endian. Page 0 is the header (the
 * commit marker, written LAST), pages 1..127 hold the serialized record.
 *   0   4  magic "VOSC"
 *   4   1  version (2)
 *   5   1  flags (bit0 = EMPTY marker, others 0)
 *   6   2  slot (0..126)
 *   8   4  generation (record: 1..0xFFFFFFFE; marker: the generation FLOOR)
 *   12  2  record_len (record: MIN..MAX; marker: 0)
 *   14  2  reserved (0)
 *   16  4  record_crc32 (marker: 0)
 *   20  8  format_id (full 64 bits; a 32-bit tag is never used as identity)
 *   28  4  header_crc32 over bytes 0..27
 *
 * Cell classes (all decided against the CURRENT format_id):
 *   M  EMPTY marker, valid header+CRC+format. all-0xFF / all-zero are NOT M.
 *   V  record that passed CRC, MAC and the in-payload slot/generation binding
 *   U  structurally valid record whose MAC or binding FAILED (tamper / wrong key)
 *   D  damaged: bad magic/version/CRC/fields, version-1 cell, all-0xFF, all-0
 *   R  valid v2 header from ANOTHER format instance (stale / replayed)
 * Version-1 cells are never accepted as version 2.
 *
 * Generation rule: g_next = max(g_valid, g_floor) + 1. g_valid comes only
 * from V cells, g_floor only from validated M markers. Generations found in
 * D, U or R headers never contribute. Exhaustion returns ERR_FULL; the
 * counter never wraps. The CRCs are accidental-corruption checks and are NOT
 * authenticity. The record MAC is the authority.
 *
 * NOT PROVIDED: rollback prevention against an attacker who can write RRAM.
 */
#ifndef VAULTOS_VAULT_STORE_H
#define VAULTOS_VAULT_STORE_H
#include <stdint.h>
#include "vault_layout.h"
#include "vault_record.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VAULT_STORE_PAGE_SIZE        VL_PAGE
#define VAULT_STORE_CELL_SIZE        VL_CELL
#define VAULT_STORE_CELLS_PER_SLOT   VL_CELLS_PER_SLOT
#define VAULT_STORE_MAX_SLOTS        VL_SLOTS      /* 127 */
#define VAULT_STORE_HEADER_SIZE      32u
#define VAULT_STORE_MAX_RECORD       (VAULT_STORE_CELL_SIZE - VAULT_STORE_HEADER_SIZE)
#define VAULT_STORE_BINDING_SIZE     8u
#define VAULT_STORE_MIN_RECORD       (VAULT_RECORD_OVERHEAD + VAULT_STORE_BINDING_SIZE)
#define VAULT_STORE_MAX_DATA         (VAULT_STORE_MAX_RECORD - VAULT_STORE_MIN_RECORD)
#define VAULT_STORE_FORMAT_ID_SIZE   8u
#define VAULT_STORE_CELL_VERSION     2u

#define VAULT_STORE_PARTITION_BASE   0x60200000UL
#define VAULT_STORE_CELL_AREA_BASE   VL_BASE
#define VAULT_STORE_CELL_AREA_END    VL_END
#define VAULT_STORE_WRITE_CEILING    (VAULT_STORE_CELL_AREA_END + 0xCA000UL)

#define VAULT_STORE_OK               0
#define VAULT_STORE_ERR_ARG          (-1)
#define VAULT_STORE_ERR_SLOT         (-2)   /* slot >= 127 */
#define VAULT_STORE_ERR_NOT_FOUND    (-3)   /* blank slot */
#define VAULT_STORE_ERR_CORRUPT      (-4)   /* no valid cell, damaged cells only */
#define VAULT_STORE_ERR_BACKEND      (-5)
#define VAULT_STORE_ERR_VERIFY       (-6)
#define VAULT_STORE_ERR_BUFFER       (-7)
#define VAULT_STORE_ERR_TOO_LARGE    (-8)
#define VAULT_STORE_ERR_LOCKED       (-9)
#define VAULT_STORE_ERR_CRYPTO       (-10)
#define VAULT_STORE_ERR_RANDOM       (-11)
#define VAULT_STORE_ERR_FULL         (-12)  /* generation counter exhausted */
#define VAULT_STORE_ERR_AUTH         (-13)  /* unauthenticated cell blocks the op */
#define VAULT_STORE_ERR_CONFLICT     (-14)  /* two valid cells, same generation, different content */
#define VAULT_STORE_ERR_DEGRADED     (-15)  /* valid cell plus a damaged cell: recovery needed */
#define VAULT_STORE_ERR_INDETERMINATE (-16) /* failure during/after commit: state unknown, no retry */
#define VAULT_STORE_ERR_STATE        (-17)  /* operation not allowed in this slot state */
#define VAULT_STORE_ERR_NOT_FORMATTED (-18) /* no format_id set */

typedef enum {
    VAULT_CLS_M = 0, VAULT_CLS_V, VAULT_CLS_U, VAULT_CLS_D, VAULT_CLS_R
} vault_cell_class_t;

typedef enum {
    VAULT_SLOT_BLANK = 0,   /* M,M */
    VAULT_SLOT_SINGLE,      /* V,M */
    VAULT_SLOT_REDUNDANT,   /* V,V different generations */
    VAULT_SLOT_DUP,         /* V,V equal generation, identical content */
    VAULT_SLOT_CONFLICT,    /* V,V equal generation, different content */
    VAULT_SLOT_DEGRADED,    /* V + D/R */
    VAULT_SLOT_TAMPER,      /* V + U */
    VAULT_SLOT_AUTHFAIL,    /* no V, at least one U */
    VAULT_SLOT_CORRUPT      /* no V, no U, at least one D/R */
} vault_slot_state_t;

#define VAULT_STORE_F_DUP        0x01u
#define VAULT_STORE_F_DEGRADED   0x02u
#define VAULT_STORE_F_TAMPER     0x04u

typedef struct {
    vault_slot_state_t state;
    vault_cell_class_t cls[2];
    uint32_t gen[2];        /* V: generation, M: floor, else 0 */
    int newest;             /* index of the newest V cell, -1 if none */
    uint32_t g_valid;       /* max generation over V cells (0 if none) */
    uint32_t g_floor;       /* max floor over M cells (0 if none) */
} vault_slot_info_t;

typedef struct {
    vault_backend_t backend;
    uint8_t format_id[VAULT_STORE_FORMAT_ID_SIZE];
    int format_set;
    uint8_t record[VAULT_STORE_MAX_RECORD];
    uint8_t verify[VAULT_STORE_MAX_RECORD];
    uint8_t payload[VAULT_STORE_MAX_RECORD];
} vault_store_t;

int vault_store_init(vault_store_t *store, const vault_backend_t *backend);

/* Zero the record/verify/payload workspaces (best effort). Every operation
 * already clears them before returning; this is for lock/recovery paths. */
void vault_store_clear_workspace(vault_store_t *store);

/* Set the format instance this store operates on. */
int vault_store_set_format(vault_store_t *store, const uint8_t *format_id8);

/* Address of a record cell. Slot 0..126, cell 0..1. */
int vault_store_cell_address(uint32_t slot, uint32_t cell, uint32_t *addr);

/* Marker helpers: need no keys. Used by FORMAT, wipe and recovery. */
int vault_store_marker_write(const vault_backend_t *be, uint32_t slot,
                             uint32_t cell, const uint8_t *format_id8,
                             uint32_t floor);
/* 1 = valid marker for this format (floor stored), 0 = not a marker for it,
 * <0 = backend error. */
int vault_store_marker_check(const vault_backend_t *be, uint32_t slot,
                             uint32_t cell, const uint8_t *format_id8,
                             uint32_t *floor_out);

/* Classify both cells. Needs an unlocked vault and a format id. */
int vault_store_slot_info(vault_store_t *store, uint32_t slot,
                          vault_slot_info_t *info);

/*
 * Store data in a slot (see the slot table in the R1 design):
 *   BLANK      -> cell 0                 SINGLE -> the M cell
 *   REDUNDANT  -> older cell (pre-marker) DUP    -> cell 1 (pre-marker)
 *   CONFLICT   -> ERR_CONFLICT  DEGRADED -> ERR_DEGRADED
 *   TAMPER/AUTHFAIL -> ERR_AUTH  CORRUPT -> ERR_CORRUPT      (no write)
 * A V cell about to be overwritten first receives an EMPTY marker (after
 * encryption, before the record pages), so an interrupted update leaves M
 * (benign) rather than D. Failures before the header write return BACKEND or
 * VERIFY and leave the newest valid cell untouched. A failure at the header
 * write, header read-back, or final validation returns ERR_INDETERMINATE and
 * is never retried automatically.
 */
int vault_store_put(vault_store_t *store, uint32_t slot,
                    const uint8_t *data, uint32_t len,
                    uint32_t *generation_out);

/*
 * Return the newest V cell's data. `out` (capacity bytes) is zeroed first, so
 * every non-OK return leaves it zero. *flags_out (optional) reports DUP,
 * DEGRADED and TAMPER conditions. CONFLICT -> ERR_CONFLICT (no data).
 * NOT_FOUND for BLANK, AUTH when no V and a U exists, CORRUPT otherwise.
 */
int vault_store_get(vault_store_t *store, uint32_t slot,
                    uint8_t *out, uint32_t capacity,
                    uint32_t *len_out, uint32_t *generation_out,
                    uint32_t *flags_out);

/* Batch 3A proof classifier: with candidate keys installed, *found = 1 when
 * any cell classifies V under format ID fid8 (first match stops the scan).
 * No plaintext fingerprints, no plaintext output, workspace zeroed on every
 * exit. Errors: ERR_ARG, ERR_LOCKED (no keys), ERR_BACKEND (read error,
 * *found = 0), ERR_CRYPTO. Independent of the store's own format ID. */
int vault_store_proof_find(vault_store_t *store, const uint8_t *fid8,
                           int *found);

/* Wipe both cells of a slot with markers. Works locked or unlocked; the floor
 * is the trusted maximum known (V and M when unlocked, M only when locked). */
int vault_store_wipe_slot(vault_store_t *store, uint32_t slot);

/* Recovery. DISCARD: replace D/R/U cells with markers, keep V and M cells.
 * Allowed in DEGRADED, TAMPER, AUTHFAIL, CORRUPT, else ERR_STATE.
 * KEEP: CONFLICT only; `keep_cell` (0/1) is retained, the other becomes a
 * marker with floor = the conflicting generation. */
int vault_store_recover_discard(vault_store_t *store, uint32_t slot);
int vault_store_recover_keep(vault_store_t *store, uint32_t slot,
                             uint32_t keep_cell);

#ifdef __cplusplus
}
#endif
#endif
