# VaultOS Batch 3A: META REPAIR, Data Presence, FORMAT AUTH

Status: **host-only implementation.** Tested in the byte-array RRAM simulator only.
Not wired to `main.c` or USB firmware. **No hardware validation has been done.**
Real secrets remain blocked.

## What was added

| Area | Where | Behaviour |
|---|---|---|
| Data presence | `vault_presence.c/.h` | Read-only scan of all 254 cells. Each cell is classed EMPTY, RECORD, FOREIGN, V1_RECORD, MALFORMED, PARTIAL or UNKNOWN. The SIM_ERASED class exists only in host-simulator builds. Any read error aborts the scan, and a partial scan never authorizes anything. |
| META REPAIR | `vault_repair.c/.h`, `vault_session.c` | Non-destructive. It needs proof that the supplied secret authenticates a current-format record. It builds a deterministic M′ (seq 2) and runs the raw-copy algorithm (D6). It never writes descriptors or record cells. |
| FORMAT AUTH | `vault_session.c` | Option A: every distinct format ID that holds data must be proven by its own V record before a whole-vault FORMAT. |
| Proof classifier | `vault_store_proof_find` | Uses the same code as normal classification but never computes plaintext fingerprints. It stops at the first V cell, decrypts nothing when the key is wrong, and zeroes the workspace on every exit. |
| `cinfo_t` cleanup | `vault_store.c` | All six public classification entry points are single-exit wrappers that zero their `cinfo_t` locals. |
| Confirmation binding | `vault_session.c` | A SHA-256 snapshot taken at REQUEST is recomputed at CONFIRM; any difference returns 304 and nothing is written. The snapshot covers: the operation and target, layout state, format ID and descriptor sequence, both raw descriptor pages, both raw metadata copies, all 254 cell classes with the format IDs of data cells, the proven set, and the M′ digest. |
| Back-off | `vault_session.c` | RAM only, non-blocking 310, 1/2/4/8 s. Active only when `time_reliable` is set. Read errors do not count. It resets on successful authentication, disconnect and reboot. |
| PROV / WIPE | `vault_session.c` | PROV requires every cell to be positively empty. WIPE VAULT requires an UNLOCKED session and no unknown, legacy or foreign data. |
| VOSP/2 | `vault_proto2.c/.h` | `META REPAIR BEGIN/SECRET/CONFIRM/CANCEL`, `FORMAT AUTH BEGIN/SECRET/CANCEL`, and error codes 307, 309, 310, 311, 312 and 313. VOSP/1 is unchanged. |

## What is guaranteed in software, and only in the simulator model

- **Fail-closed classification.** UNKNOWN, MALFORMED and PARTIAL cells are never treated as empty. Any read error aborts the operation with no writes.
- **Destruction gates.** Unauthenticated FORMAT is allowed only when all 254 cells are positively empty. FORMAT AUTH requires a proof for every data-bearing format ID and no unknown cells.
- **Repair scope.** META REPAIR writes metadata pages only. Simulated power cuts at every page, with 0-byte and 16-byte tears, never select a forged copy over a complete M′, and a retry always completes.
- **Mutation coverage.** All 11 required mutations are caught by the host tests.

## Residual risks (D3) and limitations

- **D3, FORMAT RESUME.** RESUME is an unauthenticated continuation of an already confirmed destructive operation. Only someone who can write RRAM can create a FORMAT_INCOMPLETE state that was never confirmed. Such an attacker can already destroy data, but RESUME will complete that destruction.
- **Marker headers are not erasure.** Old ciphertext pages remain in RRAM after FORMAT, WIPE and DISCARD.
- **Confirmation codes are accident prevention only.** They are returned over the same channel and are not authorization. A compromised host that sees the secret can do anything the owner can.
- **The binding covers classifications, not raw cell bytes.** A change inside a cell that keeps its class, such as a marker floor, does not void a confirmation.
- **No compiler-resistant erasure is claimed.** `vl_secure_zero` is volatile best effort. Registers, spilled temporaries and other stack frames are not covered. Host tests can only observe the buffers they can reach.
- **Back-off is not a security control.** The secret is 256 bits, and reconnecting resets the back-off.
- **The META REPAIR timing reveals the position of the first valid record.** This is only visible to a caller who supplied the correct secret.

## Unresolved hardware-dependent dead ends (D8)

These are documented, not solved. No presence mechanism is invented.

1. **Uncharacterized erased RRAM.** Firmware classifies all-0xFF and all-0x00 as UNKNOWN. **First-install FORMAT on real RRAM is therefore refused** (311) until the erased state is characterized and approved. The simulator's all-0xFF rule is compiled only with `VAULTOS_SIM_ERASED_FF` and `VAULTOS_HOST_TEST`, and it is a compile error under RISC-V.
2. **Lost master secret with data present.** No software path destroys data without proof.
3. **FMT_CONFLICT, or any whole-area operation, with MALFORMED, PARTIAL or UNKNOWN cells.** These are refused; META REPAIR needs a consistent COMPLETE descriptor.
4. **Legacy v1 records** cannot be attributed to a format ID or proven (313).
5. **An unsupported metadata copy** makes the layout UNSUPPORTED, and META REPAIR refuses to overwrite it.
6. **An empty provisioned vault with forged metadata:** there is no record to prove ownership.

Resolving any of these needs owner decisions together with hardware characterization, such as the erased state, a physical presence input, or a reflash and erase procedure. None of that is authorized yet.

## Hardware-only unknowns (not tested)

- RRAM erased value.
- Page-write atomicity and power-loss behaviour.
- Read errors versus silently wrong data.
- Real data-presence classes.
- Proof and presence scan timing (up to about 1 MiB is read per scan, twice per confirmation).
- TRNG quality.
- Reflash exposure through bootwait and the public developer key.
- Persistent-mode behaviour.
