# VaultOS Batch 3D: USB TX Path and Disconnect Hardening

> **SUPERSEDED IN PART BY STAGES 7B AND 7C.** This document records the state
> after Batch 3D Stage 6 and is kept as written below this banner. Since then:
> R-USB3 (a bulk completion chaining a FIFO transfer) is FIXED IN SOFTWARE by
> stop-and-wait transmission, HARDWARE VALIDATION REQUIRED, and the transfer
> bound is now 511 bytes, not 512; the TinyUSB CDC buffers (FIFO storage,
> `epin`, `epout`) are zeroed in software, while the Corigine staging buffers
> are not (UNRESOLVED); VOSP/1 is built by `bao_flash.bat build-vosp1
> vaultos_usb` (the VOSP/1 and VOSP/2 images and hashes in section 3.2 are
> superseded); and the worst-case stack analysis was repeated (static
> estimate). Sections 3.1 to 3.3 and 4 below describe the older state. R-USB1,
> F1-M1, suspend and unplug detection, the disabled idle lock and the missing
> silicon validation are unchanged. Current status:
> `docs/VAULTOS_SOFTWARE_READINESS_REPORT.md`,
> `docs/VAULTOS_BATCH3D_STAGE7B_IMPLEMENTATION_REPORT.md` and
> `docs/VAULTOS_BATCH3D_FINAL_SOFTWARE_AUDIT.md`. VOSP/1 is not a verified
> fallback.
Status: implemented in software and verified on the host and by build/ELF
inspection only. **Nothing in Batch 3D has run on a board.** No serial port,
reset, flash or RRAM operation took place during Batch 3D.

Scope: the USB CDC transmit path, session-driven clearing of queued output,
and disconnect handling of the VOSP/2 firmware (`examples/vaultos_usb`).

---

## 1. Background

The Batch 3D Stage 1 audit found (F1) that every lock or recovery transition
cleared all queued output, even when nothing sensitive was pending. STATUS in
an unhealthy layout and LOCK while already LOCKED could therefore cut replies
mid-line and leave a pipelining host out of step. Stage 2 added a host test
harness with a three-stage model of the TX path, built from the TinyUSB and
Corigine sources:

1. the application TX ring (`vosp_cdc_t.tx`, 2048 bytes);
2. the TinyUSB CDC TX FIFO (512 bytes; `tu_fifo_clear` resets indices only);
3. the endpoint transfer in flight (up to 512 bytes; nothing in the
   application can cancel it).

## 2. Changes

### 2.1 Option A: discard queued output only when leaving UNLOCKED

- `vault_session.c` `clear_sensitive()` records
  `had_plaintext = (state == VSESS_UNLOCKED)` before any change, and calls the
  TX clear callback only when it is true.
- Unchanged and unconditional on every lock/recovery transition: keys locked
  (`vault_keys_lock`), provisioning values, pending confirmation, META REPAIR /
  FORMAT AUTH flow state, unlocked layout identity, store workspace.
- Plaintext replies (GET, LIST, VERIFY, WIPE/RECOVER codes) are produced only
  while UNLOCKED, and every exit from UNLOCKED runs `clear_sensitive()` first,
  so this loses no protection. The invariant is host-tested (TX-path T12).
- State transitions and `recovery_entries` are unchanged.

### 2.2 Option B: `ERR 308 OUTPUT_DISCARDED`

- Notice bytes: `"\r\n" "ERR 308 OUTPUT_DISCARDED" "\r\n"` (28 bytes,
  `VOSP2_DISCARD_NOTICE` in `vault_proto2.h`). Code 308 was unused; no command
  ever returns it.
- Sent by `vault_app.c` `app_on_clear()` only when all of these hold: the
  session is leaving UNLOCKED (Option A), the discard actually lost bytes from
  the application ring or the CDC FIFO, the transport is not in a reset, and
  the link is connected.
- Order on the wire: surviving (in-flight) bytes, the notice, the reply of the
  command that caused the discard, later replies.
- The leading CRLF ends a cut line; a cut on a line boundary yields an empty
  line, which hosts must ignore. The host resync rule is in `vault_proto2.h`.
- Discard detection uses only the existing `tx_available` callback
  (`tud_cdc_n_write_available` = `tu_fifo_remaining` = depth − count), sampled
  right after the transport's own `tx_clear` to learn the capacity. No new
  driver API was added.
- The notice does **not** repair a transfer that was already in flight.

### 2.3 R3-1: DTR-drop disconnect latch

- `main.c` (VOSP/2 build only): `tud_cdc_line_state_cb` calls
  `vault_app_link_down(&g_app)` when DTR is low; `tud_umount_cb` calls it
  unconditionally. Existing console prints are kept.
- `vosp_cdc_link_down()` increments `link_down_events` and calls
  `ops.tx_clear`. It does no session teardown, protocol work, crypto, storage
  access or blocking.
- `vosp_cdc_poll()` consumes all pending events at once (`link_down_seen`).
  If the link was connected it runs the normal disconnect (lock, discard, RX
  flush) even when DTR has already risen again, then the normal connect path,
  so a rapid drop/rise yields a fresh LOCKED session. Several drops before one
  poll merge into one teardown; an event with no prior connection tears
  nothing down.
- Threading assumption: TinyUSB callbacks run inside `tud_task()` in the
  main-loop thread. This firmware polls the USB controller and does not enable
  CPU interrupts (`crt0.S` clears `mstatus.MIE`/`mie`; `irq_init()` and
  `timer0_start_*()` are never called). The latch is **not ISR-safe** without
  added synchronisation.
- Audit note (Stage 4C step 1): with polled event delivery a fast drop/rise
  could not be missed in practice; the latch is defence in depth against
  future interrupt delivery and also closes part of R-USB3.

### 2.4 R3-1b: immediate CDC TX FIFO index clear

- On a DTR drop or unmount, `ops.tx_clear` runs at once:
  `cdc_tx_clear` → `tud_cdc_n_write_clear(0)` → `tu_fifo_clear`, which resets
  the FIFO read/write indices (`tusb_fifo.c:895`). Under OSAL "none" its lock
  is a no-op.
- This prevents the FIFO contents being chained into a new transfer when the
  DTR ACK is processed before a bulk completion.
- It **does not erase the FIFO memory** and **does not cancel an armed
  endpoint transfer**.

### 2.5 `in_reset`

- `in_reset` is 1 for the whole of `reset_session()` (it saves and restores
  the previous value) and for the whole disconnect (`disconnect_session()`),
  including `on_disconnect`.
- `app_on_clear()` never queues the ERR 308 notice while `in_reset` is set, so
  connect and disconnect handling cannot produce it (host-tested).

### 2.6 VOSP/1 compatibility

- VOSP/1 (`vault_proto.c/.h`) is unchanged. The transport additions are inert
  unless `vosp_cdc_link_down()` is called, which happens only in the VOSP/2
  build. Host tests show byte-identical VOSP/1 output, including across a
  consumed latch.
- In the VOSP/1 image the callbacks only print; `vosp_cdc_link_down` is
  present (the SDK builds without `-ffunction-sections`) but has no caller.

### 2.7 VOSP/2 default firmware integration

- VOSP/2 remains the default (`VAULTOS_PROTOCOL_VOSP1` not defined).
- `g_app` is declared above the TinyUSB callbacks and initialised by
  `vault_app_init()` before `tusb_init()`, so no callback can run first.
- Main loop: `dcd_corigine_poll_pending_events(0)`, `tud_task()`,
  `vault_app_poll()`.

### 2.8 Files changed in Batch 3D (SHA-256)

| File | SHA-256 |
|---|---|
| `examples/vaultos_usb/main.c` | `54C821F18DA9B34DC65C0D75396A41C24468F78CAFBA7327ED2D17131753C9A8` |
| `examples/vaultos_usb/vault_session.c` | `5DEFD243911574082BEEAFE3DF665E253C59FF24EF4D1029B679EFC7D7BA3451` |
| `examples/vaultos_usb/vault_session.h` | `8B1DFAC0BBF7EB7A588137C40ADD3FF9792CCA37E337176095DBC8C9E215C19C` |
| `examples/vaultos_usb/vault_cdc_transport.c` | `C9942496BA1A4FDF14CF6AC10D0532DC2767A71531759675692BBD47FE80AE4A` |
| `examples/vaultos_usb/vault_cdc_transport.h` | `103E1D4A88EBE05BA8E391A5E048D95999E425790E2C26C9BF4E49039AB4FD8C` |
| `examples/vaultos_usb/vault_app.c` | `DB363D6EB0B1A1C8684B04BB4CA34DACFBC8D53DF7EF5FD00626A73D3772589F` |
| `examples/vaultos_usb/vault_app.h` | `5EEE429E7DC4BBF6DD1E95EE4AD038AFAA8FDC2720F5967FE7C061090C27B2E8` |
| `examples/vaultos_usb/vault_proto2.h` | `315235E50A2E55C99417A9A2A7497A3DB89E84FC9BC50125661C22AC646CE89A` |
| `tests/vault_session_host/test_vault_session_host.c` | `F71293CC5F26F0D7381AC91D2C2438785FB0BDAE58F4A3D0FD27FDC63AF18C00` |
| `tests/vault_cdc_host/test_vault_cdc_host.c` | `3086625BBA93696BFD584826E9E8C13585E23DD78794932F1D5C0ADFC10D93AD` |
| `tests/vault_app_host/test_vault_app_host.c` | `61FFF22EF51144724844385D835E8851B11494B9E08373433F44B17DE056A3E6` |
| `tests/vault_txpath_host/test_vault_txpath_host.c` | `C96BB1504AC83C23BA99F69DB08AF99D81F3E594EC6F125134FA37FC7D67698F` |
| `tests/vault_txpath_host/build_and_run.ps1` | `E7409D7CEE6B7137B659D77DBAA15B5769F4A3D254C6A69905132DAE6A733195` |

Not changed by Batch 3D: `vault_proto2.c`, `vault_proto.c/.h`, `vault_record.*`,
`vault_keys.c`, `vault_rram_adapter.*`, `tusb_config.h`, the AES, TRNG, SHA and
RRAM drivers, TinyUSB, the Corigine driver and `bao_flash.bat`.

## 3. Evidence

### 3.1 Host regression (re-run in Batch 3D Stage 6)

| Suite | Result |
|---|---|
| TX path (three-stage model) | 25/25 PASS, 5 XFAIL (known limitations, section 4), 0 XPASS |
| CDC transport | 29/29 |
| App wiring | 13/13 |
| Session | 22/22 |
| VOSP/2 protocol | 11/11 |
| VOSP/1 protocol | 15/15 |
| Repair (sim-erased and firmware-rules variants) | 24/24 and 24/24 |
| FORMAT / Store / Record / Adapter | 14/14 / 20/20 / 14/14 / 4/4 |
| Key binding / Keys / HKDF | 2/2 / 7/7 / 8 PASS, ALL PASS |
| AES / TRNG | 8/8 + 4/4, success-path digest identical / 11 PASS, ALL PASS |
| Provisioning tool (Python) | 24 tests OK |

All suites exited 0. Host tests use a fake CDC device and simulated RRAM; they
are not USB, TinyUSB, Corigine or RRAM validation.

### 3.2 Firmware builds (Batch 3D Stage 5)

| Variant | Result | UF2 SHA-256 (re-hashed in Stage 6) |
|---|---|---|
| VOSP/2, official `bao_flash.bat build vaultos_usb` | 0 warnings, "No forbidden addresses found", "BUILD SUCCESS"; text 64,552, data 24, bss 54,180; 256 UF2 blocks, `0x60060000`–`0x60070000`, family `0xa7d76373` | `3928A48EF43D3EFA47EBFDC5AF105599E55638EAC672C4AABF60B49B33ED7A47` (131,072 bytes) |
| VOSP/1, out of tree (official flags and objects, only `main.c` recompiled with `-DVAULTOS_PROTOCOL_VOSP1`; the script has no define hook) | compile, link, objcopy, sign all exit 0, no warnings; text 26,784, data 24, bss 34,012; 108 UF2 blocks, `0x60060000`–`0x60066c00`, family `0xa7d76373` | `0B1F0D887D81E551FDD8544E45A42922B33F4535E9B0963169499792486F3AB6` (55,296 bytes) |

The Stage 5 build logs were not kept; the build results above are the Stage 5
record. The artifacts' hashes, sizes, block counts, ranges and family were
recomputed from the files in Stage 6. A hash identifies a file; it does not
show that any image was flashed or ran.

### 3.3 Cross-compile and ELF inspection

- `-Werror` cross-compiles of `main.c`, `vault_cdc_transport.c`, `vault_app.c`
  and `vault_session.c` for VOSP/2, VOSP/1 and `VAULTOS_TIME_RELIABLE=1`: 12 of
  12 clean (Stage 5; not re-run in Stage 6).
- `-fstack-usage` (Stage 5): `tud_cdc_line_state_cb` 32 bytes, `tud_umount_cb`
  16, `vault_app_link_down` 0, `vosp_cdc_link_down` 0, `app_on_clear` 16,
  `vosp_cdc_poll` 48; all static. The full worst-case stack analysis was not
  repeated after Batch 3D.
- ELF (re-checked in Stage 6): no undefined symbols in either image.
  VOSP/2 call edges `tud_cdc_line_state_cb` → `vault_app_link_down` (only when
  DTR is low, `bnez a1`), `tud_umount_cb` → `vault_app_link_down`,
  `vault_app_link_down` → `vosp_cdc_link_down`, which tail-calls `ops.tx_clear`
  (`cdc_tx_clear` → `tud_cdc_n_write_clear`). VOSP/1: both callbacks only call
  `mini_printf`; no `vault_app_*` code is linked.

## 4. Unresolved limitations

None of these is fixed by passing host tests. "Blocks real secrets" means real
secrets must not be used while the item is open.

| ID | Impact | Current mitigation | Unresolved | Needs | Blocks real secrets |
|---|---|---|---|---|---|
| R-USB1a/b | A transfer already armed on the USB endpoint (up to 512 bytes, possibly GET plaintext) is not cancelled. It reaches the closing session if the host keeps reading, or the next program that opens the port if it does not | Replies are small; R3-1b stops further FIFO bytes being chained; the Batch 3C probe requires an exact first STATUS and stops on unsolicited bytes | No endpoint-abort API in this TinyUSB; host (Windows `usbser`) behaviour after close unknown | Hardware validation (characterise) and possibly a software/driver change (separate decision) | **Yes** |
| R-USB2 | TinyUSB TX FIFO, IN endpoint buffer and Corigine staging buffer keep recent outbound bytes; RX FIFO, OUT endpoint and staging keep inbound secret hex (UNLOCK, PROV SECRET, ...) until overwritten | Application buffers are zeroed; FIFO indices are reset; nothing claims erasure | Driver buffers are private to the driver; SRAM retention across reset unknown | Software (a reviewed driver-level zeroing change) and hardware validation (retention, debug access) | **Yes** |
| R-USB3 | If a bulk completion is processed before the DTR ACK, one more chained transfer of up to 512 bytes can leave after the port closed | R3-1b closes the DTR-ACK-first ordering; the residual is bounded to one transfer and then falls under R-USB1 | Ordering is decided by the host and controller | Hardware validation; optional software (stop-and-wait staging) | **Yes** (as part of R-USB1) |
| F1-M1 | A line cut inside an in-flight transfer stays malformed, for example `OK GET le`, and can look like a final line | ERR 308 follows the cut; host resync rule in `vault_proto2.h`; one command at a time | In-flight bytes cannot be recalled | Software only if framing changes (sequence numbers, a VOSP/3); otherwise an accepted limitation | No (integrity/availability; any plaintext exposure is covered by R-USB1) |
| Fast-reopen RX loss | Bytes a reopened host sends in the same main-loop iteration as a drop/rise are flushed with the old session's input | Deliberate: stale bytes must never run; hosts time out and retry; the probe sends only after the operator gate | By design | None, or hardware observation of frequency | No |
| Suspend/resume in one batch | A suspend and resume processed together is not seen as a disconnect; the session continues on the same host | A suspend spanning a poll makes `tud_ready()` false and locks | Policy not decided (lock on suspend or not) | Software policy decision; hardware observation | Not by itself; decide together with the idle-timeout policy |
| Latch threading | The latch assumes callbacks and polling run in one thread | Verified: interrupts are not enabled in this firmware | No synchronisation for interrupt context | Software if interrupt delivery is ever enabled | No, while the configuration is unchanged |
| Idle timeout off | `VAULTOS_TIME_RELIABLE=0`: an unlocked session stays unlocked until LOCK or disconnect; no unlock back-off | LOCK and disconnect lock; host tests cover the reliable-time code path | `millis()` rate on silicon unverified | Hardware validation, then a configuration change and review | **Yes** |
| No silicon validation | No VaultOS code has run on a board: USB, TinyUSB, Corigine, RRAM, TRNG, AES, SHA, clock and stack behaviour are all unobserved | Host tests, cross-compile, official build, ELF inspection | Everything physical | Hardware validation | **Yes** |

## 5. References

- `docs/VAULTOS_BATCH3C_HARDWARE_TEST_PLAN.md` (revision 3) and
  `docs/VAULTOS_BATCH3C_HARDWARE_TEST_PLAN_REV2.md` (revision 2, preserved).
- `docs/VAULTOS_SOFTWARE_READINESS_REPORT.md`.
- `examples/vaultos_usb/vault_proto2.h` (ERR 308 grammar and host rule),
  `vault_cdc_transport.h`, `vault_app.h`, `vault_session.h`.
