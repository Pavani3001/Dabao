# VaultOS Batch 3C: First Hardware Validation Plan

Revision 3 (Batch 3D software evidence). It replaces the firmware identity
with the Batch 3D Stage 5 build, records the Batch 3D transport and session
changes that affect the tests (Option A, ERR 308, the R3-1 disconnect latch
and the R3-1b FIFO clear), and corrects source line references that Batch 3D
moved. Revision 2 is preserved unchanged in
`docs/VAULTOS_BATCH3C_HARDWARE_TEST_PLAN_REV2.md` (SHA-256
`92F1926381D764D027D01E219FD798EB15E1D25208A3CC6FF04523D65F4AB4DD`).
Appendix B lists the changes of every revision.

Status: PREPARATION ONLY. Nothing in this document has been run on hardware.
No board was connected, reset or flashed, no serial port was opened, and no
RRAM was read or written while preparing it. Batch 3D added host-side test
evidence and build evidence only; it validates nothing on silicon.

**FLASHING (CP-2) IS BLOCKED.** Bootwait history is not conclusively known
(section 5.1) and no verified fallback image exists (section 5.2). Until
both are resolved and CP-2 is separately approved, nothing in this plan
after T1 can run. Revision 3 does not change either blocker.

Scope: prove that the Batch 3D image boots, enumerates as a USB CDC device,
answers the harmless VOSP/2 commands HELP, STATUS and LOCK, rejects
inspected malformed and oversized input, survives a host-side disconnect
and reconnect, and starts locked. Nothing in this plan writes, erases or
formats RRAM, and no secret of any kind is sent.

---

## 1. Firmware under test

| Item | Value |
|---|---|
| Repository | `dabao-sdk`, branch `main`, HEAD `26003ea0e64d36519e5860c553e99b2324ab9922` (working tree has the uncommitted Batch 1 to 3D changes) |
| Build command | `bao_flash.bat build vaultos_usb` (default options), Batch 3D Stage 5 |
| Protocol | VOSP/2 (`VAULTOS_PROTOCOL_VOSP1` not defined) |
| Clock | `VAULTOS_TIME_RELIABLE=0`: no idle lock, no back-off |
| Host-only flags | `VAULTOS_SIM_ERASED_FF` and `VAULTOS_HOST_TEST` absent (`main.c` has an `#error` guard) |
| `build\vaultos_usb.uf2` | 131,072 bytes, modified 2026-12-15 16:30:35, 256 blocks of 256 bytes, family `0xa7d76373`, SHA-256 `3928A48EF43D3EFA47EBFDC5AF105599E55638EAC672C4AABF60B49B33ED7A47` (recomputed from the current file for revision 3) |
| UF2 target range | `0x60060000` to `0x60070000` (program region only; the vault area starts at `0x60210000`) |
| `build\vaultos_usb.bin` | 64,576 bytes, SHA-256 `DAB737C38B233CF26F74B5C06C3E7F5206DA4A429244E124FFE342E653CF9AA8` |
| `build\vaultos_usb.elf` | 582,488 bytes, SHA-256 `9DC80071C2CF7084BB34E25AF41B87CE2D057EB098099EDC5667402C49CC844B`; text 64,552, data 24, bss 54,180; entry `0x60060400` |
| Signature | Ed25519ph with the SDK **developer key** (`tools/sign_and_uf2.py`), anti_rollback field 1 |
| Superseded image (revision 2) | the Batch 3B UF2 `2ffdb547…c01f74` is no longer in `build\`; a copy is in `%TEMP%\s5_prev_build` on the build PC. It is not a flash candidate under this revision and not a verified fallback (section 5.2) |

VOSP/1 compatibility image (reference only, NOT a flash candidate under this
plan). The official script cannot select VOSP/1 (it has no define hook), so it
was built out of tree in `%TEMP%\s5_out` with the script's exact toolchain,
flags, include list, linker script, link order and signing arguments, with
only `main.c` recompiled using `-DVAULTOS_PROTOCOL_VOSP1`:

| Item | Value |
|---|---|
| `vaultos_usb_vosp1.uf2` | 55,296 bytes, 108 blocks, family `0xa7d76373`, SHA-256 `0B1F0D887D81E551FDD8544E45A42922B33F4535E9B0963169499792486F3AB6` |
| UF2 target range | `0x60060000` to `0x60066c00` |
| `vaultos_usb_vosp1.bin` | 26,808 bytes, SHA-256 `87410E63FFA8E259E00DE56F7D518E20758BE8EF71AE72E4BD133FE5C3F13F93` |
| `vaultos_usb_vosp1.elf` | 278,716 bytes, SHA-256 `54435678459118F7BA069F5DE676133865E60D166736B5D083B76CCA90824145`; text 26,784, data 24, bss 34,012 |
| Location | `%TEMP%\s5_out` on the build PC, outside the repository; it can be lost when the temp directory is cleaned |

### 1.1 What the evidence does and does not show

| Kind | Evidence (Batch 3D Stage 5, re-checked in Stage 6) | What it does NOT show |
|---|---|---|
| Build artifacts | Official VOSP/2 build: 0 warnings, "No forbidden addresses found", "BUILD SUCCESS". UF2 hash, size, block count, range and family recomputed from the files above | That this image was ever flashed or ran. A matching hash only identifies a file; it proves nothing about what is in the board's RRAM |
| Host tests | All VaultOS host suites pass on the host simulator (fake CDC device, simulated RRAM); TX-path suite 25/25 with 5 known limitations (section 10) | USB, TinyUSB, Corigine or RRAM behaviour on silicon |
| Cross-compile | `-Werror` cross-compiles of `main.c`, `vault_cdc_transport.c`, `vault_app.c`, `vault_session.c` for VOSP/2, VOSP/1 and `VAULTOS_TIME_RELIABLE=1`: 12 of 12 clean (Stage 5 record; not re-run in Stage 6) | Runtime behaviour |
| ELF inspection | No undefined symbols. VOSP/2: `tud_cdc_line_state_cb` → `vault_app_link_down` (only when DTR is low), `tud_umount_cb` → `vault_app_link_down`, `vault_app_link_down` → `vosp_cdc_link_down`. VOSP/1: both callbacks only print; no `vault_app_*` code is linked | Timing, interrupt or controller behaviour |
| Physical hardware | **None.** Nothing in Batch 3C or 3D has run on a board | Everything in section 6 remains to be observed |

`build/` is ignored by git, so this table is the only record that binds
the image to this plan. No tool checks the hash: `bao_flash.bat` only
checks that the file exists, and `serial_flash.py` `check_uf2` checks
structure and address range only (A10). Rules:

- The hash must be recomputed and compared in the same supervised step as
  the flash, by the person running it, with the output recorded.
- No `bao_flash.bat build` or `bao_flash.bat run` during a hardware
  session (both overwrite the UF2).
- If the hash differs, STOP. A rebuilt image needs a new review (symbols,
  size, address audit) and a new revision of this table.

## 2. What the firmware does, traced from the code

Startup (`main.c`, `vault_app.c`, `vault_session.c`):

1. `bao_init()`, then the console banner on UART (PB14, 115200 8N1):
   `VaultOS USB, VOSP/2 (hardware unverified)`.
2. `trng_init()`. Nothing in this plan consumes TRNG output.
3. `vault_rram_adapter_get_backend()` sets function pointers only.
4. `vault_app_init()` → `vsess_init()`: `vault_keys_lock()`, state set to
   RECOVERY_REQUIRED, then one read-only `vm_scan()`.
   - `vm_scan()` reads the two 32-byte descriptor pages at `0x60210000`
     (copy A) and `0x60211000` (copy B). It reads the 192-byte metadata
     copies at offset 64 only if a descriptor is valid and COMPLETE.
   - Startup never writes. The only write paths are listed in section 3.
5. Console line: `VaultOS: session <LOCKED|RECOVERY_REQUIRED>, layout <n>, idle lock off (clock not verified)`.
   `<n>` is the `vm_layout_t` number: 0 UNFORMATTED, 1 FORMAT_INCOMPLETE,
   2 FMT_CONFLICT, 3 UNSUPPORTED, 4 META_INVALID, 5 META_MISMATCH,
   6 META_CONFLICT, 7 UNPROVISIONED, 8 PROVISIONED.
6. `tusb_init()`, then `USB: controller started, waiting for the host`.
7. Main loop: `dcd_corigine_poll_pending_events`, `tud_task`, `vault_app_poll`
   (`vosp_cdc_poll` + `vosp2_tick`). `vosp2_tick` does format steps only while
   a FORMAT is running, which nothing in this plan can start.

Expected startup on a board whose vault area was never used by VaultOS:
no valid descriptor, layout 0 (UNFORMATTED), state RECOVERY_REQUIRED.
RECOVERY_REQUIRED is a locked state: the keys are cleared at init and no
data command is accepted.

Transport facts that matter for the tests (`vault_cdc_transport.c`):

- "Connected" means `tud_cdc_connected()`, which is true while the host
  holds **DTR** high. While DTR is low, received bytes are flushed and never
  parsed.
- On a connected-to-disconnected change, or a latched link-down event
  (`vosp_cdc_poll` → `disconnect_session`, line 233), the transport drops the
  partial line and all queued output, clears the TinyUSB TX FIFO indices,
  flushes RX, and calls `vsess_disconnect()` (lock, drop confirmations, reset
  back-off), all with `in_reset` set, so no ERR 308 notice can be produced.
- Batch 3D R3-1: `tud_cdc_line_state_cb` (DTR low) and `tud_umount_cb` call
  `vault_app_link_down()`, which latches the event and clears the TinyUSB TX
  FIFO indices at once (R3-1b). The next poll performs the disconnect even if
  DTR has already risen again. It does not cancel a USB transfer already
  armed on the endpoint and does not erase FIFO memory.
- Batch 3D Option A: lock and recovery transitions discard queued output
  only when leaving UNLOCKED. Nothing in this plan unlocks, so no command
  here discards queued output.
- Batch 3D Option B: `ERR 308 OUTPUT_DISCARDED` (`vault_proto2.h`) is sent
  only when leaving UNLOCKED discarded pending output. It cannot occur in
  this plan; if it ever appears, STOP (section 6).
- At most 128 received bytes are parsed per poll, and only while at least
  512 bytes of the 2048-byte TX queue are free (line 254).
- Responses are never an echo of input. Argument bytes are never copied
  into a response. The VOSP/2 parser (`vault_proto2.c`) is unchanged by
  Batch 3D, so every expected response in sections 3 and 6 still applies.

## 3. Command classification (from the implementation)

The write paths in the code are: `vm_desc_write`, `vm_meta_write`,
`vault_store_marker_write`, and the store's record, wipe and recover
writers. They are reached only from these protocol paths:

| Protocol path | RRAM effect | Function |
|---|---|---|
| `PROV SECRET` | writes metadata | `vsess_prov_secret` → `vm_meta_write` |
| `STORE` | writes record cells | `vsess_store` → `vault_store_put` |
| `FORMAT CONFIRM` | writes descriptors, markers, metadata (continued by `vosp2_tick`) | `vsess_confirm` → `start_format` → `vf_begin`/`vf_resume`/`vf_step` |
| `WIPE CONFIRM` | wipes a slot, or a full re-format | `vsess_confirm` → `vault_store_wipe_slot` / `start_format` |
| `RECOVER CONFIRM` | rewrites or discards a record cell | `vsess_confirm` → `vault_store_recover_*` |
| `META REPAIR CONFIRM` | writes metadata | `vsess_repair_confirm` → `vr_apply` → `vm_meta_write` |

### 3.1 Prohibited in this batch (must never be sent)

Each of these is prohibited regardless of whether its own handler writes.

| Command | Reason |
|---|---|
| `FORMAT` (REQUEST, RESUME, CONFIRM) | the destructive format flow; CONFIRM writes |
| `FORMAT AUTH` (BEGIN, SECRET, CANCEL) | the authenticated-format flow; SECRET carries a master secret and can yield a FORMAT confirm code |
| `PROV` (BEGIN, SECRET, CANCEL) | provisioning; SECRET carries a master secret and writes metadata |
| `META REPAIR` (BEGIN, SECRET, CONFIRM, CANCEL) | metadata repair; SECRET carries a secret, CONFIRM writes |
| `WIPE` (REQUEST SLOT, REQUEST VAULT, CONFIRM) | destructive; CONFIRM writes |
| `RECOVER` (REQUEST, CONFIRM) | destructive; CONFIRM writes |
| `STORE` | writes a record |
| `PUT` | not a VOSP/2 command, prohibited as a write-intent name |
| `UNLOCK` | carries a master secret |
| `GET`, `LIST`, `VERIFY` | data commands; excluded from Batch 3C by review decision |
| Any malformed variant of the above (for example `STORE x`) | the first token selects a destructive or excluded handler |
| Any other storage-modifying or secret-bearing command | as above |
| **Any manual boot1 REPL command** | none is permitted. The only boot1 traffic in Batch 3C is what `tools/serial_flash.py` sends automatically, and only under a separate CP-2 approval |

### 3.2 Permitted (exact byte strings only)

HELP, STATUS and LOCK are the only permitted normal commands. The malformed
and oversized lines below are permitted because their exact bytes and their
handlers were inspected (references are to `vault_proto2.c` unless stated).
Every handled line passes through `handle_line` (line 771); every command
and every protocol error runs `begin_cmd`, which only updates RAM
bookkeeping (drops a pending confirmation or flow, none of which can exist
here, and updates the activity time; the idle check is off).

| ID | Exact bytes | Handler reached | RRAM | Session state | Expected response (exact) |
|---|---|---|---|---|---|
| STATUS (T4, T6h lower case, T7d, T8-0, T9a, T10b) | `53 54 41 54 55 53 0D 0A`; T6h `73 74 61 74 75 73 0D 0A` | `dispatch` 451 → `cmd_status` 312 → `vsess_status` (`vault_session.c` 452) → `check_layout` 183 → `vm_scan` | READ ONLY: 2 × 32 B at `0x60210000`, `0x60211000`; plus 2 × 192 B metadata only if a descriptor is valid and COMPLETE. No write | may change: healthy layout RECOVERY_REQUIRED → LOCKED; unhealthy layout → `enter_recovery` (clears keys and session secrets; since Batch 3D Option A it no longer clears queued TX unless leaving UNLOCKED). Never UNLOCKED | 171 bytes, section 6 T4 |
| T5 | `48 45 4C 50 0D 0A` | 445 → `vsess_touch` 447 → `cmd_help` 299 | none | bookkeeping only | 466 bytes, section 6 T5 |
| T6a | `46 4F 4F 0D 0A` | dispatch falls through, `return 105` (754) | none | bookkeeping | `ERR 105 UNKNOWN_COMMAND\r\n` |
| T6b | `STATUS X\r\n` | 451, `n != 1` returns 106 before `cmd_status` | none | bookkeeping | `ERR 106 BAD_ARG_COUNT\r\n` |
| T6c | `0D 0A` | `e = 100` (803); LF skipped by `skip_lf` | none | bookkeeping | `ERR 100 EMPTY\r\n` |
| T6d | `A B C D E F\r\n` | tokenizer, sixth token gives `e = 103` (793) | none | bookkeeping | `ERR 103 TOO_MANY_TOKENS\r\n` |
| T6e | `48 45 4C 50 09 58 0D 0A` | `vosp2_feed` TAB gives `p->error = 102` (860) | none | bookkeeping | `ERR 102 BAD_CHAR\r\n` |
| T6f | `48 45 4C 50 FF 0D 0A` | same, byte `0xFF` | none | bookkeeping | `ERR 102 BAD_CHAR\r\n` |
| T6g | 113 × `41`, `0D 0A` | token 113 > 112 gives `e = 104` (795) | none | bookkeeping | `ERR 104 TOKEN_TOO_LONG\r\n` |
| T7a | 128 × `41`, `0D 0A` | line fits (check before append, 864), token too long, 104 | none | bookkeeping | `ERR 104 TOKEN_TOO_LONG\r\n` |
| T7b | 129 × `41`, `0D 0A` | byte 129 gives `p->error = 101` (864) | none | bookkeeping | `ERR 101 LINE_TOO_LONG\r\n` |
| T7c | 4096 × `41`, `0D 0A` | 101 at byte 129, rest discarded | none | bookkeeping | exactly one `ERR 101 LINE_TOO_LONG\r\n` |
| T10a | `4C 4F 43 4B 0D 0A` | 456 → `vsess_lock` (`vault_session.c` 481) → `do_lock` 116 → `clear_sensitive` 91 | none | locks keys and clears session secrets; queued TX is cleared only when leaving UNLOCKED (Option A), which never happens in this plan; RECOVERY_REQUIRED and LOCKED both stay as they are | `OK LOCK\r\n` |
| T8a | `53 54 41 54` (no line end) | buffered in `p->line` only | none | none | no response |
| port close | DTR drop, no bytes | `tud_cdc_line_state_cb` (DTR low) → `vault_app_link_down` → `vosp_cdc_link_down` (latch, FIFO indices cleared); next `vosp_cdc_poll` → `disconnect_session` → `reset_session(c,1)` → `vosp2_cdc_reset` (877) → `vsess_disconnect` (`vault_session.c` 417), then `on_disconnect`, idempotent, all with `in_reset` set | none | lock, back-off reset, partial line and queued TX dropped, RX flushed; no ERR 308 | console `USB: line state DTR 0 RTS 0` |

No permitted first token (`STATUS`, `status`, `HELP`, `LOCK`, `FOO`, `A`,
`AAAA...`, `STAT`) matches a prohibited command. T6e and T6f never form
tokens. The probe script refuses to start if any of its vectors has a
prohibited first token (Appendix A, `self_check`).

## 4. Tools and connections

- One Dabao board (Baochip-1x). It must be the only Dabao attached.
- A known-good USB data cable from the board's USB port to the PC.
- A 3.3 V USB-serial adapter for the console: board PB14 (TX) → adapter
  RX, GND → GND. Do not connect adapter TX to PB13.
- **ICSP wiring is prohibited for the whole batch (A8).** If the console
  adapter is the CP2104 used for ICSP (README "ICSP Mode"), its DTR-to-RUN
  wire (pin 30) must be physically disconnected before CP-1. Otherwise
  opening the adapter's port resets the board. README's ICSP example uses
  COM4 for that adapter; do not assume what COM4 or COM5 are on this PC.
- Console terminal: receive only, 115200 8N1, **DTR and RTS off**, no
  local echo, no transmit.
- Windows PC with Python 3, `pyserial`, the repository at HEAD above.
- The probe script in Appendix A, saved outside the repository (for
  example `%USERPROFILE%\vaultos_3c_probe.py`) after review. Its log is
  written to `%USERPROFILE%\vaultos_3c_probe.log`.
- Read-only host queries for evidence (they do not open ports):
  - `Get-PnpDevice -PresentOnly | Where-Object InstanceId -match 'VID_1D50&PID_6196|VID_1209&PID_0001' | Format-List FriendlyName,InstanceId,Status`
  - `python -m serial.tools.list_ports -v`
- Recording: console log file, probe log file, host query output,
  screenshots of Device Manager, written notes of every physical action.

USB identities:

| Mode | VID:PID | Strings |
|---|---|---|
| boot1 REPL | `1D50:6196` (`serial_flash.py` lines 79-80) | boot1's own |
| VaultOS application | `1209:0001` (shared pid.codes test pair) | manufacturer "Rovari", product "Dabao USB Serial", serial "DABAO0001", interface "Dabao CDC" |

Windows assigns each identity its own COM number. The same connector shows
up as different ports depending on what is running.

### 4.1 Device identity gate (four steps, before the first byte)

A device is never identified by COM number, VID:PID or serial number
alone. The `1209:0001` pair is shared and `DABAO0001` is a constant (F2).
Before any byte is sent, in this order, in every probe run:

1. **USB descriptors.** Exactly one `1209:0001` device is present, with
   serial `DABAO0001` and, where Windows reports it, product
   "Dabao USB Serial". Checked by host enumeration only.
2. **No boot1 device.** No `1D50:6196` device is present.
3. **The board's own console confirms.** The operator has seen the T2
   startup banner on the board's UART console, and, when the probe opens
   the port (DTR high), the console prints `USB: line state DTR 1 ...`.
   The probe waits for the operator to type `YES` after seeing it. This is
   the only identity signal produced by the board's firmware rather than by
   host-side USB data.
4. **Exact VOSP/2 reply.** The first command is `STATUS`, and its full
   response must equal the expected 171 bytes exactly. Anything else is a
   STOP before any other byte is sent.

Steps 1 and 2 are repeated before every later transmission (P6): boot1 must
still be absent and the same application device (same port, VID, PID,
serial, hardware ID and location) must still be present.

Boot1 and the application are told apart by: their different USB
identities (step 1 versus step 2); the board's own console, which prints
the VaultOS banner and DTR line state only when the application runs
(step 3); and a reply that only the VOSP/2 firmware produces (step 4).

## 5. Approval checkpoints

Each checkpoint is a separate written approval. Approving one checkpoint
never approves the next. If the operator is unsure whether an action is
covered, it is not covered.

| ID | Before | What would be approved | Status | Preconditions |
|---|---|---|---|---|
| **CP-0** | anything | this plan revision and Appendix A | pending review | none |
| **CP-1** | connecting the board | power-on by USB, console wiring, T1 observation | not approved; can be considered separately | CP-0; ICSP DTR-to-RUN wire removed (A8); console terminal DTR/RTS off and receive only; exactly one Dabao; no buttons pressed |
| **CP-2** | flashing | one default-mode flash of the VOSP/2 image in section 1 (UF2 SHA-256 `3928A48E…7A47`) | **BLOCKED** | section 5.1 resolved; section 5.2 decided; CP-1 done and T1 passed; boot1 port identified by host query (A9); hash and flash in one supervised step (A10); revision 3 approved at CP-0 |
| **CP-3** | the first VaultOS command | running the Appendix A probe | not approved; cannot be reached while CP-2 is blocked | CP-2 done; T2 and T3 passed; startup console line shows layout 0 |
| **CP-4** | any reset, cable replug or power cycle | **PROHIBITED in Batch 3C** unless separately approved for a specific stated reason. No test in this plan needs one | prohibited | n/a |
| **CP-5** | any persistent RRAM operation | **NOT GRANTED in Batch 3C**; needs a separate batch and plan | not granted | section 9.4 |

### 5.1 Bootwait history: NOT conclusively known (A1)

Evidence (host file `%USERPROFILE%\.rovari_flash.log`, read-only):

- 11 flash sessions on this PC between 2026-12-13 11:40:40 and
  2026-12-14 10:22:14.
- Every session logged `bootwait read enabled`.
- No `ONE WAY INCREMENT` line (the line `set_bootwait` writes on a change).
- One boot0/boot1 hash pair throughout.

What it does not establish:

- The log does not identify the board.
- It covers only this PC and only `serial_flash.py` (and Rovari Studio,
  which writes the same journal on this PC).
- Nothing is recorded after 2026-12-14 10:22.

Why it matters: `serial_flash.py` reads bootwait only after it has written
every block (`do_flash`), and in default mode it enables a disabled
bootwait without asking (`set_bootwait`), spending a one-way step.

Flashing is therefore **not authorized**. CP-2 can be considered only after
all of the following:

1. T1 (no buttons) shows boot1 `1D50:6196` enumerating at power-on. With
   bootwait disabled, the board would run its last program instead
   (README "Flashing" and "Board State Out of the Box"). Caveat: boot1 may
   also stay in the REPL when the program image is invalid; this was not
   established from the repository, so T1 is strong but not conclusive
   evidence by itself.
2. The operator states in writing that this is the board flashed in the
   logged sessions and that no other host or tool has flashed it or
   changed bootwait since 2026-12-14 10:22.
3. The reviewer accepts that evidence in the CP-2 approval.

### 5.2 Fallback image: NONE verified (A2)

No verified fallback image currently exists.

- The VOSP/1 variant now exists as a UF2 (section 1, built out of tree in
  Batch 3D Stage 5) but has never run on hardware, so it is not verified.
- The superseded Batch 3B VOSP/2 image (`2ffdb547…`, copy in
  `%TEMP%\s5_prev_build`) never ran on hardware either.
- The SDK images in `build/` have hashes, but the flash log records neither
  the image name, its hash nor whether it ran. Timestamp matches (for
  example `usb_cdc.uf2` built 13:02:58 and a flash at 13:04:16 on
  2026-12-13) suggest what was flashed but do not verify it.
- Recovery would rely on boot1 with bootwait enabled, which can reflash any
  image signed with the developer key. Flashing never touches the vault
  area.

CP-2 requires a separate, reviewed fallback decision: either explicit
acceptance that no verified fallback exists, or a fallback image with a
recorded hash and an observed hardware run.

## 6. Hardware test sequence

General rules for every test:

- **One command at a time.** Send one line, wait for its final `OK ...` or
  `ERR ...` line (3 s timeout), then require 200 ms of silence before the
  next line. Never paste or pipeline commands (F1).
- Compare every response byte for byte with the expected bytes. Any
  difference, any extra line and any byte arriving in the silence period is
  a STOP.
- No reset, replug, power cycle or button press (CP-4).
- Log every byte sent and received.
- General STOP conditions: no response within 3 s; any response that is not
  byte-identical to the expected one; a console line mentioning a fault,
  assert, trap or `sevs`; the banner appearing again; the `1209:0001`
  device disappearing; `1D50:6196` appearing; any STATUS differing from the
  first one; any `ERR 308 OUTPUT_DISCARDED` or empty line (Batch 3D Option
  B; it cannot occur in this plan, so seeing it means the firmware or the
  plan is not what was reviewed).
- On STOP: send nothing more, close the port, do not press any button, do
  not unplug, save the logs, report.

### T1. Board enumeration (boot1, before flashing). Needs CP-1.

- Purpose: the board is alive; boot1 enumeration at power-on is evidence
  for section 5.1.
- Action: connect USB. **Press no button.**
- Command: none sent to the board. Host queries only (section 4).
- Expected: exactly one `VID_1D50&PID_6196` device, status OK, one COM port.
- Evidence: query output, Device Manager screenshot, COM number, the
  console output (if any) at power-on.
- Pass: exactly one `1D50:6196` device and no `1209:0001` device.
- Fail or STOP: no boot1 device, more than one, a driver error, or any
  other Dabao identity (the board ran a program, so bootwait may be
  disabled: CP-2 stays blocked).
- Safe stop: leave the board connected and untouched, report. (Unplugging
  is a power cycle and needs CP-4.)

### Flash step F. BLOCKED (CP-2).

Listed only so that its restrictions are on record. It must not be run
under this plan revision.

- Restrictions that apply to any future CP-2:
  - Default mode only: `bao_flash.bat flash <port> vaultos_usb`, where
    `<port>` is the single `1D50:6196` port found by host query just
    before (A9). Never `--persistent`, never `--icsp`, never
    `--icsp-single`, never `run`.
  - The UF2 SHA-256 is recomputed and compared in the same supervised step
    (A10).
  - No manual boot1 commands. `serial_flash.py` itself sends `\r\n`,
    `audit`, the 256 `uf2` blocks, `audit`, `bootwait check`, `reset` and
    `boot`. This plan adds nothing to that, and no other reset or boot
    command is ever sent.
  - STOP, and do not reset or power cycle, if it prints a boot-chain
    change, `boot1 did not come back`, or any bootwait change.
  - Do not touch the board or cable while it runs.

### T2. Application firmware startup.

- Purpose: the VaultOS image starts and reaches the main loop.
- Command: none. Observe the console.
- Expected console (it may be preceded by SDK or boot output):
  ```
  ========================================
    VaultOS USB, VOSP/2 (hardware unverified)
  ========================================
  VaultOS: session RECOVERY_REQUIRED, layout 0, idle lock off (clock not verified)
  USB: controller started, waiting for the host
  USB: configured by the host, high speed      (or "full speed")
  ```
- Evidence: the console log with timestamps.
- Pass: all lines present, in order, once.
- Fail or STOP: `backend unavailable, halted`, `init failed`, `controller
  did not start`, no output, `storage unreadable`, a layout other than 0,
  or a repeated banner.
- Safe stop: leave the board as it is; nothing persistent has changed.

### T3. CDC serial identification (identity gate steps 1 and 2).

- Purpose: the application port is identified by its USB identity, and the
  boot1 port has gone.
- Command: none sent. Host queries only.
- Expected: exactly one `VID_1209&PID_0001` device; `list_ports -v` shows
  `SER=DABAO0001`; no `1D50:6196` device.
- Evidence: both query outputs, the COM number and the hardware ID string.
- Pass: as expected.
- Fail: no device, two, boot1 still present, or the serial number not
  reported as `DABAO0001` (P7: the probe would refuse to run; report it).
- Safe stop: open no port; report.

CP-3 is required here before any command is sent.

### T4. STATUS (identity gate step 4). Needs CP-3.

- Run: `python vaultos_3c_probe.py probe`. The probe performs gate steps 1
  to 3 first.
- Command: `STATUS\r\n`.
- Expected (171 bytes, exact):
  ```
  # state=RECOVERY_REQUIRED layout=UNFORMATTED formatting=0 progress=0 last_format_error=none
  # backoff=0 hardware=unverified real_secrets=blocked
  OK STATUS proto=VOSP/2
  ```
- Console: `USB: line state DTR 1 RTS 0` when the port opens (gate step 3).
- Pass: byte-exact. This response becomes the baseline for every later
  STATUS.
- Fail: anything else (STOP before any other byte is sent).

### T5. HELP.

- Command: `HELP\r\n`.
- Expected: exactly these 9 lines (466 bytes, CRLF line ends):
  ```
  # HELP STATUS LOCK UNLOCK <m64>
  # PROV BEGIN <id32> <salt64> | PROV SECRET <m64> | PROV CANCEL
  # STORE <slot> <hex> | GET <slot> | LIST <page> | VERIFY [slot]
  # FORMAT REQUEST|RESUME | FORMAT CONFIRM <code>
  # WIPE REQUEST SLOT <slot>|VAULT | WIPE CONFIRM <code>
  # RECOVER REQUEST DISCARD|KEEP0|KEEP1 <slot> | RECOVER CONFIRM <code>
  # META REPAIR BEGIN <id32> <salt64>|SECRET <m64>|CONFIRM <c>|CANCEL
  # FORMAT AUTH BEGIN <salt64>|SECRET <m64>|CANCEL
  OK HELP
  ```
- Pass: byte-exact. The commands listed are documentation only; sending any
  of them is prohibited (section 3.1).

### T6. Malformed command rejection.

Exact bytes and expected responses are in section 3.2 (T6a to T6h). Each
response must be exactly the one line listed; T6h must equal the T4
baseline. No response may contain `FOO`, `X` or a run of `A`.

### T7. Oversized command rejection.

Exact bytes and expected responses are in section 3.2 (T7a to T7c). T7d is
`STATUS\r\n` and must equal the T4 baseline. Record the time T7c took.

### T10. LOCK and locked state (runs at the end of the `probe` run).

- T10a: `LOCK\r\n`, expected `OK LOCK\r\n` exactly.
- T10b: `STATUS\r\n`, must equal the T4 baseline (LOCK never leaves
  RECOVERY_REQUIRED by itself).
- Together with the T2 console line and T4, this shows the session starts
  and stays locked: the state is never `UNLOCKED` or `PROVISIONING_PENDING`.
- When the probe exits it closes the port. That is a disconnect
  (DTR 0 on the console) and is expected.

### T8. USB disconnect behaviour (DTR drop; the board stays powered).

- Run: `python vaultos_3c_probe.py disconnect`. The probe performs the full
  identity gate, including T8-0 `STATUS\r\n` equal to the expected bytes.
- T8a: the probe sends `STAT` with **no** line end, checks that nothing
  arrives for 0.5 s, then closes the port (DTR drop).
- Expected console: `USB: line state DTR 0 RTS 0`. No banner. The
  `1209:0001` device stays present (host query after 2 s).
- Pass: as expected. Fail: device gone, a banner, a fault line, or any byte
  received after `STAT`.
- Limit: with an UNFORMATTED area the session can never be UNLOCKED, so
  this cannot show an UNLOCKED to LOCKED change. That is covered by the host
  tests (`vault_cdc_host`, `vault_session_host`, `vault_app_host`).

### T9. USB reconnect behaviour.

- Run: `python vaultos_3c_probe.py reconnect`, at least 2 s after T8. The
  probe performs gate steps 1 to 3 (console `USB: line state DTR 1 ...`).
- T9a: `STATUS\r\n` must equal the expected bytes exactly. This is gate
  step 4 and also proves the partial `STAT` from T8 was dropped: had it
  survived, the line would read `STATSTATUS` and the reply would be
  `ERR 105 UNKNOWN_COMMAND`.
- Pass: byte-exact. Fail: anything else.

Order of runs: `--dry-run` (reviewer, no port), `probe` (T4, T5, T6, T7,
T10), `disconnect` (T8), `reconnect` (T9).

End of the batch: the probe has closed the port. Leave the board running.
Do not reflash, reset, replug or power cycle, and do not change bootwait.

## 7. Hardware risks

### 7.1 Bootloader versus application COM port

- boot1 (`1D50:6196`) and VaultOS (`1209:0001`) use the same connector with
  different identities and COM numbers. The boot1 REPL accepts commands
  that write RRAM and change one-way counters. Control: the identity gate
  (section 4.1), repeated before every transmission, and no manual boot1
  commands.
- `1209:0001` and `DABAO0001` are shared or constant values. Control: gate
  steps 3 and 4, and one Dabao attached.
- PROG is PC13, which the USB driver uses for SE0 signalling
  (`tusb_config.h`, review 4H.2). Pressing PROG while the application runs
  disturbs USB. Control: no button presses (CP-4).
- ICSP DTR-to-RUN wiring resets the board when its port opens. Control:
  wire removed (section 4).

### 7.2 Flashing and recovery

- bootwait is a ONE-WAY COUNTER; every change spends an increment that
  cannot be undone (`tools/serial_flash.py`, note 2). Default mode enables
  a disabled bootwait after writing; `--persistent` disables an enabled
  one. Control: flashing is blocked until section 5.1 is resolved;
  `--persistent`, `--icsp` and `--icsp-single` are prohibited.
- `serial_flash.py` default mode opens the COM name it is given and checks
  boot1 only by its reply to `\r\n` (`is_boot1_active`), not by VID:PID
  (A9). Control: the port must be the single `1D50:6196` port from a host
  query made just before.
- The flash writes only `0x60060000..0x60070000`; `check_uf2` refuses
  records outside the program region, and the boot0/boot1 hashes are
  compared before and after.
- A failed or interrupted flash leaves a partial program image. boot1 can
  reflash, provided bootwait is enabled.
- anti_rollback is 1 in the signed image and is a one-way counter on the
  board. A higher value used on this board in the past would make the image
  unbootable (not observed).

### 7.3 USB disconnect behaviour

- DTR drop (port close) reaches the disconnect path with the board powered;
  this is the only disconnect used in Batch 3C.
- Batch 3D R3-1: the DTR-low line-state callback latches the event and
  clears the CDC TX FIFO indices immediately; the next main-loop poll runs
  the disconnect even if DTR is already high again. Host-tested only. It
  relies on TinyUSB callbacks running in the main-loop thread (the firmware
  polls the USB controller and does not enable CPU interrupts); it is not
  ISR-safe.
- A transfer already armed on the USB endpoint (up to 512 bytes) is not
  cancelled and may reach the closing session or the next one (R-USB1); one
  more chained transfer of up to 512 bytes is possible if a bulk completion
  is processed before the DTR ACK (R-USB3). T9a's exact-STATUS check detects
  stale bytes in a new session.
- A fast reopen can drop RX bytes the host sent within the same main-loop
  iteration; the probe sends only after the operator gate, so it is not
  affected.
- Cable removal on a USB-powered board is a power cycle (CP-4, prohibited).
- While DTR is low, input is flushed. The probe opens with DTR high; the
  console shows the line state.

### 7.4 Unknown RRAM erased state

- Not characterised. The presence rules refuse first-install FORMAT and
  PROV (ERR 311) on real RRAM.
- The firmware reads 64 bytes at `0x60210000` and `0x60211000` at startup
  and on every STATUS. Reading never-programmed RRAM in this area (value,
  ECC, bus errors) has not been observed. Detection: T2 stops at the
  banner, a fault line, or a layout other than 0.
- Unknown pre-existing content: SDK examples write elsewhere
  (`signed_update` uses `0x60180000`/`0x60181000`), but the board's history
  is not known. A layout other than 0 is a STOP.

### 7.5 Unknown RRAM page atomicity

- Not relevant to this plan (no writes). The VaultOS commit order assumes a
  32-byte page write is atomic or detectably torn; `serial_flash.py` notes
  that the RRAM controller stages writes and commits on the last address
  touched. Must be characterised before any write batch.

### 7.6 Unknown physical TRNG quality

- `trng_init()` runs; TRNG output is used only by STORE and FORMAT, both
  prohibited. This plan makes no claim about TRNG quality.

### 7.7 Idle timeout and back-off configuration

- `VAULTOS_TIME_RELIABLE=0`: the 300-second idle lock and the 1/2/4/8 s
  back-off are disabled on the device. STATUS always shows `backoff=0`.
- In a later batch with real unlocks, an unlocked session would stay
  unlocked until LOCK or a disconnect, and unlock attempts would not be
  rate-limited.
- The confirm TTL (60 s) and flow freshness checks use `millis()`, whose
  rate is unverified. None of those flows are permitted here.

### 7.8 RAM and stack

- SRAM is 2 MiB. `size` reports data + bss = 54,204 bytes (Batch 3D: +20
  bytes of new transport/app fields); the largest contributors are `g_app`,
  `udc_dma_region` (17,152) and the 10 KiB stack reservation.
- Main stack 8 KiB, trap stack 2 KiB. The conservative worst case estimated
  in Batch 3B was about 4.2 KiB (`-fcallgraph-info`, over infeasible indirect
  chains). Batch 3D Stage 5 `-fstack-usage`: the new callbacks use 32 and
  16 bytes, the latch functions 0, `vosp_cdc_poll` 48; the disconnect path
  is one inlined level deeper. The full worst-case analysis was not repeated.
  The permitted commands use shallow paths.
- The non-MMU build has no stack guard; an overflow would silently corrupt
  the SEVS crash record below the stack, then `.bss`. Not measured on the
  device.

### 7.9 Developer key and bootwait exposure

- The image is signed with the SDK's public developer key. Anyone who can
  get the board into boot1 can flash any image signed with the same key,
  including one that reads the vault area.
- `real_secrets=blocked` must stay. No real secret may be used on this
  board until production keys and a bootwait policy exist.

## 8. Risk controls (summary)

1. Fixed byte strings only, checked by `self_check` against the prohibited
   list before any port is touched.
2. Four-step identity gate (section 4.1), with steps 1 and 2 repeated
   before every transmission.
3. One command at a time, 3 s timeout, 200 ms silence after the final
   line, byte-exact comparison, STOP on any difference.
4. No retries, no reset, no boot command, no flashing code in the probe.
5. Flashing blocked (CP-2); when unblocked, default mode only, port by host
   query, hash checked in the same step.
6. No reset, replug or power cycle (CP-4).
7. Full logs; every checkpoint needs its own written approval.

## 9. Rollback and recovery

Every action in this section touches the board and needs its own separate
approval. None is pre-approved by this plan.

### 9.1 Application misbehaves (hang, no response, wrong output)

- Close the port and stop. Report with logs.
- Any recovery reset (RESET returns to boot1 while bootwait is enabled)
  needs a separate CP-4 approval.
- No verified fallback image exists (section 5.2). Any reflash needs its
  own CP-2-style approval.
- Nothing in the vault area changed: no writes are permitted.

### 9.2 boot1 does not appear after an approved reset

- README procedure (hold PROG, press and release RESET, wait 1 s, release
  PROG) needs separate approval. It does not spend a counter.
- If boot1 still does not appear: stop, do not power cycle repeatedly, and
  check UART2 at 1 Mbaud for boot0/boot1 banners (`serial_flash.py`
  guidance).

### 9.3 Boot chain hash changed during a flash

- `serial_flash.py` stops with the board in boot1. Do not reset, power
  cycle or flash again. Report immediately.

### 9.4 Persistent RRAM operations (CP-5, not granted)

A later batch must provide, at minimum:
- characterisation of the RRAM erased state and read behaviour for the
  vault area;
- page-write atomicity under power loss;
- validation of the `millis()` rate, before enabling
  `VAULTOS_TIME_RELIABLE`;
- a TRNG health check;
- a decision on the first-install presence rule (311);
- test-only secrets generated off-board and never reused;
- a read-only dump procedure for the vault area before and after;
- its own prohibited list and checkpoints.

Flashing never touches the vault area. Anything written there survives
reflashes, so a mistaken write cannot be rolled back by reflashing.

## 10. Findings

- **F1. Queued responses can be cleared. Revised by Batch 3D (software,
  host-tested only; see `docs/VAULTOS_BATCH3D_USB_TX_HARDENING.md`).**
  - Before Batch 3D, `check_layout` → `enter_recovery()` cleared the queue
    and FIFO on every STATUS in an unhealthy layout, and every LOCK did the
    same, even when nothing sensitive was pending.
  - Option A: `clear_sensitive()` (`vault_session.c` 91) still clears keys
    and session secrets on every lock/recovery transition, but discards
    queued output only when leaving UNLOCKED. STATUS in RECOVERY_REQUIRED and
    LOCK while LOCKED no longer cut replies (host tests T1, T2, T11).
  - Option B: when leaving UNLOCKED did discard pending output, the host
    gets `ERR 308 OUTPUT_DISCARDED`, after the surviving bytes and before the
    triggering reply. Not possible in this plan.
  - A disconnect still drops the partial line and all queued output, by
    design, with no notice.
  - Remaining: a line cut inside an in-flight USB transfer stays malformed
    (F1-M1), and leaving UNLOCKED still discards by design.
  - Control (unchanged): commands are sent one at a time, each followed by a
    full response and 200 ms of silence. A lost or truncated response fails
    the byte-exact check and stops the run.
- **F2. Shared USB identity.** `1209:0001` is a shared test pair and the
  serial number is the constant `DABAO0001`. Mitigated by the identity gate.
- **F3. Startup layout printed as a number.** Mapping in section 2.

### 10.1 Audit findings status

| ID | Finding | Status in revision 2, updated in revision 3 |
|---|---|---|
| A1 | bootwait history | recorded (5.1); not resolved; CP-2 blocked |
| A2 | fallback image | recorded (5.2): none verified; decision required for CP-2 |
| A3 | optional data-read test of revision 1 | removed; `GET` prohibited (3.1) |
| A4 | optional reboot test of revision 1, and CP-4 | removed; CP-4 prohibits reset, replug and power cycle |
| A5 | manual boot1 commands | none permitted (3.1, flash step F) |
| A6 | identity | four-step gate (4.1), implemented in Appendix A |
| A7 | T1 RESET press | T1 uses no buttons |
| A8 | ICSP DTR-to-RUN | wire removal and DTR/RTS-off console required (4, CP-1) |
| A9 | flash port identity | port from host query required (flash step F, 7.2) |
| A10 | hash check | same-step hash check, no build or run (1, flash step F) |
| P1-P6 | probe script | implemented (Appendix A) |
| P7 | Windows serial number reporting | the probe stops if `DABAO0001` is not reported; T3 records `list_ports -v`. Not resolvable without hardware |
| F1 | queued responses cleared | revision 3: STATUS/LOCK truncation fixed in software by Batch 3D Option A, loss signalled by Option B (host-tested, not hardware-validated); F1-M1 remains (10) |
| R-USB1a/b, R-USB2, R-USB3 | USB in-flight transfer, buffer remanence, completion-before-ACK | revision 3: recorded as unresolved limitations (7.3; `docs/VAULTOS_BATCH3D_USB_TX_HARDENING.md`) |

## Appendix A. Probe script (revision 2, reviewed, NOT RUN)

Revision 3: the script is unchanged. Its expected bytes still match the
firmware: `vault_proto2.c` (SHA-256 prefix `9469F197A80F4DAE`), which produces
the STATUS, HELP and error replies, was not changed by Batch 3D, and the TX-path
host suite checks the same strings. An `ERR 308` line or an empty line would
fail its byte-exact checks and STOP the run, which is the intended behaviour.

Save it outside the repository, for example as
`%USERPROFILE%\vaultos_3c_probe.py`. It is not added to the repository.
`--dry-run` prints the vectors without enumerating or opening any port.
Exit codes: 0 all checks passed, 1 STOP from a check, 2 STOP from a serial
or interrupt error.

The expected bytes are constants. Any change (for example a layout other
than UNFORMATTED) needs a reviewed edit of this appendix; there is no
command-line override.

```python
#!/usr/bin/env python3
"""VaultOS Batch 3C harmless CDC probe, revision 2.  NOT RUN.  Requires CP-3.

Sends ONLY the fixed byte strings in this file, one at a time, to the
single VaultOS application port, after the four-step identity gate (plan
section 4.1). Never takes command input, never retries, never resets,
boots or flashes.
"""
import os
import sys
import time

import serial
from serial.tools import list_ports

APP_VID, APP_PID, APP_SERIAL = 0x1209, 0x0001, "DABAO0001"
APP_PRODUCT = "Dabao USB Serial"
BOOT1_VID, BOOT1_PID = 0x1D50, 0x6196
TIMEOUT_S = 3.0      # per command, until the final OK/ERR line
QUIET_S = 0.2        # silence required after the final line (P3)
LOG_PATH = os.path.join(os.path.expanduser("~"), "vaultos_3c_probe.log")  # P5

# Exact expected responses (vault_proto2.c cmd_status, cmd_help).
STATUS_EXPECTED = (
    b"# state=RECOVERY_REQUIRED layout=UNFORMATTED formatting=0 progress=0"
    b" last_format_error=none\r\n"
    b"# backoff=0 hardware=unverified real_secrets=blocked\r\n"
    b"OK STATUS proto=VOSP/2\r\n")
HELP_EXPECTED = (
    b"# HELP STATUS LOCK UNLOCK <m64>\r\n"
    b"# PROV BEGIN <id32> <salt64> | PROV SECRET <m64> | PROV CANCEL\r\n"
    b"# STORE <slot> <hex> | GET <slot> | LIST <page> | VERIFY [slot]\r\n"
    b"# FORMAT REQUEST|RESUME | FORMAT CONFIRM <code>\r\n"
    b"# WIPE REQUEST SLOT <slot>|VAULT | WIPE CONFIRM <code>\r\n"
    b"# RECOVER REQUEST DISCARD|KEEP0|KEEP1 <slot> | RECOVER CONFIRM <code>\r\n"
    b"# META REPAIR BEGIN <id32> <salt64>|SECRET <m64>|CONFIRM <c>|CANCEL\r\n"
    b"# FORMAT AUTH BEGIN <salt64>|SECRET <m64>|CANCEL\r\n"
    b"OK HELP\r\n")
assert len(STATUS_EXPECTED) == 171 and len(HELP_EXPECTED) == 466

STATUS_CMD = b"STATUS\r\n"
SAME_AS_FIRST_STATUS = "same as the first STATUS response"
T8_PARTIAL = b"STAT"        # no line end: must never execute

# (id, exact bytes sent, exact bytes expected). Sent after gate step 4 (T4).
PROBE = [
    ("T5",   b"HELP\r\n", HELP_EXPECTED),
    ("T6a",  b"FOO\r\n", b"ERR 105 UNKNOWN_COMMAND\r\n"),
    ("T6b",  b"STATUS X\r\n", b"ERR 106 BAD_ARG_COUNT\r\n"),
    ("T6c",  b"\r\n", b"ERR 100 EMPTY\r\n"),
    ("T6d",  b"A B C D E F\r\n", b"ERR 103 TOO_MANY_TOKENS\r\n"),
    ("T6e",  b"HELP\tX\r\n", b"ERR 102 BAD_CHAR\r\n"),
    ("T6f",  b"HELP\xff\r\n", b"ERR 102 BAD_CHAR\r\n"),
    ("T6g",  b"A" * 113 + b"\r\n", b"ERR 104 TOKEN_TOO_LONG\r\n"),
    ("T6h",  b"status\r\n", SAME_AS_FIRST_STATUS),
    ("T7a",  b"A" * 128 + b"\r\n", b"ERR 104 TOKEN_TOO_LONG\r\n"),
    ("T7b",  b"A" * 129 + b"\r\n", b"ERR 101 LINE_TOO_LONG\r\n"),
    ("T7c",  b"A" * 4096 + b"\r\n", b"ERR 101 LINE_TOO_LONG\r\n"),
    ("T7d",  STATUS_CMD, SAME_AS_FIRST_STATUS),
    ("T10a", b"LOCK\r\n", b"OK LOCK\r\n"),
    ("T10b", STATUS_CMD, SAME_AS_FIRST_STATUS),
]

NORMAL = {b"HELP", b"STATUS", b"LOCK"}
PROHIBITED = {b"FORMAT", b"PROV", b"META", b"WIPE", b"RECOVER", b"STORE",
              b"PUT", b"UNLOCK", b"GET", b"LIST", b"VERIFY"}

_log_ok = False


class Stop(Exception):
    pass


def note(text):
    if not _log_ok:
        return
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write("%s %.3f %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"),
                                      time.monotonic(), text))
    except OSError:
        pass


def log_bytes(tag, data):
    text = "%s %d bytes hex=%s ascii=%r" % (tag, len(data), data.hex(), data)
    print(text if len(text) < 300 else text[:300] + " ...")
    note(text)


def self_check():
    """Static safety checks on this file's own vectors and log path."""
    global _log_ok
    vectors = [("T4", STATUS_CMD, STATUS_EXPECTED)] + PROBE + [("T8a", T8_PARTIAL, None)]
    for vid, data, want in vectors:
        first = data.split(b"\r")[0].split(b" ")[0].upper()
        if first in PROHIBITED:
            raise Stop("%s: prohibited first token %r" % (vid, first))
        if isinstance(want, bytes) and not want.startswith(b"ERR 10") \
                and first not in NORMAL:
            raise Stop("%s: a non-error reply is expected from %r" % (vid, first))
        if want == SAME_AS_FIRST_STATUS and data.upper() != STATUS_CMD:
            raise Stop("%s: baseline comparison used for a non-STATUS line" % vid)
    d = os.path.dirname(os.path.abspath(LOG_PATH))
    while True:
        if os.path.exists(os.path.join(d, ".git")):
            raise Stop("log path %s is inside a git working tree" % LOG_PATH)
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    _log_ok = True


def identify():
    """Gate steps 1 and 2. Returns the application device identity."""
    ports = list(list_ports.comports())
    boot1 = [p for p in ports if p.vid == BOOT1_VID and p.pid == BOOT1_PID]
    if boot1:
        raise Stop("a boot1 device (1D50:6196) is present: %s"
                   % ", ".join(p.device for p in boot1))
    app = [p for p in ports if p.vid == APP_VID and p.pid == APP_PID]
    if len(app) != 1:
        raise Stop("expected exactly one 1209:0001 device, found %d" % len(app))
    p = app[0]
    if p.serial_number != APP_SERIAL:
        raise Stop("serial number %r is not %r" % (p.serial_number, APP_SERIAL))
    if p.product is not None and p.product != APP_PRODUCT:
        raise Stop("product %r is not %r" % (p.product, APP_PRODUCT))
    return (p.device, p.vid, p.pid, p.serial_number, p.hwid, p.location)


def recheck(ident):
    """P6: before every transmission, the same device and no boot1."""
    now = identify()
    if now != ident:
        raise Stop("application device changed: %r -> %r" % (ident, now))


def has_final(buf):
    return any(l.startswith(b"OK ") or l.startswith(b"ERR ")
               for l in buf.split(b"\r\n")[:-1])


def exchange(ser, ident, vid, data):
    recheck(ident)
    log_bytes(vid + " TX", data)
    ser.write(data)
    ser.flush()
    buf = b""
    deadline = time.monotonic() + TIMEOUT_S
    while not has_final(buf):
        if time.monotonic() >= deadline:
            log_bytes(vid + " RX (timeout)", buf)
            raise Stop("%s: no final OK/ERR line within %.1f s" % (vid, TIMEOUT_S))
        buf += ser.read(ser.in_waiting or 1)
    extra = b""
    quiet_end = time.monotonic() + QUIET_S
    while time.monotonic() < quiet_end:
        extra += ser.read(ser.in_waiting or 1)
    log_bytes(vid + " RX", buf + extra)
    if extra:
        raise Stop("%s: %d bytes arrived after the final line" % (vid, len(extra)))
    return buf


def expect(vid, got, want):
    if got != want:
        raise Stop("%s: response is not byte-identical to the expected %d bytes"
                   % (vid, len(want)))
    print("%s PASS" % vid)
    note("%s PASS" % vid)


def open_port(ident):
    ser = serial.Serial()
    ser.port = ident[0]
    ser.baudrate = 115200
    ser.timeout = 0.1
    ser.write_timeout = 10
    ser.dtr = True           # CDC "connected"
    ser.rts = False
    ser.open()
    return ser


def operator_gate(ser):
    """Gate step 3: the board's own UART console confirms."""
    time.sleep(0.5)
    print("Check the board's UART console now. Continue only if it showed the")
    print("VaultOS startup banner (T2) and has just printed")
    print("'USB: line state DTR 1 ...' for this port opening.")
    if input("Type YES to continue, anything else stops: ").strip() != "YES":
        raise Stop("operator did not confirm the console")
    if ser.in_waiting:
        raise Stop("%d unsolicited bytes received before the first command"
                   % ser.in_waiting)


def dry_run():
    print("log path:", LOG_PATH)
    for vid, data, want in [("T4", STATUS_CMD, STATUS_EXPECTED)] + PROBE:
        w = want if isinstance(want, str) else "%d bytes" % len(want)
        print("%-5s send %5d bytes %-24r expect %s" % (vid, len(data), data[:24], w))
    print("T8a   send     4 bytes %r (no line end), expect nothing" % T8_PARTIAL)


def run(mode):
    note("start mode=%s" % mode)
    ident = identify()                                   # gate steps 1, 2
    print("device %s hwid %s location %s" % (ident[0], ident[4], ident[5]))
    note("device %r" % (ident,))
    ser = open_port(ident)
    try:
        operator_gate(ser)                               # gate step 3
        tag = {"probe": "T4", "disconnect": "T8-0", "reconnect": "T9a"}[mode]
        first = exchange(ser, ident, tag, STATUS_CMD)    # gate step 4
        expect(tag, first, STATUS_EXPECTED)
        if mode == "probe":
            for vid, data, want in PROBE:
                got = exchange(ser, ident, vid, data)
                expect(vid, got, first if want == SAME_AS_FIRST_STATUS else want)
        elif mode == "disconnect":
            recheck(ident)
            log_bytes("T8a TX", T8_PARTIAL)
            ser.write(T8_PARTIAL)
            ser.flush()
            time.sleep(0.5)
            if ser.in_waiting:
                raise Stop("T8a: a response arrived for a line with no line end")
            print("T8a sent; closing the port (DTR drop). Check the console.")
    finally:
        ser.close()
    print("ALL PASS (%s)" % mode)
    note("ALL PASS (%s)" % mode)


def main():
    mode = sys.argv[1] if len(sys.argv) == 2 else ""
    try:
        self_check()
        if mode == "--dry-run":
            dry_run()
            return 0
        if mode not in ("probe", "disconnect", "reconnect"):
            print("usage: vaultos_3c_probe.py --dry-run | probe | disconnect | reconnect")
            return 1
        run(mode)
        return 0
    except Stop as e:
        msg = "STOP: %s" % e
        code = 1
    except (serial.SerialException, OSError) as e:      # includes write timeouts (P4)
        msg = "STOP: serial or OS error: %s" % e
        code = 2
    except (KeyboardInterrupt, EOFError):
        msg = "STOP: interrupted"
        code = 2
    print(msg)
    print("Send nothing more. Do not press any button or unplug. Save the logs and report.")
    note(msg)
    return code


if __name__ == "__main__":
    sys.exit(main())
```

## Appendix B. Changes from revision 1

- The optional data-read test of revision 1 removed; `GET`, `LIST` and
  `VERIFY` prohibited. (T10b is now the STATUS after LOCK.)
- The optional reboot test of revision 1 removed; all manual boot1
  commands removed.
- CP-4 now prohibits reset, replug and power cycle in Batch 3C unless
  separately approved; T1 no longer presses RESET.
- CP-2 marked BLOCKED; bootwait history (5.1) and the absence of a verified
  fallback (5.2) recorded; no wording implies CP-2 is approved.
- Four-step device identity gate added (4.1) and implemented in the probe.
- ICSP wiring and console DTR/RTS restrictions added (A8).
- Flash restrictions: port from host query (A9), same-step hash check and no
  build or run (A10), no `--persistent`, `--icsp`, `--icsp-single`.
- One-command-at-a-time rule with 200 ms silence made explicit; F1 now
  covers STATUS in unhealthy RECOVERY_REQUIRED, LOCK and disconnect.
- T9 now uses STATUS as its first command (gate step 4); a surviving `STAT`
  would turn it into `STATSTATUS` and fail. The `US` vector was removed.
- Probe script: exact byte comparison for every response (P1, P2), baseline
  STATUS comparison (P1), 200 ms quiet period (P3), exception handling with
  a clear STOP and non-zero exit (P4), log in the user profile with a
  git-tree check (P5), re-enumeration before every transmission (P6),
  operator console confirmation (gate step 3), unsolicited-byte check,
  prohibited-token self-check.

## Appendix C. Changes from revision 2 (revision 3)

- Revision 2 preserved byte-for-byte in
  `docs/VAULTOS_BATCH3C_HARDWARE_TEST_PLAN_REV2.md`.
- Section 1: firmware identity replaced by the Batch 3D Stage 5 build
  (UF2 `3928A48E…7A47`, 256 blocks, `0x60060000`–`0x60070000`); superseded
  Batch 3B image recorded; VOSP/1 reference image recorded as not a flash
  candidate; new section 1.1 separating build, host-test, cross-compile, ELF
  and hardware evidence, and stating that a hash match does not prove an
  image was flashed.
- Section 2: Option A, Option B (ERR 308), R3-1 latch, R3-1b FIFO-index clear
  and `in_reset` behaviour described; transport line references corrected.
- Section 3.2: `vault_session.c` line references corrected (Batch 3D moved
  them) and STATUS/LOCK/port-close effects updated for Option A and R3-1.
- Sections 5 and 5.2: CP-2 bound to the revision 3 UF2 hash; both blockers
  (bootwait history, no verified fallback) unchanged; the VOSP/1 and
  superseded images are not verified fallbacks.
- Section 6: `ERR 308` or an empty line added as a STOP condition.
- Sections 7.2, 7.3, 7.8: range, disconnect latch, USB residuals, fast-reopen
  RX loss, RAM and stack figures updated.
- Section 10: F1 revised; Batch 3D USB residuals referenced.
- Appendix A: probe unchanged; validity note added.
- No test step, command, checkpoint or prohibition was relaxed.
