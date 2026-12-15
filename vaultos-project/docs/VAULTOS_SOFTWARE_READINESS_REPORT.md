# VaultOS Software Readiness Report (after Batch 3D Stage 7C)

Date of evidence: Batch 3D Stage 7B (changes and builds) and Stage 7C (audit,
rebuild, full regression), 2026-12-15. Repository `dabao-sdk`, branch `main`,
HEAD `26003ea0e64d36519e5860c553e99b2324ab9922`; all VaultOS work is
uncommitted in the working tree.

This report replaces the version written after Batch 3D Stage 6. That version
listed R-USB3 as open, the stack analysis as not repeated, and VOSP/1 as
unbuildable; Stage 7B changed all three. The detailed evidence is in
`docs/VAULTOS_BATCH3D_FINAL_SOFTWARE_AUDIT.md`.

**This is a software readiness report. No VaultOS code has run on a Baochip.
Nothing here is hardware validation, and no item below is a security guarantee
on silicon. Real secrets must not be used.**

Classification used:

- **COMPLETE**: implemented and verified with host tests and, where relevant,
  build and ELF inspection. Says nothing about silicon behaviour.
- **FIXED IN SOFTWARE, HARDWARE VALIDATION REQUIRED**: a software change that
  is host-tested and builds, whose effect on the real USB controller has not
  been observed.
- **INCOMPLETE**: software work still needed or a design decision still open.
- **UNRESOLVED**: a known finding with no accepted fix and no accepted
  limitation.
- **BLOCKED BY HARDWARE VALIDATION**: cannot be closed without observing the
  board.
- **ACCEPTED LIMITATION - REQUIRES EXPLICIT APPROVAL**: a documented,
  deliberate limit, proposed for acceptance. It does not count as accepted
  until the reviewer approves it in writing.

No percentage completion is given.

---

## 1. Software components

| Component | Files | Status | Notes |
|---|---|---|---|
| Encrypted record format | `vault_record.c/.h` | COMPLETE | Host-tested with reference AES/TRNG; nonce from TRNG, fails closed on TRNG error |
| Key derivation, verifier, metadata binding | `vault_keys.c`, `hkdf.c` | COMPLETE | HKDF/HMAC-SHA256; host-tested (7 + 2 + 8) |
| Store v2 (127 slots, two cells each) | `vault_store.c/.h` | COMPLETE | On simulated RRAM only |
| Format descriptor and metadata (A/B copies) | `vault_meta.c`, `vault_format.c` | COMPLETE | On simulated RRAM only |
| Data-presence classifier | `vault_presence.c` | COMPLETE | Firmware rules refuse first-install FORMAT/PROV (311) until the RRAM erased state is characterised |
| META REPAIR, FORMAT AUTH | `vault_repair.c`, `vault_session.c` | COMPLETE | Host-tested in both presence variants |
| Session state machine, confirmations | `vault_session.c/.h` | COMPLETE | Includes Batch 3D Option A |
| VOSP/2 protocol (default) | `vault_proto2.c/.h` | COMPLETE | Includes the ERR 308 notice grammar (Option B) |
| VOSP/1 demo protocol | `vault_proto.c/.h` | COMPLETE | Source unchanged since Milestone 4D; built by `bao_flash.bat build-vosp1 vaultos_usb`; never run on hardware and not a verified fallback |
| CDC transport | `vault_cdc_transport.c/.h` | COMPLETE | Discard reporting, `in_reset`, R3-1 latch, R3-1b FIFO-index clear; Stage 7B stop-and-wait gate |
| Firmware wiring | `vault_app.c/.h`, `main.c` | COMPLETE | ERR 308 wrapper, link-down entry point, TinyUSB callbacks, gate enable and reset points |
| TinyUSB CDC buffer zeroing | `third_party/tinyusb/src/class/cdc/cdc_device.c`, `tusb_config.h` | FIXED IN SOFTWARE, HARDWARE VALIDATION REQUIRED | Opt-in (off by default, on for VaultOS). Zeroes TX/RX FIFO storage, `epin` and `epout`. Host-tested against the real file. Does not cover the Corigine staging buffers (section 4.2) |
| Bounded RRAM adapter | `vault_rram_adapter.c/.h` | COMPLETE (software) / BLOCKED BY HARDWARE VALIDATION (behaviour on real RRAM) | Bounded to `0x60210000`-`0x60310000` |
| AES and TRNG driver hardening | `src/bao1x/hardware_aes`, `hardware_trng` | COMPLETE (host) / BLOCKED BY HARDWARE VALIDATION | Host tests use reference/mocked hardware |
| Provisioning host tool | `tools/vaultos_provision.py` | COMPLETE | 24 tests; host only |
| Build script | `bao_flash.bat` | COMPLETE | `build-vosp1` target (build only); `:fail` ends with an explicit `exit /b 1` |
| Hardware test plan | `docs/VAULTOS_BATCH3C_HARDWARE_TEST_PLAN.md` revision 4 | COMPLETE (document) / BLOCKED (execution) | CP-2 blocked by bootwait history and no verified fallback |
| Batch 3D documentation | `docs/VAULTOS_BATCH3D_USB_TX_HARDENING.md`, `..._STAGE7B_IMPLEMENTATION_REPORT.md`, `..._FINAL_SOFTWARE_AUDIT.md` | COMPLETE | |

## 2. Test and build evidence

### 2.1 Host test suites (re-run in Stage 7C; all exit 0)

| Suite | PASS | FAIL | XFAIL | XPASS |
|---|---|---|---|---|
| TX path | 46/46 | 0 | 5 | 0 |
| Real TinyUSB CDC + FIFO (new in 7B), scrub 1/1 and upstream 0/0 | 20/20 + 20/20 | 0 | 0 | 0 |
| CDC transport | 33/33 | 0 | 0 | 0 |
| App | 14/14 | 0 | 0 | 0 |
| Session | 22/22 | 0 | 0 | 0 |
| VOSP/2 | 11/11 | 0 | 0 | 0 |
| VOSP/1 | 15/15 | 0 | 0 | 0 |
| Repair, sim-erased / firmware rules | 24/24 / 24/24 | 0 | 0 | 0 |
| FORMAT / Store / Record / Adapter | 14 / 20 / 14 / 4 | 0 | 0 | 0 |
| Key binding / Keys / HKDF | 2 / 7 / 8 | 0 | 0 | 0 |
| AES / TRNG | 8 + 4 / 11 | 0 | 0 | 0 |
| Provisioning tool | 24 OK | 0 | 0 | 0 |

The 5 XFAIL items are R-USB1a, R-USB1b, R-USB2 (the Corigine staging copy),
F1-M1 (ungated) and F1-M1 (under the gate). They are recorded limitations, not
passes. The former R-USB3 XFAIL is now a passing check in the firmware
configuration, and only on the host model.

### 2.2 Builds and binaries (Stage 7C rebuild; bit-identical to Stage 7B)

| Evidence | Value | Provenance |
|---|---|---|
| VOSP/2 official build | exit 0, 0 warnings, "No forbidden addresses found", "BUILD SUCCESS"; text 65,228 / data 24 / bss 54,200 | Stage 7C log |
| VOSP/2 UF2 | 132,096 bytes, 258 blocks, `0x60060000`-`0x60070200` (end exclusive), family `0xa7d76373`, SHA-256 `0E99E1E353899A9FCC7CA305FD8CA454038E63BCF503E682425180DDA4EBE145` | recomputed from `build\vaultos_usb.uf2` in Stage 7C |
| VOSP/2 BIN / ELF | 65,252 B `BE9FF14AF4651FA0D4958D8CB52A14EAC89699A41529B155A2B7FA3AB882DDD3` / 591,024 B `D729DDE982C02EA4E90D30F3B1DF5B381F4994FB2D3B08D5635D8DD12B636BF8` | recomputed in Stage 7C |
| VOSP/1 build (`bao_flash.bat build-vosp1 vaultos_usb`) | exit 0, 0 warnings, "BUILD SUCCESS"; text 27,420 / data 24 / bss 34,032; build only, no flash step | Stage 7C log |
| VOSP/1 UF2 | 56,832 bytes, 111 blocks, `0x60060000`-`0x60066F00`, family `0xa7d76373`, SHA-256 `5B375A0C5ED78BD0803AE1489EDF972FB70A2EA37CCCF177572EB63C41F5B702` | recomputed in Stage 7C |
| VOSP/1 BIN / ELF | 27,444 B `40B7AED4EB78318FEC98C7ED14523F848ECDAF04F93AB2F5021F199B094D1D31` / 282,300 B `823DFD3F4BED51ADFE2E2FE46C3745F86114DF0A5F99D390240C9255BCDA98BB` | recomputed in Stage 7C |
| Reproducibility | both images rebuilt in Stage 7C; all six artifacts identical to the Stage 7B files | Stage 7C |
| Static stack estimate | VOSP/2 worst case 3,696 B of 8,192 B; VOSP/1 800 B; new completion callback 48 B | Stage 7B analysis, static, NOT measured |
| ELF | no undefined symbols; call edges for the gate, the new callbacks and the scrub verified in both images | Stages 7B and 7C |

The `-Werror` cross-compile record from Stage 5 predates the Stage 7B sources
and was not re-run. The official builds use `-Wall -Wextra` and report 0
warnings. A matching hash identifies a file. It does not show that the image was
flashed or ran.

## 3. Security architecture summary

- **Data at rest:** each record is encrypted under keys derived (HKDF) from the
  master secret; metadata is bound by a keyed tag checked at unlock; storage is
  bounded to the vault area by the RRAM adapter. Correctness is shown on the
  simulator only.
- **Session:** the device starts LOCKED or RECOVERY_REQUIRED, never unlocked.
  Destructive commands need a single-use confirmation code bound to the exact
  operation and invalidated by any other command. Layout damage while unlocked
  forces RECOVERY_REQUIRED and clears keys.
- **Protocol:** VOSP/2 never echoes arguments; secrets are zeroed after each
  line; plaintext replies exist only while UNLOCKED (host-tested invariant).
- **Transport (Batch 3D):** leaving UNLOCKED discards queued output (Option A)
  and tells the host (ERR 308, Option B); disconnect always discards and locks,
  also after a DTR drop/rise that the poll would not otherwise see (R3-1), with
  an immediate FIFO clear (R3-1b).
- **Transmit path (Stage 7B):** the transport hands at most 511 bytes to the
  TinyUSB TX FIFO at a time and waits for each transfer's completion, so
  TinyUSB never chains FIFO bytes behind an armed transfer. Unsent output waits
  in the VaultOS queue, which is zeroed on every discard.
- **Buffers (Stage 7B):** TinyUSB's CDC FIFO storage, `epin` and `epout` are
  zeroed once their data has been consumed. The Corigine driver's staging
  buffers (IFRAM, DMA-visible) are not touched, and an armed USB transfer is
  **not** cancelled.
- **Out of scope / not provided:** protection against code running on the
  device, a debugger, or anyone who can reflash it (images are signed with the
  public SDK developer key and bootwait allows reflashing).

## 4. Remaining findings and limitations

| # | Item | Status |
|---|---|---|
| 4.1 | R-USB1a/b: an armed IN transfer (now at most 511 bytes) can reach a later session; no safe software cancellation exists | ACCEPTED LIMITATION - REQUIRES EXPLICIT APPROVAL; characterising it is BLOCKED BY HARDWARE VALIDATION. Not fixed |
| 4.2 | R-USB2: Corigine IN staging buffer (PEI 4) keeps transmitted bytes, OUT staging buffer (PEI 5) keeps received bytes including secret hex, until overwritten | UNRESOLVED: BLOCKED BY HARDWARE VALIDATION (no proof of when the controller has finished with the buffer) |
| 4.3 | R-USB2: TinyUSB CDC buffers (FIFO storage, `epin`, `epout`) | FIXED IN SOFTWARE, HARDWARE VALIDATION REQUIRED (host-tested against the real source) |
| 4.4 | R-USB3: TinyUSB chains a FIFO transfer after a completion | FIXED IN SOFTWARE, HARDWARE VALIDATION REQUIRED (stop-and-wait; host-tested) |
| 4.5 | R-USB3 residual: one more chunk (at most 511 bytes) can be armed between the host's DTR-drop SETUP and its ACK | ACCEPTED LIMITATION - REQUIRES EXPLICIT APPROVAL (same bound as 4.1; no public API exposes the SETUP) |
| 4.6 | F1-M1: a line cut inside an in-flight transfer stays malformed (for example `OK GET l`) and can look like a final line | UNRESOLVED (re-confirmed under the gate); removable only by protocol framing changes |
| 4.7 | Suspend, resume and unplug: the Corigine driver reports none of them, so a host sleep (or an unplug that keeps power) leaves an UNLOCKED session unlocked | UNRESOLVED: BLOCKED BY HARDWARE VALIDATION (no documented PLS encodings; not invented) |
| 4.8 | Idle timeout and unlock back-off disabled on the device | UNRESOLVED: BLOCKED BY HARDWARE VALIDATION (`millis()` rate unverified) |
| 4.9 | Non-success bulk completions are dropped by the Corigine driver, so the endpoint stays busy and, with the gate, transmission stalls until a bus reset or remount | UNRESOLVED (pre-existing driver behaviour; no driver change made) |
| 4.10 | Callbacks, the latch and the gate assume the main-loop thread; not ISR-safe | ACCEPTED LIMITATION - REQUIRES EXPLICIT APPROVAL while interrupts stay disabled; INCOMPLETE if interrupt delivery is ever enabled |
| 4.11 | Fast-reopen RX loss | ACCEPTED LIMITATION (proposed; deliberate) - REQUIRES EXPLICIT APPROVAL |
| 4.12 | No production signing key or bootwait policy | INCOMPLETE (not started) |
| 4.13 | First-install FORMAT/PROV refused (311) on real RRAM | BLOCKED BY HARDWARE VALIDATION (erased state) |
| 4.14 | `bao_flash.sh` has no `build-vosp1` target | INCOMPLETE (minor; only `bao_flash.bat` was changed) |
| 4.15 | Worst-case stack is a static estimate, not measured | BLOCKED BY HARDWARE VALIDATION |

Closed since the Stage 6 report: the stale `vault_proto2.h` / `vault_proto.h`
comments, the VOSP/1 build hook, the worst-case stack analysis (static) and the
documentation hashes.

## 5. Hardware-dependent unknowns

All BLOCKED BY HARDWARE VALIDATION:

- USB enumeration, CDC behaviour, DTR timing and host (`usbser`) behaviour
  after a port close (R-USB1, R-USB3 residual).
- Whether a Corigine transfer event means the DMA read (IN) or write (OUT) has
  finished, whether STOP_EP sends or drops an armed IN TRB, and whether the
  controller ever completes a control status stage without software.
- Whether stop-and-wait behaves as modelled on the real controller, including
  its throughput and the FAILED completion at bus reset.
- PORTSC CCS/CSC and link-state behaviour on suspend, resume and cable removal,
  and whether the Dabao keeps power when unplugged.
- RRAM erased-state value, read behaviour of never-programmed cells, and page
  write atomicity under power loss.
- TRNG output quality and health.
- AES, SHA and HMAC hardware results on silicon.
- `millis()` / tick-timer rate (needed for the idle lock and back-off).
- Real stack depth and SRAM retention across reset.
- Bootwait state and history of the specific board, and a verified fallback
  image (both block flashing under the Batch 3C plan).

## 6. Real-secret-use blockers

Real secrets must not be used until every item below is closed or explicitly
accepted by the reviewer:

1. No silicon validation of any VaultOS path.
2. Public developer signing key and bootwait: anyone with physical access can
   flash firmware that reads the vault area.
3. R-USB1 and the R-USB3 residual: earlier output can reach a later session
   (4.1, 4.5).
4. R-USB2: plaintext and inbound secrets remain in the Corigine staging
   buffers (4.2).
5. Suspend, resume and unplug are not detected, and the idle timeout and unlock
   back-off are disabled (4.7, 4.8).
6. RRAM erased state and page atomicity uncharacterised; first install refused.
7. TRNG quality unverified.

## 7. Recommended next work

In order, each step needing its own approval:

1. Review and approve the Batch 3C plan revision 4 and this report (CP-0).
2. Resolve the CP-2 prerequisites (bootwait evidence, fallback decision), then
   run the read-only hardware plan (T1-T10), including the R-USB1 and stop-and-
   wait observations in T8/T9.
3. Decide on the Corigine staging buffers (4.2) and on endpoint abort (4.1) as
   separate reviewed driver changes with hardware evidence, or accept them for
   bench use only.
4. Characterise PORTSC link-state behaviour on hardware before any suspend or
   unplug detection is written; decide the lock-on-suspend policy.
5. Characterise `millis()` and then review enabling `VAULTOS_TIME_RELIABLE`.
6. Optional: a `build-vosp1` target in `bao_flash.sh`; protocol framing to
   remove F1-M1.
7. Plan production keys and a bootwait policy before any real-secret use.

## 8. Criteria for declaring software work complete

Software work can be declared complete when all of these hold:

1. Every item in section 4 is COMPLETE, FIXED IN SOFTWARE with hardware
   validation scheduled, or an ACCEPTED LIMITATION explicitly accepted in
   writing by the reviewer; none remains UNRESOLVED or INCOMPLETE.
2. The full host regression passes with 0 FAIL and 0 XPASS, and every XFAIL
   corresponds to an accepted limitation.
3. The official builds succeed without warnings, the address audit passes, and
   the ELF has no undefined symbols, with the artifact hashes recorded in the
   current test plan revision.
4. The worst-case stack analysis has been repeated on the final image.
5. Documentation (this report, the Batch 3D documents, the test plan) matches
   the final source and artifact hashes.

This is necessary but not sufficient for real-secret use: section 6 also
requires hardware validation and key/bootwait decisions.

**Current state against these criteria:**

- Criteria 2 to 5 are met on the host: 0 FAIL and 0 XPASS, five XFAILs that
  map to items 4.1, 4.2, 4.5 and 4.6, a clean reproducible build, a static stack
  estimate, and documents reconciled in Stage 7C.
- Criterion 1 is **not met**: items 4.2, 4.6, 4.7, 4.8, 4.9, 4.12 and 4.14 are
  UNRESOLVED or INCOMPLETE, and items 4.1, 4.5, 4.10 and 4.11 are proposed but
  not yet accepted in writing.
