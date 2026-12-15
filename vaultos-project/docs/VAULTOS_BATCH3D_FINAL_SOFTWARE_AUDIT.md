# VaultOS Batch 3D: Final Software Audit (Stage 7C)

Date: 2026-12-15. Repository `dabao-sdk`, branch `main`, HEAD
`26003ea0e64d36519e5860c553e99b2324ab9922`; all VaultOS work is uncommitted in the
working tree.

**Software only. No VaultOS code has run on a Baochip, and nothing here is
hardware validation.** No board was connected, no COM or serial port was opened,
nothing was reset or flashed, no bootloader command was sent, no physical RRAM
was read or written, and no real secret was used. Every test uses synthetic data.

## 0. Verdict

**CONDITIONALLY COMPLETE.**

- **Not "incomplete".** Every software fix that can be implemented safely from
  source evidence and checked without hardware is implemented, built, and covered
  by host tests that pass (18 suites, 345 passing results, 0 failures, 0 unexpected
  passes). The open items are different in kind. Some have a candidate software
  change that cannot be verified on the host (the Corigine staging-buffer scrub,
  reporting dropped bulk completions, suspend and unplug detection); applying it
  unverified would be a hardware workaround, which this stage was told not to
  do. One is a minor build-script gap (`bao_flash.sh`, section 4, row SH).
- **Not "software complete".** The readiness report's own criterion 1 is not
  met: items remain UNRESOLVED, INCOMPLETE, or proposed as limitations that the
  reviewer has not accepted in writing (section 4).
- **The conditions** that would turn this into "complete" are all outside
  software: written acceptance (or driver work with hardware evidence) for the
  approval-required limitations, hardware observation for every
  hardware-dependent item, and the key and bootwait decisions.
- **Real-secret use remains BLOCKED** (section 10.2). **Flashing (CP-2) remains
  BLOCKED** (section 10.3).

## 1. What was audited and how

| Task | Method |
|---|---|
| Implementation against the Stage 7B report | Read every changed source file; diffed the VaultOS sources against the pre-7B backups; diffed `cdc_device.c` against `HEAD`; re-hashed all 18 files in the report's table (all matched); checked the line references against the source |
| Unresolved findings | Re-read the controlling source for each (section 4); added two missing tests (T21, G12) |
| Build artifacts | Fresh rebuild of both images, hash comparison, byte-level UF2 check, symbol and section check, analysis of the build-script paths |
| Regression | All 18 host suites run with logs (section 6) |
| Documentation | Updated and cross-checked (section 8) |
| Git | Read-only commands only (section 9) |

Limits that apply to every statement below:

- Host tests run the **real** `cdc_device.c`, `tusb_fifo.c` and VaultOS sources
  against a **fake** USB device layer and a simulated RRAM. `usbd.c` and the
  Corigine driver are modelled from their source, not executed. A passing test
  shows the code agrees with that model. It shows nothing about the silicon.
- The stack figures are a static estimate, not a measurement.

## 2. Stage 7B implementation checked against its report

| # | Question | Evidence | Result |
|---|---|---|---|
| 2.1 | Completion callback ordering | `usbd.c` 702-703 clears `busy`/`claimed` and then calls `driver->xfer_cb` (713). `cdcd_xfer_cb` calls `tud_cdc_tx_complete_cb` at `cdc_device.c` 613 and only then `tud_cdc_n_write_flush` at 615. The hook runs before TinyUSB's own flush, so it sees the FIFO that the flush would chain. `vosp_cdc_tx_complete` (`vault_cdc_transport.c` 267-276) reopens the gate only if the FIFO is empty at that moment. Tested against the real `cdc_device.c`: U2, U8, G4, G9; and in the VOSP/2 wiring: T15b, T18b | VERIFIED on the host model |
| 2.2 | Gate reset | `main.c`: `tud_mount_cb` (192-203) and `tud_umount_cb` (205-214) call `tx_reset`. A DTR drop deliberately does not (an armed transfer may still be outstanding, R-USB1). A bus reset reaches the hook through the driver's FAILED completion (`dcd_corigine_udc.c` near 843), which opens the gate with an empty FIFO. Tests G6, G7, G12, T19, T20 and the CDC suite's gate tests. `usbd.c` 845 shows a SET_CONFIG switch closes endpoints with no completion event, which is why the mount reset is needed (G7, T20) | VERIFIED on the host model. The real controller's FAILED completion at bus reset is unobserved |
| 2.3 | Does the scrub clear the backing storage | `_cdcd_scrub` (`cdc_device.c` 117-122) is a volatile byte-store loop; the ELF shows it as a real `sb zero` loop called from `cdcd_reset` (2 sites), `cdcd_xfer_cb`, `tud_cdc_n_read`, `tud_cdc_n_read_flush`, `tud_cdc_n_write_clear` and `tud_cdc_n_write_flush` (2 sites). It runs only when `tu_fifo_empty()` is true, and it never touches the FIFO indices or `tusb_fifo.c`. The tests inspect the actual arrays (`tx_ff_buf`, `rx_ff_buf`, `epin`, `epout`): U1-U5, G3, G6, G10, G12. The upstream build (0/0) asserts that the bytes are still there, so the tests can tell the difference. `tu_fifo_clear` alone resets indices only (`tusb_fifo.c` 895; U3 upstream) | VERIFIED |
| 2.4 | `epin` and `epout` cleared only after their data was copied | `epin`: zeroed after `usbd_edpt_xfer` returns (`cdc_device.c` 326-327). The Corigine `dcd_edpt_xfer` copies it into its staging buffer with `memcpy` at `dcd_corigine_udc.c` 1399, before it returns. A DCD that DMAs from `epin` must set `CFG_TUD_CDC_SCRUB_EPIN` to 0, and the config comment says so. `epout`: zeroed at 598-601, after `tu_fifo_write_n` (582), after the wanted-character loop and `tud_cdc_rx_cb`, and before `_prep_out_transaction` re-arms it. The controller never writes `epout`: the driver `memcpy`s from its staging buffer into `epout` only inside the completion handler (969-970) | VERIFIED for this DCD |
| 2.5 | No DMA-owned Corigine buffer is cleared | `dcd_corigine_udc.c`, `.h` and `udc_regs.h` hash identically to the Stage 7A baseline. The scrubbed arrays are in SRAM (`_cdcd_itf` `0x61005A30`, `_cdcd_epbuf` `0x61005E58`); the controller's `udc_dma_region` is a different object in IFRAM (`0x50000400`, 17,152 bytes). No file outside the Corigine driver references `udc_dma_region`; the other `.dma_buffers` users are the SDK's own peripheral drivers | VERIFIED |
| 2.6 | Disconnect, bus reset, mount, unmount | Tests G3-G7, G11, G12 (real CDC) and T17-T20 (VOSP/2 wiring) | VERIFIED on the host model; hardware unverified |
| 2.7 | No unintended VOSP/1 protocol change | `vault_proto.c` is unchanged (last modified 2026-12-14, before Stage 7B; SHA-256 prefix `66A00E7CFE514ED5`). `vault_proto.h` changed in comments only. The transport files have **0 removed lines** against the pre-7B backups, and the ungated `pump_tx` path is untouched. The VOSP/1 byte stream is identical with and without the gate through the real TinyUSB CDC (G1), and the VOSP/1 suite (15/15) and CDC suite (33/33) pass. **Disclosure:** `main.c` also turns the gate on for the VOSP/1 image (line 313), so its USB transmit pattern (chunking and timing) changed. That was intended and documented in Stage 7B. It is a change to VOSP/1 firmware behaviour, not to its protocol bytes | VERIFIED; the behaviour change is real and stated |

### 2.8 Differences the diff review found

| File | Net change | Matches the report |
|---|---|---|
| `vault_cdc_transport.c/.h`, `vault_app.c/.h`, `tusb_config.h` | additions only (0 removed lines in the transport and app files) | yes |
| `main.c` | 33 added, 6 removed lines: the removed lines are the old comment, the `#if` guard around `g_vosp`, and its old declaration, all intentionally replaced | yes |
| `vault_proto.h`, `vault_proto2.h` | comment-only changes | yes |
| `cdc_device.c` | the diff against `HEAD` contains exactly the scrub code and its 8 call sites | yes |

## 3. Corrections to the Stage 7B report found by this audit

None of these changes a classification. All were corrected in the report.

| # | Stage 7B said | What is true | How it was settled |
|---|---|---|---|
| 3.1 | "16 new gated tests" | 15 new gated tests plus 5 existing tests that now run in both modes (25 + 5 + 15 = 45) | counted from the suite output |
| 3.2 | "The VOSP/2 build was run twice and gave an identical UF2 hash" | The first build was overwritten before it was hashed. The second and third builds matched, and the Stage 7C rebuild matched again | section 5 |
| 3.3 | `bao_flash.bat` "fell through to `:end` and returned 0" on failure | Not true in general. With no toolchain the original script also exits 1, because the failing step leaves a non-zero errorlevel. The new `exit /b 1` matters on paths that reach `:fail` with a clean errorlevel, such as the `build-vosp1` refusal (exit 1 with the change, 0 without it) | sandbox runs of the original and current scripts, with no toolchain on `PATH` and no hardware path reachable |
| 3.4 | Stack analysis covered "every TU linked" | 38 translation units were analysed. Thirteen SDK objects the script links (`adc`, `alu`, `bio`, `bio_dma`, `ecdsa`, `ed25519`, `i2c`, `pke`, `pke_ecc`, `pwm`, `qspi`, `spi`, `w25q`) were not, but `--gc-sections` removes their functions from both images. The libgcc routines counted as 0 bytes are leaf routines: inside their symbol ranges neither touches `sp` nor calls anything | `objdump` and `nm` on both ELFs |
| 3.5 | F1-M1 "still applies with the gate" | Asserted without a test of the firmware configuration | new test T21 (below) |
| 3.6 | Unmount sequence | Covered only indirectly | new test G12 (below) |
| 3.7 | The Batch 3C plan, readiness report and TX hardening document were stale | Reconciled in this stage (section 8) | |
| 3.8 | Plan line citations `line 233`, `line 254` | Now 325 and 346 after Stage 7B moved the code | corrected in plan revision 4 |

Tests added in this audit (test files only; no firmware source changed):

- **T21** (`test_vault_txpath_host.c`): the first 511-byte chunk ends inside the
  final line of a `GET` reply; `LOCK` discards the rest. The host sees `OK GET l`,
  then the ERR 308 notice, and the in-flight plaintext is not recalled. This is
  recorded as an expected failure (`F1-M1 (gated)`).
- **G12** (`test_tinyusb_cdc_host.c`): SET_CONFIG(0) unmount (CDC reset, endpoints
  closed, no completion event, `tx_reset`, `link_down`), then remount. All buffers
  are zero in the scrub build, the queue is zero, and the next STATUS reply is
  clean.

## 4. Findings: final classification

No finding was reclassified as fixed. "Approval-required" means the reviewer must
accept it in writing; it is not accepted today.

| ID | Finding | Classification | What the audit re-checked |
|---|---|---|---|
| R-USB1 | An already-armed IN transfer (at most 511 bytes since Stage 7B) is not cancelled and can reach the closing session or a later host program | ACCEPTED LIMITATION — REQUIRES EXPLICIT APPROVAL. Not fixed | Tests G3, T17 outcome B, T16e; XFAIL R-USB1a and R-USB1b still fail as designed. No abort API exists in `usbd.c`/`usbd_pvt.h` (`usbd_edpt_close` is private); `dcd_edpt_close` does not notify TinyUSB. No STOP_EP, close/open or `dcd_corigine_reinit` workaround was implemented |
| R-USB3 | TinyUSB chained a FIFO transfer after a completion | FIXED IN SOFTWARE, HARDWARE VALIDATION REQUIRED | Ordering verified in source (2.1). The former XFAIL now passes as a hard check (T17, T18b, G4). Real controller behaviour unobserved |
| R-USB3 residual | One more chunk (at most 511 bytes) can be armed between the host's DTR-drop SETUP and its ACK, because `line_state` changes only at the ACK stage | ACCEPTED LIMITATION — REQUIRES EXPLICIT APPROVAL | Test G5 bounds it to one chunk. No public API exposes the SETUP before the ACK |
| R-USB2 (TinyUSB) | FIFO storage, `epin`, `epout` kept plaintext | FIXED AND TESTED (host), HARDWARE VALIDATION REQUIRED for the DMA ordering it relies on | 2.3-2.5 |
| R-USB2 (Corigine IN stage, PEI 4) | Transmitted plaintext stays in the IFRAM staging buffer until it is overwritten | UNRESOLVED | `dcd_edpt_xfer` copies into it at 1399. Nothing in the source or the SDK shows when the controller finishes reading it, so zeroing could send zeros. Expected failure `R-USB2` remains |
| R-USB2 (Corigine OUT stage, PEI 5) | Received bytes (including UNLOCK and PROV arguments) stay in the IFRAM staging buffer | UNRESOLVED | The driver copies out at 969-970 and leaves the source. The driver cannot run on the host without a device shim, so the per-buffer test the task requires could not be written. DMA-write completion semantics are unobserved |
| SUSP | Suspend, resume and unplug are not reported | UNRESOLVED | `udc_regs.h` defines `UDC_PORTSC_PLS_MASK` and `_SHIFT` only (lines 145-146); no link-state value is defined anywhere in the SDK, and no authoritative document was found. `udc_handle_port_status` acts only on reset-done and cable-connect. No encoding was invented and no driver change was made |
| IDLE | Idle timeout and unlock back-off are off (`VAULTOS_TIME_RELIABLE=0`) | UNRESOLVED | `millis()` rate is unverified. Not enabled |
| F1-M1 | A line cut inside an in-flight transfer can leave a fragment that looks like a final line | UNRESOLVED | Confirmed under the gate by T21 (new). ERR 308 marks the loss but cannot repair an in-flight transfer |
| DROP | The Corigine handler reports only SUCCESS and SHORT_PACKET for bulk endpoints (`dcd_corigine_udc.c` 949-951); any other completion code is dropped, so the endpoint stays busy | UNRESOLVED (pre-existing driver behaviour) | With the gate, a dropped completion also stops transmission until a bus reset or remount (the same wedge existed before: TinyUSB stayed busy). No driver change made |
| THREAD | Callbacks, the latch and the gate assume the main-loop thread | ACCEPTED LIMITATION — REQUIRES EXPLICIT APPROVAL | `crt0.S` clears `mstatus.MIE` and `mie`; `irq_init` and `timer0_start_*` are never called; the only caller of `dcd_int_handler` is `dcd_corigine_poll_pending_events`; the new `tud_cdc_tx_complete_cb` runs inside `cdcd_xfer_cb` inside `tud_task`. All of these files hash as in Stage 7A. No ISR-safety is claimed |
| REOPEN | Bytes a reopened host sends in the same main-loop iteration as a drop and rise are flushed | ACCEPTED LIMITATION — REQUIRES EXPLICIT APPROVAL (deliberate) | unchanged |
| SH | `bao_flash.sh` (the non-Windows build script) has no `build-vosp1` target; only `bao_flash.bat` was changed. Not requested in Stage 7B and not tested here | INCOMPLETE (minor; no security effect) | `bao_flash.sh` exists in the tree and was not modified |

Liveness note (not a new finding): the gate stays shut while an old transfer is
outstanding, so if a host never reads after closing the port, a new session's
output waits behind that transfer. The same wait existed before, because
TinyUSB's endpoint stayed busy.

## 5. Build verification

### 5.1 Artifacts (bit-identical to the Stage 7B build after a fresh rebuild)

| Artifact | Size (bytes) | SHA-256 |
|---|---|---|
| `build\vaultos_usb.uf2` (VOSP/2) | 132,096 | `0E99E1E353899A9FCC7CA305FD8CA454038E63BCF503E682425180DDA4EBE145` |
| `build\vaultos_usb.bin` | 65,252 | `BE9FF14AF4651FA0D4958D8CB52A14EAC89699A41529B155A2B7FA3AB882DDD3` |
| `build\vaultos_usb.elf` | 591,024 | `D729DDE982C02EA4E90D30F3B1DF5B381F4994FB2D3B08D5635D8DD12B636BF8` |
| `build\vaultos_usb_vosp1.uf2` (VOSP/1) | 56,832 | `5B375A0C5ED78BD0803AE1489EDF972FB70A2EA37CCCF177572EB63C41F5B702` |
| `build\vaultos_usb_vosp1.bin` | 27,444 | `40B7AED4EB78318FEC98C7ED14523F848ECDAF04F93AB2F5021F199B094D1D31` |
| `build\vaultos_usb_vosp1.elf` | 282,300 | `823DFD3F4BED51ADFE2E2FE46C3745F86114DF0A5F99D390240C9255BCDA98BB` |

`build/` is ignored by git (`.gitignore` line 1), so these files are not under
version control and a later build overwrites them.

### 5.2 UF2 structure and memory ranges

| | VOSP/2 | VOSP/1 |
|---|---|---|
| Blocks | 258 | 111 |
| Block integrity | 0 bad (magic numbers, numbering, total), contiguous | 0 bad, contiguous |
| Payload per block, flags, family | 256 bytes, `0x2000`, `0xa7d76373` | 256 bytes, `0x2000`, `0xa7d76373` |
| Address range (end exclusive) | `0x60060000` - `0x60070200` | `0x60060000` - `0x60066F00` |
| Payload layout | 768-byte signature header + 65,252 image bytes + 28 zero pad bytes | 768-byte signature header + 27,444 image bytes + 204 zero pad bytes |
| Image bytes inside the UF2 equal the `.bin` | yes | yes |
| ELF entry, `_image_end` | `0x60060400`, `0x600701E4` | `0x60060400`, `0x60066E34` |
| `size` (text / data / bss) | 65,228 / 24 / 54,200 | 27,420 / 24 / 34,032 |

- Ranges are inside the program region: the linker and `serial_flash.py`
  `check_uf2` both limit the program to `0x60060000` - `0x60160000`, and the
  VaultOS vault area (`vault_layout.h`) starts at `0x60210000`.
- The VOSP/2 image now ends at `0x60070200`, 512 bytes past the boundary the
  earlier plan revision stated (`0x60070000`).

### 5.3 Reproducibility and the VOSP/1 target

| Check | Result |
|---|---|
| `bao_flash.bat build vaultos_usb` | exit 0, 0 warning/error lines, "No forbidden addresses found", "BUILD SUCCESS"; all three VOSP/2 artifacts identical to the Stage 7B files |
| `bao_flash.bat build-vosp1 vaultos_usb` | exit 0, 0 warning/error lines, "No forbidden addresses found", "BUILD SUCCESS", writes only `build\vaultos_usb_vosp1.*`; all three VOSP/1 artifacts identical to the Stage 7B files |
| `bao_flash.bat build-vosp1 blink` | refused, exit 1 |
| VOSP/2 reproducibility | builds 2 and 3 of Stage 7B and the Stage 7C rebuild gave identical hashes (the first Stage 7B build was not hashed) |
| It does not flash | In `bao_flash.bat`, between `:do_build` (line 155) and `:do_flash` (line 621) there is no `serial_flash`, COM, `--icsp` or `--persistent` reference. `build`, `build-vosp1` and `verify` never reach `:do_flash` (`build-vosp1` sets `B_RETURN=end`). The two helper scripts it runs import no serial, USB or process modules. After the builds, no process had a flasher or COM name on its command line |
| Exit codes | missing toolchain: exit 1 with the original and the current script (sandbox); `build-vosp1` refusal: 1 with the current script, 0 without its explicit `exit /b 1` |

The `-Werror` cross-compile record from Stage 5 predates the Stage 7B sources and
was not re-run; the official builds use `-Wall -Wextra`.

## 6. Host regression (all run in Stage 7C)

Commands were run from the repository root. "TEMP build" means the script-less
suite was compiled into `%TEMP%` with the same strict flags.

| Suite | Command | Exit | Result |
|---|---|---|---|
| AES | `powershell -NoProfile -File tests\aes_host\build_and_run.ps1` | 0 | 8/8 and 4/4 |
| TRNG | `powershell -NoProfile -File tests\trng_host\build_and_run.ps1` | 0 | 11 PASS, "ALL PASS" |
| RRAM adapter | `powershell -NoProfile -File tests\vault_adapter_host\build_and_run.ps1` | 0 | 4/4 |
| Vault application | `powershell -NoProfile -File tests\vault_app_host\build_and_run.ps1` | 0 | 14/14 |
| CDC transport | `powershell -NoProfile -File tests\vault_cdc_host\build_and_run.ps1` | 0 | 33/33 |
| FORMAT | `powershell -NoProfile -File tests\vault_format_host\build_and_run.ps1` | 0 | 14/14 |
| Key binding | `powershell -NoProfile -File tests\vault_keys_host\build_and_run_binding.ps1` | 0 | 2/2 |
| VOSP/1 protocol | `powershell -NoProfile -File tests\vault_proto_host\build_and_run.ps1` | 0 | 15/15 |
| VOSP/2 protocol | `powershell -NoProfile -File tests\vault_proto2_host\build_and_run.ps1` | 0 | 11/11 |
| Record | `powershell -NoProfile -File tests\vault_record_host\build_and_run.ps1` | 0 | 14/14 |
| Repair, FORMAT | `powershell -NoProfile -File tests\vault_repair_host\build_and_run.ps1` | 0 | 24/24 and 24/24 (sim-erased and firmware rules) |
| Session | `powershell -NoProfile -File tests\vault_session_host\build_and_run.ps1` | 0 | 22/22 |
| Store | `powershell -NoProfile -File tests\vault_store_host\build_and_run.ps1` | 0 | 20/20 |
| Real TinyUSB CDC + FIFO | `powershell -NoProfile -File tests\vault_tinyusb_cdc_host\build_and_run.ps1` | 0 | 20/20 (scrub 1/1) and 20/20 (upstream 0/0) |
| TX path | `powershell -NoProfile -File tests\vault_txpath_host\build_and_run.ps1` | 0 | 46/46; XFAIL 5; XPASS 0 |
| HKDF (TEMP build) | `gcc -std=c11 -Wall -Wextra -Werror -O1 -g -Itests/vault_record_host/include -Isrc/bao1x/hardware_sha/include -Itests/hkdf_host tests/hkdf_host/test_hkdf_host.c tests/hkdf_host/hmac_sha256_reference.c src/bao1x/hardware_sha/hkdf.c` | 0 | 8 PASS, "ALL PASS" |
| Keys (TEMP build) | `gcc -std=c11 -Wall -Wextra -Werror -O1 -g -Itests/vault_record_host/include -Isrc/bao1x/hardware_sha/include -Iexamples/vaultos_usb -Itests/hkdf_host tests/vault_keys_host/test_vault_keys_host.c examples/vaultos_usb/vault_keys.c tests/hkdf_host/hmac_sha256_reference.c src/bao1x/hardware_sha/hkdf.c` | 0 | 7/7 |
| Provisioning tool | `python -m unittest tests/vault_provision_host/test_vaultos_provision.py` | 0 | 24 tests, OK |

**Totals:** 18 suites, all exit 0, 345 passing results, 0 failures, 0 unexpected
passes. Tests that run in two configurations are counted once per run.

**Expected failures (all in the TX-path suite; each is a recorded finding):**

| Expected failure | Finding |
|---|---|
| `R-USB2` (T5b) | Corigine staging copy keeps the plaintext after disconnect |
| `R-USB1a` (T5b) | an armed transfer reaches the next session (ungated-era wording) |
| `F1-M1` (T8, ungated mode) | cut line looks like a final line |
| `R-USB1b` (T17) | a stale armed chunk precedes the first reply of a new session |
| `F1-M1 (gated)` (T21, new) | the same under the stop-and-wait gate |

**Failed or not run:** none. In the first Stage 7B regression pass the HKDF
suite failed to build because the driver script omitted one include path; it
passed on the corrected command shown above. The 18 untracked `.exe`/`.o` files
that the suites build under `tests/` are not ignored by git; they were left in
place (no cleaning).

## 7. Stack analysis (static estimate, not measured)

Unchanged from Stage 7B apart from the coverage corrections in 3.4. VOSP/2 worst
case 3,696 bytes of the 8,192-byte main stack (the META REPAIR scan ending in an
assertion failure); VOSP/1 800 bytes; the new `tud_cdc_tx_complete_cb` 48 bytes.
No stack was measured on the device.

## 8. Documentation changes

| File | Change | SHA-256 before | SHA-256 after |
|---|---|---|---|
| `docs/VAULTOS_BATCH3C_HARDWARE_TEST_PLAN.md` | revision 4: image identity (sizes, hashes, block counts, ranges), transport line references, residual USB risks, stack and RAM figures, per-finding classification, Appendix D. Revisions 2 and 3 history and Appendices A-C preserved. CP-2 still BLOCKED | `BC883389B8C391E1F7BE8BAE9581AE1F9D1A7AD48732B54F2F603C0AEF63D65E` | `3302BA0257CF0919ED421E926F62F1A1344EA4205E49D5AF305C4ECEDD48E060` |
| `docs/VAULTOS_BATCH3C_HARDWARE_TEST_PLAN_REV3.md` (new) | byte-for-byte copy of revision 3, as revision 2 was preserved | n/a | `BC883389B8C391E1F7BE8BAE9581AE1F9D1A7AD48732B54F2F603C0AEF63D65E` |
| `docs/VAULTOS_BATCH3C_HARDWARE_TEST_PLAN_REV2.md` | not touched | `92F1926381D764D027D01E219FD798EB15E1D25208A3CC6FF04523D65F4AB4DD` | `92F1926381D764D027D01E219FD798EB15E1D25208A3CC6FF04523D65F4AB4DD` |
| `docs/VAULTOS_SOFTWARE_READINESS_REPORT.md` | rewritten for the post-7B state (R-USB3, R-USB2 split, VOSP/1 build, stack, new classification vocabulary, findings 4.1-4.15) | `6B4488949379B91433E284E30BC9ED76E4A37854F95669D77D9E31A918FFA498` | `CEB2CD7972C070D3A9A6E6E82EAB90D6DE1BE126C60C88475D830D87CF18EA47` |
| `docs/VAULTOS_BATCH3D_USB_TX_HARDENING.md` | status banner added at the top; the body is unchanged | `41385C109CACB89078EA78EE4B9D9CB2E2FA4F799F6810A2AB9232DCBB339155` | `3A7F2879CDEB21596E2159ABEED5774AC02A42AB0896D093350405FBCA43DC54` |
| `docs/VAULTOS_BATCH3D_STAGE7B_IMPLEMENTATION_REPORT.md` | corrections in section 3 above; counts, hashes of the two edited test files, and pointers to this audit | `A1991161524FE89FE0C675422271260607297829CD7CE872BF5104FB4B133E6D` | `CFF6A4681669D11DD92E52FD7CB218CF6BCB630F0DA2F5CB316243FF517D3FAB` |
| `docs/VAULTOS_BATCH3D_FINAL_SOFTWARE_AUDIT.md` (new) | this document | n/a | recorded in the Stage 7C message (a file cannot hold its own hash) |

Test files edited in this stage: `tests/vault_txpath_host/test_vault_txpath_host.c`
(`CE6767D2349C036CBDC67ABD8E3BEEB57336E1F92B3610D09D84E4BCD7EF9FF5`) and
`tests/vault_tinyusb_cdc_host/test_tinyusb_cdc_host.c`
(`60B70800C5E49400B7E1A32BB4E781FE9CC40F7ACA879CBEC5C09B6AA4083996`).

Reconciliation checks run on every document in `docs/`: no stray carriage
returns, no character-encoding damage, no completion percentages, and every
sentence that mentions a fallback image says that none is verified.

- **VOSP/1 is not described as a verified fallback anywhere.** Plan section 5.2
  now states that a signed VOSP/1 image is exactly as unverified as the VOSP/2
  image and speaks a protocol the probe cannot use. The revision 3 and revision 2
  images are also listed as not fallbacks.
- **CP-2 is still BLOCKED.** The plan's CP-2 row still says BLOCKED, and section
  5.1 (bootwait history not conclusively known) and section 5.2 (no verified
  fallback; a decision is required) are unchanged in substance. The CP-2 row now
  names the revision 4 UF2 hash and 258 blocks, and the plan header says that
  revisions 3 and 4 do not change either blocker. Its safety prerequisites are
  listed in section 10.3 and none of them was satisfied by this stage.
- **Preserved revision history:** revision 2 and revision 3 copies are intact
  and hash-verified. In the main plan, Appendices B, C and D list the changes of
  every revision.
- Distinguishing evidence kinds: the plan's section 1.1 and the readiness report
  separate software-tested, build-tested, hardware-unverified, unresolved and
  approval-required items, using the classification vocabulary of section 4.
- Plan edits, line by line, are in its Appendix D. Stale values that remain in
  the plan are inside rows marked "Superseded" and in the preserved Appendix C.

## 9. Git integrity

Read-only Git commands only: `rev-parse`, `branch --show-current`, `status`,
`diff` (including `--no-index` on temporary copies), `check-ignore`, `reflog`,
`stash list`. No `add`, `commit`, `reset`, `checkout`, `stash`, `clean`,
`restore` or `rm` was run.

| Item | Value |
|---|---|
| Branch | `main` |
| HEAD | `26003ea0e64d36519e5860c553e99b2324ab9922` (unchanged; the reflog holds only the clone entry) |
| Staged | none |
| Stash entries | 0 |
| `git status --short` entries | 32 (7 modified tracked, 25 untracked) |

```
 M .gitignore
 M bao_flash.bat
 M src/bao1x/hardware_aes/aes.c
 M src/bao1x/hardware_aes/include/hardware/aes.h
 M src/bao1x/hardware_trng/include/hardware/trng.h
 M src/bao1x/hardware_trng/trng.c
 M third_party/tinyusb/src/class/cdc/cdc_device.c
?? bao_flash.bat.backup
?? docs/VAULTOS_BATCH3A_RECOVERY.md
?? docs/VAULTOS_BATCH3C_HARDWARE_TEST_PLAN.md
?? docs/VAULTOS_BATCH3C_HARDWARE_TEST_PLAN_REV2.md
?? docs/VAULTOS_BATCH3C_HARDWARE_TEST_PLAN_REV3.md
?? docs/VAULTOS_BATCH3D_FINAL_SOFTWARE_AUDIT.md
?? docs/VAULTOS_BATCH3D_STAGE7B_IMPLEMENTATION_REPORT.md
?? docs/VAULTOS_BATCH3D_USB_TX_HARDENING.md
?? docs/VAULTOS_FORGED_METADATA_RECOVERY.md
?? docs/VAULTOS_PROVISIONING_TOOL.md
?? docs/VAULTOS_R3_NONCE_REVIEW.md
?? docs/VAULTOS_SOFTWARE_READINESS_REPORT.md
?? "ersM PAVANIDesktopVaultosdabao-sdk'"
?? examples/aes_usb/
?? examples/hmac_usb/
?? examples/rram_read_usb/
?? examples/rram_usb/
?? examples/sha_usb/
?? examples/trng_usb/
?? examples/vaultos_usb/
?? src/bao1x/hardware_sha/hkdf.c
?? src/bao1x/hardware_sha/include/hardware/hkdf.h
?? tests/
?? tools/vaultos_provision.py
?? xpack-riscv-none-elf-gcc-15.2.0-1/
```

**Modified (tracked), 7:**

| File | Origin of the modification |
|---|---|
| `.gitignore`, `src/bao1x/hardware_aes/aes.c`, `.../include/hardware/aes.h`, `src/bao1x/hardware_trng/trng.c`, `.../include/hardware/trng.h` | before Stage 7B; not touched in 7B or 7C |
| `bao_flash.bat` | modified before Stage 7B; extended in Stage 7B (`build-vosp1`, `B_OUT`, `exit /b 1`) |
| `third_party/tinyusb/src/class/cdc/cdc_device.c` | Stage 7B (opt-in scrub); the only change to a tracked third-party file |

**Untracked, created or edited by Stages 7B and 7C:** `docs/VAULTOS_BATCH3D_STAGE7B_IMPLEMENTATION_REPORT.md`,
`docs/VAULTOS_BATCH3D_FINAL_SOFTWARE_AUDIT.md`, `docs/VAULTOS_BATCH3C_HARDWARE_TEST_PLAN_REV3.md`
(new files), the other four documents listed in section 8 (edited), and inside
the untracked `examples/vaultos_usb/` and `tests/` trees the files listed in the
Stage 7B report plus the two test edits above.

**Untracked, pre-existing and not touched:** `bao_flash.bat.backup` (2026-12-12),
the stray root file `ersM PAVANIDesktopVaultosdabao-sdk'` (569 bytes,
2026-12-14; its mangled name suggests an earlier shell mishap; it was not
opened or removed), the other `docs/` files, `examples/aes_usb`, `hmac_usb`,
`rram_read_usb`, `rram_usb`, `sha_usb`, `trng_usb`, `src/bao1x/hardware_sha/hkdf.c`
and its header, `tools/vaultos_provision.py`, and `xpack-riscv-none-elf-gcc-15.2.0-1/`.

**Untouched files:** 16 of 16 Stage 7A baseline files (the Corigine driver and
header, `udc_regs.h`, `usbd.c`, `usbd.h`, `usbd_pvt.h`, `usbd_control.c`, `dcd.h`,
`cdc_device.h`, `tusb_fifo.c`, `tusb.c`, `vault_proto2.c`, `vault_session.c`,
`crt0.S`, `irq.c`, `bao1x.ld`) have the same SHA-256 prefix as in Stage 7A.
`vault_proto.c` was not edited (modification time before Stage 7B).

**Nothing was staged, committed, reset, stashed, cleaned or discarded.** No
existing modification was reverted. Backups taken before editing are in
`%TEMP%\s7b_backup` (Stage 7B) and `%TEMP%\s7c_backup` (documents, Stage 7C).

## 10. Verdict detail and blockers

### 10.1 Verdict: CONDITIONALLY COMPLETE

See section 0. The software that can be written and tested without hardware is
written and tested. What is left is a decision, an approval or an observation.

### 10.2 Blockers for real-secret use (all must be closed or accepted)

1. **No silicon validation** of any VaultOS path: USB, TinyUSB, Corigine, RRAM,
   TRNG, AES, SHA, clock, stack. This includes the stop-and-wait gate and the
   buffer zeroing, which are host-tested only.
2. **R-USB1 and the R-USB3 residual**: up to 511 bytes of earlier output can
   reach a later host program. Needs written acceptance, or driver work that
   hardware evidence supports.
3. **R-USB2, Corigine staging buffers**: transmitted plaintext and received
   secret hex stay in IFRAM until overwritten.
4. **Suspend, resume and unplug are not detected, and idle lock and unlock
   back-off are off**: a host sleep, or an unplug that keeps power, leaves an
   unlocked session unlocked.
5. **Public developer signing key and bootwait**: anyone with physical access can
   flash firmware that reads the vault area.
6. **RRAM erased state and page atomicity are uncharacterised**, and first-install
   FORMAT and PROV are refused (311) on real RRAM, so a vault cannot yet be
   provisioned on the board.
7. **TRNG quality is unverified.**

Listed in Stage 7B as blockers but separated here: F1-M1 (integrity) and DROP
(availability) do not by themselves expose a secret, so they appear in section 4
as unresolved findings rather than here. Both stay open.

### 10.3 Blockers for hardware flashing (CP-2 stays BLOCKED)

None of the following was satisfied or changed in Stage 7C. The software state does
not unblock CP-2.

1. **Bootwait history is not conclusively known** (plan 5.1). `serial_flash.py`
   in default mode can spend a one-way bootwait increment. The checklist (T1
   shows boot1 at power-on with no button pressed; a written operator statement;
   reviewer acceptance) is not done.
2. **No verified fallback image exists, and a decision is required** (plan 5.2):
   either explicit acceptance that none exists, or a fallback with a recorded
   hash and an observed hardware run. The VOSP/1 image, the revision 3 image and
   the revision 2 image have never run and are not fallbacks.
3. **CP-0**: plan revision 4 and Appendix A are not yet reviewed and approved.
4. **CP-1 and T1** (connecting the board and observing boot1) are not done and
   are not approved.
5. **CP-2 needs its own written approval**, with the hash `0E99E1E3...E145`
   recomputed and compared in the same supervised step, the port taken from a
   host query of the single `1D50:6196` device, default mode only (never
   `--persistent`, `--icsp`, `--icsp-single` or `run`), and no build during the
   hardware session.

### 10.4 Evidence gaps

- Whether a Corigine transfer event means the DMA read (IN) or write (OUT) has
  finished, and what STOP_EP does to an armed IN TRB.
- Whether the controller posts the FAILED completion at bus reset exactly as the
  driver assumes, and whether stop-and-wait performs as modelled (throughput,
  latency).
- PORTSC CCS/CSC and link-state behaviour on suspend, resume and cable removal;
  whether the Dabao keeps power when unplugged.
- Host behaviour after a port close (Windows, Linux, macOS): whether IN tokens
  continue.
- `millis()` rate; real stack depth; SRAM retention across reset.
- The first-install RRAM erased state, page-write atomicity, TRNG health.
