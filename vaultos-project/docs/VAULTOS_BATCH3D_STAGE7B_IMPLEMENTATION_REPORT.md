# VaultOS Batch 3D, Stage 7B: Consolidated Software Security Fixes

Status: software only. Nothing in this report was run on, or validated against,
the Baochip-1x / Dabao hardware. No board, COM port, bootloader, reset, flash
or physical RRAM was touched. No real secret was used. All test data is
synthetic.

**Stage 7C update.** The Stage 7C audit (`docs/VAULTOS_BATCH3D_FINAL_SOFTWARE_AUDIT.md`)
re-verified this report against the source and corrected it in place. Changes:
two tests were added (TX-path T21 and real-TinyUSB G12), so the counts in
sections 10 and 11 are now 46/46 and 20/20; F1-M1 is now confirmed under the
stop-and-wait gate; the "16 new gated tests" figure was wrong (15 new gated
tests plus 5 tests that run in both modes); the reproducibility statement is
made precise; the stale-document item is closed by plan revision 4. The
classifications below are unchanged: nothing was reclassified as fixed.

## Classification summary

| Finding | Classification |
|---|---|
| R-USB3: TinyUSB chains a further FIFO transfer after a completion (the "extra chained transfer") | FIXED IN SOFTWARE, HARDWARE VALIDATION REQUIRED |
| R-USB3 residual: one more chunk can be armed between the DTR-drop SETUP and its ACK | ACCEPTED LIMITATION — REQUIRES EXPLICIT APPROVAL (same bound as R-USB1) |
| Bus-reset re-arm (Stage 7A race C5): the FAILED completion re-armed FIFO plaintext | FIXED IN SOFTWARE, HARDWARE VALIDATION REQUIRED |
| R-USB2: TinyUSB `tx_ff_buf`, `rx_ff_buf`, `epin`, `epout` keep plaintext | FIXED AND TESTED (host) |
| R-USB2: Corigine IN staging buffer (PEI 4) keeps plaintext | UNRESOLVED |
| R-USB2: Corigine OUT staging buffer (PEI 5) keeps received plaintext | UNRESOLVED |
| R-USB1: an already-armed IN transfer (now at most 511 bytes) can reach a later host application | ACCEPTED LIMITATION — REQUIRES EXPLICIT APPROVAL |
| Suspend / resume not reported by the DCD | UNRESOLVED |
| Unplug without power loss not reported by the DCD | UNRESOLVED |
| Idle lock off by default (clock not verified) | UNRESOLVED |
| Non-success bulk completions dropped by the DCD (endpoint stays busy) | UNRESOLVED (pre-existing driver behaviour) |
| F1-M1: a cut inside the in-flight transfer can leave a fragment that looks like a final line | UNRESOLVED (re-confirmed under the stop-and-wait gate by TX-path test T21 in Stage 7C) |
| Callbacks are main-loop only, not ISR-safe | ACCEPTED LIMITATION — REQUIRES EXPLICIT APPROVAL |
| Stale integration comments in `vault_proto2.h` / `vault_proto.h` | FIXED AND TESTED (comment only, checked against the source) |
| No reproducible VOSP/1 build target | FIXED AND TESTED (built from the hook in Stages 7B and 7C with bit-identical output; refusal path run) |

Real-secret use remains BLOCKED (section 12).

## 1. Baseline and changes

| Item | Before Stage 7B | After Stage 7B |
|---|---|---|
| Branch | `main` | `main` |
| HEAD | `26003ea0e64d36519e5860c553e99b2324ab9922` | unchanged |
| `git status --porcelain` entries | 28 | 30 |
| Staged changes | none | none |

The two new status entries are ` M third_party/tinyusb/src/class/cdc/cdc_device.c`
and `?? docs/VAULTOS_BATCH3D_STAGE7B_IMPLEMENTATION_REPORT.md` (this report).
Every other change lies inside paths that were already modified (`bao_flash.bat`)
or untracked (`examples/vaultos_usb/`, `tests/`). The other pre-existing
modifications (`.gitignore`, `hardware_aes`, `hardware_trng`) were not edited.

Before any edit, the Stage 7A baseline hashes of every inspected file were
re-verified (all matched). The files to be edited were copied to
`%TEMP%\s7b_backup`, and the previous build outputs to `%TEMP%\s7b_prev_build`.
`tests/vault_app_host/test_vault_app_host.c` was edited (one test added)
without a prior copy; the change is purely additive.

Not changed: `dcd_corigine_udc.c`, `dcd_corigine_udc.h`, `udc_regs.h`, `usbd.c`,
`usbd.h`, `usbd_pvt.h`, `usbd_control.c`, `dcd.h`, `tusb_fifo.c`, `tusb.c`,
`crt0.S`, `irq.c`, `bao1x.ld`, `vault_session.c`, `vault_proto2.c` and every
storage, crypto and key module.

## 2. Files changed and reasons

| File | Change | Reason |
|---|---|---|
| `examples/vaultos_usb/vault_cdc_transport.h` | `VOSP_CDC_TX_CHUNK` (511); gate fields; `vosp_cdc_set_tx_gate`, `vosp_cdc_tx_complete`, `vosp_cdc_tx_reset` with their contract | R-USB3 stop-and-wait |
| `examples/vaultos_usb/vault_cdc_transport.c` | `fifo_empty()`, `pump_tx_gated()`; gate API. Ungated pump unchanged | R-USB3 |
| `examples/vaultos_usb/vault_app.h/.c` | `vault_app_set_tx_gate`, `vault_app_tx_complete`, `vault_app_tx_reset` wrappers | R-USB3 wiring for VOSP/2 |
| `examples/vaultos_usb/main.c` | gate on after init (both protocols); `tud_cdc_tx_complete_cb`; `tx_reset` in `tud_mount_cb` / `tud_umount_cb`; `g_vosp` moved above the callbacks | R-USB3 wiring |
| `examples/vaultos_usb/tusb_config.h` | `CFG_TUD_CDC_SCRUB 1`, `CFG_TUD_CDC_SCRUB_EPIN 1` | R-USB2 |
| `third_party/tinyusb/src/class/cdc/cdc_device.c` | opt-in scrub (default off): `_cdcd_scrub`, `CDCD_SCRUB_IF_EMPTY`, 8 call sites | R-USB2 |
| `examples/vaultos_usb/vault_proto2.h`, `vault_proto.h` | header comments corrected | Integration cleanup |
| `bao_flash.bat` | `build-vosp1 vaultos_usb` target; output name `B_OUT`; `:fail` now ends with `exit /b 1` | VOSP/1 build hook |
| `tests/vault_txpath_host/test_vault_txpath_host.c` | fake models the completion hook, ZLP rule and scrub; firmware (gated) mode by default; 15 new gated tests (T15a-T20) and 5 existing tests also run in both modes; T21 added in Stage 7C | R-USB3 / R-USB2 evidence |
| `tests/vault_cdc_host/test_vault_cdc_host.c` | 4 gate unit tests | R-USB3 |
| `tests/vault_app_host/test_vault_app_host.c` | 1 wrapper test | R-USB3 |
| `tests/vault_tinyusb_cdc_host/*` (new) | real TinyUSB CDC + FIFO + transport against a fake usbd/DCD; built twice; G12 added in Stage 7C | R-USB2 / R-USB3 evidence |
| `docs/VAULTOS_BATCH3D_STAGE7B_IMPLEMENTATION_REPORT.md` (new) | this report | |

SHA-256 of the changed and created files (except this report):

| File | SHA-256 |
|---|---|
| `examples/vaultos_usb/vault_cdc_transport.h` | `0DDDE6821827FFB1B70F7C9160AB896EE02C1E9E26D9B97454D02AF803CD0B55` |
| `examples/vaultos_usb/vault_cdc_transport.c` | `BD1832DE6A107D0CA2BE528DCB5487F2783D5C2CFA9B92E38969EE5DC16F4551` |
| `examples/vaultos_usb/vault_app.h` | `D0E68D7FEE3A046B5826A8BF4CCD4F53B57033270BD8BE5625AD7E34E8C17939` |
| `examples/vaultos_usb/vault_app.c` | `D45C2CDCEACF11BC28911A1AD279BD7986EC0F48272FED50C7EE3D88A21185C4` |
| `examples/vaultos_usb/main.c` | `BD34AA1FAD726B37B402D42906B903CE57ACA22D0956479C7DD1FEF884AA5B58` |
| `examples/vaultos_usb/tusb_config.h` | `B587A7911048440E5D547B0C56FB121A6303B541A87F9562AB7ED4FB5CF50294` |
| `examples/vaultos_usb/vault_proto2.h` | `54213E319550FD122EB48556D4A03326392AF4E64ACC2944852E84356AEFD22A` |
| `examples/vaultos_usb/vault_proto.h` | `3CB4F920CADB55851692A1245E1B7E14AEC4124D673E4562B2F20697E6016240` |
| `third_party/tinyusb/src/class/cdc/cdc_device.c` | `8E9235D613A302163586DBDC1346DB242FF7C9B60F0E7C1E29578D84D532038A` |
| `bao_flash.bat` | `AE87B92ED2040F182654431B517FFBBA1882FD05381B384BF50FD53A998A81F9` |
| `tests/vault_txpath_host/test_vault_txpath_host.c` | `CE6767D2349C036CBDC67ABD8E3BEEB57336E1F92B3610D09D84E4BCD7EF9FF5` |
| `tests/vault_cdc_host/test_vault_cdc_host.c` | `43826C91D81732523707ACE393A2A13D57ADC85AB4CEB63E3DFD56380300788A` |
| `tests/vault_app_host/test_vault_app_host.c` | `22442932011E18B98A6BE6F66AE5E4B5B215570781F37DE1393D4FA6BFA5FB1C` |
| `tests/vault_tinyusb_cdc_host/tusb_config.h` | `1553A2F89FE48A068CC2D45A9DA34FDE756E49B64133C3790FF2BA72C94453D6` |
| `tests/vault_tinyusb_cdc_host/cb_hooks.c` | `1D6842AFFEE294189B3C3B8048849915E84FD737A30E33BA0358ACE0C38124D3` |
| `tests/vault_tinyusb_cdc_host/cb_hooks.h` | `32A6640F1E9544CD298F0F856CBE06134DDD5A7EDAA50A2D66DDBA28E534E24A` |
| `tests/vault_tinyusb_cdc_host/test_tinyusb_cdc_host.c` | `60B70800C5E49400B7E1A32BB4E781FE9CC40F7ACA879CBEC5C09B6AA4083996` |
| `tests/vault_tinyusb_cdc_host/build_and_run.ps1` | `E27132A43F192407B861781B9C32ADDF8D7E91128BD379483FE6C43CBD9F71FD` |

Line endings were preserved: CRLF for `main.c`, `tusb_config.h`, `cdc_device.c`
and `bao_flash.bat`; LF for the other VaultOS sources.

## 3. R-USB3: stop-and-wait transmission

### Source facts the design relies on (re-confirmed in Stage 7B)

- `cdcd_xfer_cb` (`cdc_device.c`) runs for every completion of the CDC IN endpoint.
  It calls `tud_cdc_tx_complete_cb(itf)` first and only then
  `tud_cdc_n_write_flush()`, which chains whatever is in `tx_ff`. It ignores
  `result`, so FAILED completions (the Corigine bus-reset path) behave the same.
  Host tests U2 and U8 verify this with the real file.
- A ZLP is queued only when the FIFO is empty and the transfer length is a
  non-zero multiple of `BULK_PACKET_SIZE`. Here that is 512, because
  `CFG_TUD_MAX_SPEED` is `OPT_MODE_HIGH_SPEED` and so `TUD_OPT_HIGH_SPEED` is 1.
  Host test U7 verifies the rule.
- `tud_cdc_n_write` writes everything it can into the FIFO, then flushes once if
  the count is at least `BULK_PACKET_SIZE`. A single `tx_write` call therefore
  moves at most one endpoint buffer (512 bytes) per flush.
- `tud_cdc_tx_complete_cb` is a public weak callback; no private TinyUSB state is
  read or written.

### Design

The gate is off by default (`vosp_cdc_init` zeroes it), so existing integrations
and fakes keep the old behaviour. `main.c` turns it on for both VOSP/2 and VOSP/1.
With the gate on:

1. **Hand-over.** The transport hands bytes to the CDC only when the CDC TX FIFO
   is empty (`tx_available()` equals the sampled capacity) and `tx_inflight` is 0.
   It hands over at most `VOSP_CDC_TX_CHUNK` (511) contiguous bytes in one
   `tx_write`, calls `tx_flush` once and sets `tx_inflight`. Pending output stays
   in the transport queue, which is zeroed on every discard.
2. **Busy endpoint.** If bytes it handed over are still in the FIFO (the endpoint
   was busy at the flush), it only retries `tx_flush` and adds nothing.
3. **No ZLP.** The chunk is never a multiple of 64; 64·k becomes 64·k−1. So no
   transfer is ever a multiple of the bulk packet size and TinyUSB never queues
   a ZLP.
4. **Completion.** `tud_cdc_tx_complete_cb` → `vosp_cdc_tx_complete()` reopens the
   gate only if the FIFO is empty at that point. Otherwise TinyUSB chains those
   bytes and the gate waits for that transfer.
5. **Reset points.** `tud_mount_cb` and `tud_umount_cb` → `vosp_cdc_tx_reset()`.
   After a (re)configuration, `usbd.c configuration_reset` has cleared the
   endpoint state and `cdcd_reset` the FIFOs, so no transfer of ours is
   outstanding. This also covers a reconfiguration with no completion event
   (SET_CONFIG switch → `dcd_edpt_close_all`): without the reset the gate would
   stay shut (T20, G7).
6. **No reset on DTR drop or disconnect, deliberately.** A transfer armed before
   the drop is not cancelled (R-USB1). Opening the gate early would let the next
   session queue bytes behind it. The gate state is a level ("a transfer may be
   outstanding"), not a counter, so a late completion of the old transfer cannot
   be misattributed: it only says the endpoint is idle, which is true.
7. **Bus reset.** The FAILED completion reaches the hook with an empty FIFO,
   which opens the gate. Nothing is re-armed, because the FIFO is empty. The
   remount resets the gate again.

**ERR 308 behaviour is preserved.** `vosp_cdc_discard_tx_report` is unchanged.
Output that previously waited in the FIFO now waits in the transport queue, so
"lost" is detected from the queue. Order is unchanged: surviving (in-flight)
bytes, then the notice, then the triggering reply (T16a–T16e, and T1/T2/T10 in
both modes).

**VOSP/1 compatibility.** G1 shows the gated byte stream is byte-for-byte
identical to the ungated stream for the same input, through the real TinyUSB CDC.

**Throughput.** At most one ≤511-byte transfer per completion and main-loop
pass. This is not measured on hardware.

### Evidence (host only)

- **Real TinyUSB CDC (`vault_tinyusb_cdc_host`, G1–G12).**
  - Same byte stream as ungated.
  - No FIFO byte ever behind an armed transfer (checked every step); the
    ungated model check shows the opposite.
  - No ZLP and no multiple-of-64 transfer.
  - Correct handling of: slow host and queue wrap; disconnect in flight;
    completion before the DTR ACK (nothing chained); bus reset and remount;
    reconfiguration; endpoint busy at the flush; FAILED completion; repeated
    disconnects; unmount (SET_CONFIG 0) then remount (G12, Stage 7C).
- **TX-path harness (VOSP/2 firmware wiring).**
  - The former **R-USB3 XFAIL is now a passing CHECK** in T17 (T6g) and T18b:
    after a completion processed before the DTR-drop ACK, only the in-flight
    chunk reaches the closing session.
  - T15a–T15d: multiple queued responses, no automatic chain, ZLP, short writes.
  - T16a–T16e: ERR 308 ordering and FIFO occupancy.
  - T18a/T18c: latch, rapid DTR changes, repeated disconnects.
  - T19: bus reset and remount. T20: FAILED completion and reconfiguration.
  - T21 (Stage 7C): the first 511-byte chunk ends inside the final line of a
    GET reply, LOCK discards the rest, and the host sees `OK GET l` followed by
    the ERR 308 notice. The in-flight plaintext is not recalled. This is
    F1-M1 under the gate, recorded as an expected failure.
- **CDC unit suite (7B tests).** API and NULL handling; one hand-over at a time;
  chunk rule for 12 sizes; queue wrap; DTR drop does not reopen the gate; gate
  off is unchanged.

### Residual: the SETUP→ACK window (G5)

`line_state` changes only at the ACK stage of SET_CONTROL_LINE_STATE. If the
in-flight chunk completes and a main-loop pass runs before that ACK is processed,
the transport (still connected) can arm ONE more chunk. G5 bounds this: at most
one extra chunk of ≤511 bytes, the FIFO empty, and the queue cleared at the next
poll.

The device cannot see the DTR-drop SETUP before the ACK through any public API
(`tud_event_hook_cb` carries only event IDs). So this residual is not removable
in software. It has the same form and bound as R-USB1: one armed chunk at the
time of the disconnect.

## 4. R-USB2: plaintext-buffer zeroization

### Copy audit

| Path | Copy | Buffer | Owner | Stage 7B action |
|---|---|---|---|---|
| TX | queue | `vosp_cdc_t.tx[2048]` | VaultOS | already zeroed as sent / on discard (unchanged) |
| TX | → FIFO | `tx_ff_buf[512]` | TinyUSB | **zeroed whenever the FIFO is emptied**: after the flush's read, `tud_cdc_n_write_clear`, `cdcd_reset` |
| TX | → endpoint buffer | `epin[512]` | TinyUSB | **zeroed right after `usbd_edpt_xfer` returns** (`CFG_TUD_CDC_SCRUB_EPIN`) |
| TX | → staging | Corigine app buffer, PEI 4 (`udc_dma_region`, IFRAM) | DCD / controller DMA | **unchanged**, blocker below |
| RX | wire → staging | Corigine app buffer, PEI 5 | controller DMA / DCD | **unchanged**, blocker below |
| RX | → endpoint buffer | `epout[512]` | TinyUSB | **zeroed after its bytes are in `rx_ff`**, before `_prep_out_transaction` re-arms it |
| RX | → FIFO | `rx_ff_buf[512]` | TinyUSB | **zeroed whenever the FIFO becomes empty** after a read, on `tud_cdc_n_read_flush`, on `cdcd_reset` |
| RX | → byte | `b` in `vosp_cdc_poll` | VaultOS | zeroed (unchanged) |
| RX | → line | VOSP/2 `line[128]`, `resp[512]` | VaultOS | zeroed per line (unchanged) |
| EP0 | control data | Corigine EP0 buffer, TinyUSB control buffer | | no plaintext (descriptors, line coding); unchanged |
| — | TRB / event rings, EPCX | Corigine | | addresses, lengths, SETUP bytes only; unchanged |

### Safety reasoning

- **FIFO storage.** An empty FIFO has no readable slot, and the scrub never
  touches `tu_fifo_t` (indices, depth, overwritable flag). Zeroing the storage
  therefore cannot change any byte a reader can see. `tusb_fifo.c` is not
  modified and no generic FIFO behaviour changes. All writers of these FIFOs run
  in `tud_task`: CDC has `xfer_isr = NULL` in `usbd.c`, and this port is polled.
  Unread bytes are never zeroed (U2, U4). Clearing indices alone still does not
  erase memory; the scrub is a separate write.
- **`epin`.** The Corigine `dcd_edpt_xfer` copies IN data into its staging buffer
  with `memcpy` before it returns. Nothing reads `epin` after that. On the
  failure path the DCD returns `false` before using it. This holds only for a
  DCD that copies synchronously, hence the separate `CFG_TUD_CDC_SCRUB_EPIN`
  switch, documented in `tusb_config.h` and `cdc_device.c`.
- **`epout`.** The OUT transfer has completed (the Corigine driver copied its
  staging buffer into `epout` before reporting the event) and `epout` is not
  re-armed until `_prep_out_transaction`. Its bytes are already in `rx_ff`.
- **Defaults.** Both switches default to 0, so upstream behaviour is unchanged
  unless a port opts in. The test suite is built with 0/0 and asserts the
  upstream retention behaviour.
- **ELF check.** In the VOSP/2 and VOSP/1 ELFs, `_cdcd_scrub` is a real byte-store
  loop (volatile writes kept) called from `cdcd_reset` (×2), `cdcd_xfer_cb`,
  `tud_cdc_n_read`, `tud_cdc_n_read_flush`, `tud_cdc_n_write_clear` and
  `tud_cdc_n_write_flush` (×2).

**Effect with the gate.** The FIFO is emptied by every hand-over, so `tx_ff_buf`
is zeroed after every transfer is armed. Output that has not been sent waits
only in the VaultOS queue, which is zeroed on every discard.

### Tests per modified buffer (real `cdc_device.c` + `tusb_fifo.c`)

| Test | What it checks |
|---|---|
| U1 | `tx_ff_buf` and `epin` zero after a flush |
| U2 | unread TX bytes kept; zeroed once chained and empty |
| U3 | `write_clear`; the FIFO still works afterwards |
| U4 | `epout` after completion; `rx_ff_buf` after full consumption via `read` and `read_char`; unread RX bytes kept |
| U5 | `read_flush` and `cdcd_reset` |
| G3, G6, G10 | buffers zero after disconnect and bus reset; a received synthetic secret is not retained in `rx_ff_buf` or `epout` |
| U6 | FIFO regression: random-size wrap-around integrity in both directions |
| U7 | ZLP rule unchanged |
| upstream build (0/0) | all of the above with the retention expectations |

### Blockers (not changed)

- **Corigine IN staging buffer (PEI 4).** No source or document proves that the
  controller has finished its DMA read when the transfer event is posted.
  Zeroing it while a TRB may still be fetched could send zeros. The armed chunk
  also persists until it is sent (R-USB1). Requires hardware evidence.
- **Corigine OUT staging buffer (PEI 5).** The driver already copies out at the
  event, so it relies on DMA-write completion. Zeroing after the copy would add
  only the assumption that no later DMA write happens without an armed TRB.
  The driver also cannot be compiled and run on the host as it stands: it uses
  fixed MMIO addresses (`UDC_BASE` 0x50202000, unguarded `REG32`), includes
  `bao/platform.h` and the IRQ driver, and the host build has no device shim for
  it. The required per-buffer test therefore could not be written in this
  stage, and the DMA-write completion semantics are unobserved. Received
  bytes (up to 512, including UNLOCK/PROV arguments) stay in this IFRAM buffer
  until the next OUT transfer overwrites them. The change is deferred to a stage
  that can validate it on hardware or with a DCD test shim.

## 5. R-USB1: armed endpoint transfer (accepted limitation, not fixed)

- **Exposure.** After a host closes the port (DTR drop, no bus reset), the one
  IN transfer already armed on the Corigine endpoint stays armed. It holds at
  most 511 bytes with the gate; before Stage 7B it was 512, plus a further
  512-byte chained transfer. If the closing host stops issuing IN tokens, the
  next program that opens the CDC port on the same host receives those bytes
  first (T17 outcome B, G3; XFAIL R-USB1a/R-USB1b). The bytes can be output of
  an UNLOCKED session, for example a `GET` reply. The same bytes remain in the
  Corigine staging buffer (R-USB2).
- **Threat model.** Another process, or the next user, on the same host computer
  opening the serial port after the legitimate client closed it. A physical
  attacker with debug or RAM access reading IFRAM.
- **Existing mitigations.**
  - The session locks on every link drop (R3-1 latch, consumed exactly once).
  - The TX FIFO is cleared at the DTR callback (R3-1b) and is now empty anyway
    (gate).
  - The transport queue is zeroed on discard.
  - ERR 308 marks discards caused by locking.
  - The gate keeps all not-yet-armed output in the zeroable queue and bounds
    the stale data to one chunk.
- **Why no safe software-only cancellation exists** (Stage 7A, re-confirmed):
  - TinyUSB has no public abort; `usbd_edpt_close` is private.
  - `dcd_edpt_close` issues STOP_EP and wipes the EPCX, but it does not notify
    TinyUSB, and the endpoint can only reopen through SET_CONFIG.
  - STOPPED and error completions on bulk endpoints are dropped by
    `dcd_int_handler`, so the endpoint would stay busy forever.
  - The controller command set (`udc_regs.h` 186-195) has no SET_TR_DEQUEUE.
  - The driver documents close/open churn as a controller-wedge trigger.
  - `dcd_corigine_reinit()` is documented as manual recovery that busy-waits,
    holds SE0 for 200 ms and forces re-enumeration.
- **Not implemented, as instructed:** endpoint abort, STOP_EP cancellation,
  close/open churn, and reinit on DTR drop.
- **Hardware investigation that would be required:**
  1. Whether data of an armed IN TRB is still sent after STOP_EP.
  2. Whether STOP_EP posts a STOPPED event, and with what timing.
  3. How an endpoint can be restarted at a new dequeue pointer without SET_TR_DQ.
  4. Whether repeated stop/restart wedges the controller.
  5. When the IN staging buffer may be reused.
  6. Real host behaviour (Windows, Linux, macOS) after a port close: whether IN
     tokens continue.
- **Status.** This limitation blocks real-secret use until it is either
  explicitly accepted or removed by validated driver work.

## 6. Suspend, resume and unplug

The controller status semantics were re-checked, and the SDK was searched for
port-link-state documentation: `src`, `docs`, `tools`, `examples` and the
Corigine port directory.

- `udc_regs.h` defines only `UDC_PORTSC_PLS_MASK` / `_SHIFT`; no PLS value is
  defined.
- No authoritative document in the SDK gives the encodings.
- `udc_handle_port_status` acts only on reset-done and cable-connect.
- The DCD never generates `DCD_EVENT_SUSPEND`, `DCD_EVENT_RESUME` or
  `DCD_EVENT_UNPLUGGED`.

**Decision.** No DCD change, and no PLS encoding was invented.

**Consequences (unchanged, blocking).**
- `tud_suspended()` is always false and the suspend/resume callbacks never run.
- A host sleep leaves an UNLOCKED session UNLOCKED.
- On a board powered by anything other than the USB cable (which may or may
  not apply to the Dabao; not established), a cable pull produces no event, so
  the session stays UNLOCKED until replug (bus reset) or reboot.
- The idle lock needs `VAULTOS_TIME_RELIABLE=1`. It stays at its default of 0,
  because `millis()` timing has not been independently verified.

## 7. Threading and disconnect

The polling architecture is unchanged. The main loop runs
`dcd_corigine_poll_pending_events(0)`, then `tud_task()`, then
`vault_app_poll()` / `vosp_cdc_poll()`.

- **New callback.** `tud_cdc_tx_complete_cb` runs inside `cdcd_xfer_cb`, inside
  `tud_task`, in main-loop context, like `tud_cdc_line_state_cb`,
  `tud_mount_cb` and `tud_umount_cb`.
- **No interrupts.** CPU interrupts stay disabled (`crt0.S`, `irq.c` and
  `bao1x.ld` are unchanged; `irq_init` / `timer0_start_*` are not called).
  DCD delivery was not moved to interrupts.
- **No ISR-safety claim.** No ISR-safety is claimed for any VaultOS function.
  Interrupt-driven delivery would need a new audit (Stage 7A section 7).
- **Disconnect behaviour preserved.** The latch is consumed exactly once,
  rapid drop/rise locks into a fresh session, and repeated drops coalesce.
- **Tests:**
  - TX path: T14a–T14d (ungated mode), T18a–T18c (gate).
  - CDC suite: 4C tests.
  - App suite: R3-1 tests.
  - Real CDC: G11 (repeated disconnects and DTR toggles).

## 8. VOSP/1 build integration

`bao_flash.bat build-vosp1 vaultos_usb` produces
`build\vaultos_usb_vosp1.elf/.bin/.uf2`.

- **Same build as default.** It uses the same toolchain detection, `ARCH`,
  `CFLAGS`, include list, objects, link script and signing step as
  `bao_flash.bat build vaultos_usb`, plus `-DVAULTOS_PROTOCOL_VOSP1`. Only
  `main.c` uses that define.
- **Separate artifacts.** The default VOSP/2 artifacts are not overwritten;
  verified by hash after the VOSP/1 build. The shared intermediate `.o` files
  are rebuilt by every build.
- **Build only.** `B_RETURN=end` means the target never reaches `:do_flash`.
  The helper scripts (`tools\audit_addresses.py`, `tools\sign_and_uf2.py`)
  import only `os`/`re`/`sys` and `sys`/`struct`/`base64`/`hashlib`/`binascii`/`pure25519`
  respectively (no serial, USB or subprocess).
- **Guards.**
  - Any example other than `vaultos_usb` is refused with exit code 1 (run).
  - The MMU sandbox is refused.
  - `B_VOSP1` is cleared at start, so an environment variable cannot change a
    default build.
- **Failure reporting.** `:fail` now ends with `exit /b 1`, so every path
  that reaches it returns a non-zero exit code. Stage 7C correction: the Stage
  7B text claimed the old script returned 0 on every failure, which was not
  tested and is wrong in general. Tested in a sandbox with no toolchain: the
  original script and the current script both exit 1 when the toolchain is
  missing, because the failing step leaves a non-zero errorlevel. The explicit
  exit matters for paths that reach `:fail` with a clean errorlevel, such as the
  new `build-vosp1` refusal for another example: it exits 1 with the change and
  0 without it. Usage messages still return 0.
- **Signing.** Signing uses the same developer key as every other build; no
  key was changed. This is not production signing.
- **Gap.** `bao_flash.sh` (non-Windows) was not changed and has no VOSP/1 target.

## 9. Stack analysis (static estimate, not measured)

**Method.**
- 38 translation units (the SDK drivers the image uses, TinyUSB, the Corigine
  DCD and all `examples/vaultos_usb` sources) were recompiled
  with the build's exact flags plus `-fstack-usage -fcallgraph-info=su`, into
  `%TEMP%`.
- The worst path was computed over the GCC call graph.
- Weak TinyUSB callbacks were bound to the strong `main.c` definitions, as the
  linker does.
- Indirect calls were resolved with an explicit target map taken from the
  source wiring:
  - transport ops → `main.c` `cdc_*`;
  - protocol hook → `vosp2_cdc_feed` / `vosp2_cdc_reset`;
  - `on_disconnect` → `app_on_disconnect`;
  - session clear → `app_on_clear`;
  - backend → RRAM adapter;
  - usbd class dispatch → `cdcd_*`.
- No reachable indirect site was left unmapped. No dynamically sized frame
  (`alloca`/VLA) is reachable.

**Budget.** Main stack `_stack_size` = 0x2000 = 8,192 bytes (`bao1x.ld`). The
trap stack is separate (0x800) and unused, since interrupts are disabled.

| Root | VOSP/2 worst | VOSP/1 worst |
|---|---|---|
| `main` (whole program) | 3,696 B | 800 B |
| `vault_app_poll` / `vosp_cdc_poll` | 3,664 B / 3,648 B | 720 B |
| `tud_task_ext` (all TinyUSB callbacks) | 800 B | 768 B |
| `tud_cdc_line_state_cb` | 640 B | 608 B |
| `tud_umount_cb` / `tud_mount_cb` | 624 B | 624 B |
| `tud_cdc_tx_complete_cb` (new) | 48 B | 48 B |
| `vsess_tick` | 1,824 B | — |
| `dcd_int_handler` | 352 B | 352 B |

**Worst VOSP/2 chain (3,696 B):** `main(32)` › `vault_app_poll(16)` ›
`vosp_cdc_poll(48)` › `vosp2_cdc_feed(0)` › `vosp2_feed(112)` › `dispatch(208)` ›
`vsess_repair_secret(816)` › `bind_scan(896)` › `vm_scan(176)` ›
`scan_meta(912)` › `vl_read(16)` › `vault_rram_adapter_read(16)` ›
`rram_read(16)` › `sevs_assert_fail(320)` › `uart_write(64)` ›
`uart_tx_wait_idle(32)` › `millis(16)`. This is the META REPAIR scan ending in
an assertion-failure path.

The estimated margin is 4,496 B (55% of the main stack).

**Largest frames reachable from `main` (VOSP/2):**

| Frame | Function |
|---|---|
| 912 B | `scan_meta` |
| 896 B | `bind_scan` |
| 816 B | `vsess_repair_secret` |
| 624 B | `vr_apply` |
| 560 B | `finish_line` (VOSP/1 parser) |
| 432 B | `vm_meta_write` |
| 400 B | `hkdf_sha256_expand` |
| 352 B | `vsess_prov_secret` |
| 320 B | `compute_tag`, `sevs_assert_fail` |
| 304 B | `hkdf_sha256_extract`, `hmac_sha256` |

**Confidence limits.**
- Frame sizes are GCC's per-function static figures at `-Os`.
- Indirect calls are resolved by hand. TinyUSB class dispatch is mapped
  per file, which over-approximates: for example, `configuration_reset` is
  allowed to reach every `cdcd_*` callback.
- `__lshrdi3` and `__udivdi3` (libgcc) have no frame information and are
  counted as 0. Stage 7C checked this: within their symbol address ranges
  neither touches `sp` or makes a call, so both are leaf routines with no stack
  frame.
- Coverage (Stage 7C): thirteen SDK objects that the script links (`adc`, `alu`,
  `bio`, `bio_dma`, `ecdsa`, `ed25519`, `i2c`, `pke`, `pke_ecc`, `pwm`, `qspi`,
  `spi`, `w25q`) were not recompiled for the analysis. `--gc-sections` removes
  their functions from both final ELFs (checked by symbol). Of the 473 (VOSP/2)
  and 251 (VOSP/1) function symbols in the final ELFs, 463 and 244 have a
  frame record; the rest are assembly entry stubs and compiler-split clones
  (`.isra`, `.constprop`) of functions that do have one.
- The `sevs_assert_fail` self-cycle is counted once.
- No stack painting or measurement was done on hardware.

## 10. Host regression results

All suites were built with `gcc -std=c11 -Wall -Wextra -Werror`, host only.
"7B" marks what Stage 7B added.

| Suite | Result |
|---|---|
| TX path (`vault_txpath_host`) | 46/46; XFAIL 5 (R-USB1a, R-USB1b, R-USB2 Corigine staging copy, F1-M1 ungated, F1-M1 gated), XPASS 0. Was 25/25 with XFAIL 5 before Stage 7B (R-USB3 now passes; F1-M1 under the gate added in Stage 7C) |
| Real TinyUSB CDC (`vault_tinyusb_cdc_host`, new) | 20/20 with scrub 1/1, and 20/20 with upstream 0/0 |
| CDC transport (`vault_cdc_host`) | 33/33 (29 + 4 for 7B) |
| Vault application (`vault_app_host`) | 14/14 (13 + 1 for 7B) |
| Session | 22/22 |
| VOSP/1 protocol | 15/15 |
| VOSP/2 protocol | 11/11 |
| Repair / FORMAT | 24/24 + 24/24 (firmware rules, sim-erased) / 14/14 |
| Store / record | 20/20 / 14/14 |
| RRAM adapter | 4/4 |
| Key binding / keys / HKDF | 2/2 / 7/7 / 8/8 |
| AES / TRNG | 8/8 + 4/4 / 11/11 |
| Python provisioning | 24 tests, OK |

`keys` and `HKDF` have no runner script. They were built into `%TEMP%` with
the same flags and the host `bao/platform.h` shim include. In the first
regression pass, HKDF failed to build because that include was missing from
the driver script, not because of a code fault; it passed on the corrected
build.

Five existing TX-path test expectations were changed, each for a stated
reason:
- T1, T2, T10: prefill sizes now depend on the mode (`PRE_EP` / `PRE_FF` /
  `PRE_RING`).
- T14a: the fake now models TinyUSB's ZLP rule (verified by U7), so the
  endpoint may legitimately be busy with a zero-length packet.
- T5b: the R-USB2 XFAIL was split into a CHECK for the FIFO (now zero) and an
  XFAIL for the Corigine staging copy.

The T6 ungated KNOWN lines were removed. Its R-USB3 expectation is asserted in
the firmware configuration (T17), and its R-USB1b XFAIL moved to T17.

No test failed in the final run. No test was skipped or could not be run.

## 11. Firmware build results

Both builds used the toolchain `xpack-riscv-none-elf-gcc-15.2.0-1` and were
build-only (no flash command exists on these paths). Both had 0 warnings.

| Build | Command | Text / data / bss | UF2 | SHA-256 (UF2) |
|---|---|---|---|---|
| VOSP/2 (default) | `bao_flash.bat build vaultos_usb` | 65,228 / 24 / 54,200 | 132,096 B, 258 blocks, 0x60060000–0x60070200, family 0xa7d76373 | `0E99E1E353899A9FCC7CA305FD8CA454038E63BCF503E682425180DDA4EBE145` |
| VOSP/1 | `bao_flash.bat build-vosp1 vaultos_usb` | 27,420 / 24 / 34,032 | 56,832 B, 111 blocks, 0x60060000–0x60066F00, family 0xa7d76373 | `5B375A0C5ED78BD0803AE1489EDF972FB70A2EA37CCCF177572EB63C41F5B702` |

Other artifact hashes (SHA-256):

| Artifact | SHA-256 |
|---|---|
| `vaultos_usb.bin` (65,252 B) | `BE9FF14AF4651FA0D4958D8CB52A14EAC89699A41529B155A2B7FA3AB882DDD3` |
| `vaultos_usb.elf` (591,024 B) | `D729DDE982C02EA4E90D30F3B1DF5B381F4994FB2D3B08D5635D8DD12B636BF8` |
| `vaultos_usb_vosp1.bin` (27,444 B) | `40B7AED4EB78318FEC98C7ED14523F848ECDAF04F93AB2F5021F199B094D1D31` |
| `vaultos_usb_vosp1.elf` (282,300 B) | `823DFD3F4BED51ADFE2E2FE46C3745F86114DF0A5F99D390240C9255BCDA98BB` |

- **Reproducible.** The first VOSP/2 build in Stage 7B was overwritten before it
  was hashed. The second and third builds gave an identical UF2 hash, and in
  Stage 7C both images were rebuilt again: all six artifacts (UF2, BIN and ELF
  of both variants) were bit-identical to the Stage 7B files.
- **UF2 structure.** Every block has valid magic numbers, sequential numbering
  and the correct total.
- **ELF call edges (both images):**
  - the strong `tud_cdc_tx_complete_cb` calls `vault_app_tx_complete` /
    `vosp_cdc_tx_complete`;
  - `tud_mount_cb` and `tud_umount_cb` call `tx_reset`;
  - `main` calls `set_tx_gate`;
  - `cdcd_xfer_cb` calls `tud_cdc_tx_complete_cb` and `_cdcd_scrub`.
- **Stale plan values (closed in Stage 7C).** The VOSP/2 image grew from 256 to
  258 blocks and now ends at 0x60070200 instead of 0x60070000. Batch 3C plan
  revision 4 records the new values; revision 3 is preserved in
  `docs/VAULTOS_BATCH3C_HARDWARE_TEST_PLAN_REV3.md`. The Stage 6 documents were
  reconciled in Stage 7C.
- **Not done.** No silicon validation, no flashing.

## 12. Remaining real-secret blockers

1. **R-USB1.** A stale armed chunk of ≤511 bytes can reach the next host
   application. No safe cancellation exists. This needs explicit acceptance or
   validated driver work.
2. **R-USB3 residual (SETUP→ACK window).** One more chunk can be armed after
   the host's DTR drop. Explicit acceptance is needed.
3. **R-USB2, Corigine staging buffers.** PEI 4 keeps transmitted plaintext and
   PEI 5 keeps received plaintext, including UNLOCK/PROV arguments, in IFRAM.
4. **Suspend and unplug.** No suspend, resume or unplug detection. Host sleep
   and, if applicable, self-powered unplug leave the vault UNLOCKED.
5. **Idle lock.** Off, because the clock is not verified.
6. **F1-M1.** A cut inside an in-flight transfer can leave a fragment that
   looks like a final line. It still applies with the gate whenever the cut
   falls inside a final line; test T21 (Stage 7C) shows it.
7. **Non-success completions.** Non-success bulk completions are dropped by the
   DCD; TX wedges until a bus reset.
8. **No hardware validation.** Nothing has been validated on hardware: USB
   behaviour, the RRAM erased state and adapter, TRNG, AES, timing and stack
   (section 13).
9. **Stale documents (closed in Stage 7C).** The Batch 3C test plan, the
   readiness report and the Batch 3D TX hardening document predated Stage 7B.
   The plan (revision 4) and the readiness report were rewritten for the Stage
   7B state, and the TX hardening document carries a status banner.

**Real-secret use remains BLOCKED.**

## 13. Hardware validation still required

- **Stop-and-wait and ERR 308.** Normal traffic, multi-chunk replies, host
  stall and resume, DTR drop in flight (host keeps reading / host stops),
  rapid DTR toggles, bus reset and re-enumeration, SET_CONFIG change, and ERR
  308 order. Also measure throughput and latency.
- **Corigine DMA semantics.** Whether an IN transfer event means the DMA read
  has finished, and whether an OUT event means the DMA write has finished.
  These must be known before any staging-buffer scrub.
- **STOP_EP behaviour on an armed IN TRB.** Data, events, restart, wedge risk
  (R-USB1).
- **Host behaviour after a port close.** Windows, Linux and macOS: whether IN
  tokens continue.
- **PORTSC semantics.** CCS/CSC on cable removal; PLS values and PLC events on
  suspend and resume; whether the Dabao is bus-powered.
- **`millis()` rate.** Needed before enabling `VAULTOS_TIME_RELIABLE`.
- **Stack.** Stack painting under the worst static paths (META REPAIR,
  FORMAT, assertion path).
- **Batch 3C plan.** Every open item of the Batch 3C hardware test plan, after
  its expected image values are refreshed.
