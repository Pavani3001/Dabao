# VaultOS Hardware Validation Report

Date: 2026-12-15

Repository: `dabao-sdk`, branch `main`, HEAD
`26003ea0e64d36519e5860c553e99b2324ab9922`. All work remains uncommitted.

## Verdict

**BLOCKED for full hardware validation.**

The approved VaultOS VOSP/2 firmware is installed and enumerates. Physical USB
protocol tests and target cryptographic tests pass. Physical RRAM read evidence
shows the VaultOS allocation is not uniformly `0xFF`, but the scan stream lost
its initial bytes and no write, persistence, atomicity, interruption or recovery
test was authorized. Real-secret use remains blocked.

No real secret was used. No security-area address at or above `0x603DA000` was
accessed. No ICSP or persistent-mode flash was used. Every flash was default
mode, preserved boot0/boot1 hashes, observed bootwait enabled, and spent no
bootwait counter increment.

## Firmware currently running

| Item | Evidence |
|---|---|
| Image | `build\vaultos_usb.uf2` |
| Size | 132,096 bytes, 258 UF2 blocks |
| SHA-256 | `0E99E1E353899A9FCC7CA305FD8CA454038E63BCF503E682425180DDA4EBE145` |
| Flash result | 258/258 blocks; boot chain unchanged; bootwait enabled and untouched; verification reset returned to boot1; application booted |
| Current USB identity | VID:PID `1209:0001`, serial `DABAO0001`, product `Dabao USB Serial`, interface `Dabao CDC`, COM5, Status OK |
| Limit | The application image was not read back. Identity is bound to the intended image by the same-step host hash, boot1 write acknowledgements, unchanged boot chain and immediate expected enumeration, not by a device-side application hash |

Final restore evidence:
`C:\Users\M PAVANI\vaultos_final_restore_flash_2026-12-15.txt`, SHA-256
`BC88ACDC6308418BC26E6AB3607520BA5A7D04D60BD7FBD39B75956A526DD009`.

## Bootloader and bootwait

- A real USB power cycle without a button booted the previous application. This
  suggested bootwait might be disabled, but Windows Modern Standby had also
  disturbed earlier observations.
- PROG+RESET entered boot1: VID:PID `1D50:6196`, serial `KGZS9Q`, COM4.
- The first approved VaultOS flash read bootwait as **enabled**. It was already
  on; no counter step was used.
- Subsequent RESET-only operations repeatedly returned to boot1. This is direct
  physical evidence that bootwait is enabled.
- Boot1 also exposes a raw USB mass-storage function. It was never opened,
  initialized or formatted.

## Physical USB communication

Environment: Dabao board, one USB cable, Windows laptop, no UART adapter.

| Test | Physical result |
|---|---|
| Application enumeration | PASS: `1209:0001`, `DABAO0001`, COM5, correct product/interface |
| First STATUS | PASS: exact 171 bytes; `RECOVERY_REQUIRED`, `UNFORMATTED`, `backoff=0`, `hardware=unverified`, `real_secrets=blocked`; 200 ms silence |
| HELP | PASS: exact 466 bytes |
| Unknown command | PASS: exact `ERR 105` |
| Bad argument count | PASS: exact `ERR 106` |
| Empty line | PASS: exact `ERR 100` |
| Too many tokens | PASS: exact `ERR 103` |
| TAB and `0xFF` | PASS: exact `ERR 102` |
| 113-byte token | PASS: exact `ERR 104` |
| Lowercase `status` | PASS: exact STATUS response |
| 128-byte line | PASS: exact `ERR 104` |
| 129-byte line | PASS: exact `ERR 101` |
| 4096-byte line | PASS: exactly one `ERR 101` |
| LOCK | PASS: exact `OK LOCK` |
| STATUS after LOCK | PASS: still `RECOVERY_REQUIRED`, `UNFORMATTED` |
| DTR disconnect/reconnect | PASS: partial `STAT` produced no response, was discarded on close, application remained enumerated, reopened STATUS exact |

No UART startup banner or DTR console line was observed. The approved USB-only
identity substitute was exact descriptors plus the exact first VOSP/2 STATUS.

Key evidence:

- `vaultos_3c_CP3_STATUS_2026-12-15.txt`, SHA-256
  `EE3406F720967DCAC04EDCBC245FD9921DE0A14566AC6A25CE11D865906B4391`
- `vaultos_3c_CP3_PROTOCOL_2026-12-15.txt`, SHA-256
  `252EC9A591724F40DF991212EF49519942657D1DD23EAA6626EE8D1BA7E4615A`
- `vaultos_3c_T8_T9_2026-12-15.txt`, SHA-256
  `5ECAC44CC8DDBD2734090ADF8DEBAC65C1398E38B2DE1CE0BEB096A74E55EEB1`

## Physical RRAM evidence

A dedicated read-only scanner was built and flashed:

- UF2 SHA-256
  `E72EB43021B598E95F38955DE4590FD28E20AA5C954E67907D00C7CF2CCB6913`
- Compile-time scan range `[0x60210000, 0x60310000)`
- 1,048,576 bytes, 256 chunks of 4 KiB
- End is below the SDK's `RRAM_USER_TOP` / security-area floor
- Source and ELF active path contain one `rram_read` call, no write/erase call,
  and no CDC receive path
- No raw RRAM bytes were output

The first output bytes were lost during the Windows CDC-open transition, so the
run is **STOP / partial evidence**, not a full PASS. The complete count lines
were captured and are internally consistent:

| Class | Count | Fraction |
|---|---:|---:|
| `0x00` | 1,000,754 | 95.4393% |
| Other nonzero/non-`0xFF` | 47,289 | 4.5098% |
| `0xFF` | 533 | 0.0508% |
| Total | 1,048,576 | 100% |

All 256 chunks contained at least one non-`0xFF` byte. First non-`0xFF` address:
`0x60210000`. The output reported `RESULT=NON_FF`.

This proves the area is not uniformly `0xFF`. It does not distinguish the
physical erased representation from stale data, ECC effects or previous
content. It does not justify FORMAT or provisioning.

Evidence:
`C:\Users\M PAVANI\vaultos_RRAM_readonly_scan_2026-12-15.txt`, SHA-256
`6BF7F8506540B4521B955E03C5A2638111F19FF762F33C59F9C9AE92325A2D7B`.

### RRAM tests not run

- No write or erase
- No FORMAT or PROV
- No record persistence test
- No reboot persistence test
- No page-atomicity or interrupted-write test
- No corruption injection or physical recovery test
- No metadata write/repair test

These remain blocked pending a separately reviewed write procedure and a
policy decision for the observed non-`0xFF` initial state.

## Physical cryptographic validation

### Low-level target tests

| Test | Result | Evidence |
|---|---|---|
| HMAC-SHA256 RFC 4231 case 1 | PASS, exact digest | `vaultos_crypto_HMAC_result_2026-12-15.txt` |
| HMAC-SHA512 RFC 4231 case 1 | PASS, exact digest | same |
| SHA-256 empty string | PASS, exact digest | `vaultos_crypto_SHA_result_2026-12-15.txt` |
| SHA-256 `abc` | PASS, exact digest | same |
| TRNG generation | PASS, eight non-degenerate 32-bit words | `vaultos_crypto_TRNG_result_2026-12-15.txt` |

TRNG evidence is functional only, not statistical entropy or health
certification.

### Combined actual VaultOS crypto path

A no-RRAM self-test linked the real `vault_keys.c` and `vault_record.c` and
passed all 13 tests:

- AES-256 ECB NIST known-answer encryption/decryption
- SHA-256 known-answer test
- HMAC-SHA256 RFC 4231
- HKDF-SHA256 RFC 5869 case 1
- HKDF context separation
- Derived AES/HMAC key separation
- Metadata-binding tamper rejection
- Record round-trips at 0, 1, 15, 16, 17, 4096 and 65536 bytes
- Distinct TRNG nonce
- Distinct ciphertext
- Ciphertext tamper rejection
- Tag tamper rejection and failed-output zeroization
- Lock clears key access

Final target output: `RESULT=PASS failures=0` and `END`.

Evidence:
`C:\Users\M PAVANI\vaultos_crypto_combined_result_2026-12-15.txt`, SHA-256
`7841CE655968CE2835F550F0E9C2C3D3EFF7423A073434579D0CA041B79035EB`.

Limit: target tests demonstrate functional correctness on this board. They do
not establish production key protection, resistance to physical attacks or TRNG
entropy quality.

## New test-only source and artifacts

| Source / artifact | SHA-256 |
|---|---|
| `examples/vault_rram_scan_usb/main.c` (corrected after physical run) | `CC6A8C53EA2FF3517FF05E22BC43A846973E01A6C2604F94F21ED84C06CA1BB9` |
| `examples/vault_crypto_selftest_usb/main.c` | `076C7E83F12899852D0C118AA785F8704D7E735E395FFFBC2721BD0FA0FC1C66` |
| RRAM scanner UF2 physically tested (lost-prefix build) | `E72EB43021B598E95F38955DE4590FD28E20AA5C954E67907D00C7CF2CCB6913` |
| Corrected RRAM scanner UF2 (500 ms settle; build-tested, not rerun) | `87AA591EE1CD428EB9DEC3E868A3E04883CB33C425231B2468A4A930CB54E7E5` |
| Combined crypto UF2 | `C96ABE070F454813344CFD2EA755DDF26EBB8E02843756766BF7E6718DCDAAC9` |
| HMAC UF2 | `77357713E3513CD1433336029E897D25A6DC67C4AFA5719766A49090CD3C4EDE` |
| SHA UF2 | `7ED43B5B97A1FC0043979F15B5C7DFAEF42CAABF56BAB322096696F32608E610` |
| Corrected TRNG UF2 | `3E04FA31264F60EC3B53860803E74D8811B5AB21A17FE71F55859AD2281A6267` |

`bao_flash.bat` was extended only to build the two new test examples. Existing
HMAC, SHA and TRNG examples received a 500 ms post-DTR settle delay; TRNG also
received a completion marker. Nothing was staged or committed.

## Unresolved security limitations

Unchanged from the Stage 7C audit unless stated:

- R-USB1: one armed IN transfer up to 511 bytes can survive DTR drop
- Residual DTR SETUP-to-ACK race
- Corigine IN/OUT staging-buffer plaintext retention
- Suspend/resume/unplug not reported by the DCD
- Idle lock and unlock backoff disabled (`millis()` unverified)
- Failed bulk completions can be dropped by the DCD
- F1-M1 partial in-flight final line
- Main-loop-only / not ISR-safe assumptions
- Public SDK developer signing key and no production bootwait policy
- Physical RRAM write, atomicity and recovery behavior not validated
- Physical stack depth not measured

## Evidence limitations

- No UART evidence or screenshots were captured; all physical evidence is
  timestamped text output from Windows enumeration, boot1, the application and
  target test programs.
- Application bytes were not read back after flashing.
- The RRAM scan stream was truncated at its beginning and is explicitly a STOP,
  though its complete aggregate count lines are retained.

## Final completion status

- Software and host regression: complete through Stage 7C
- Firmware installation: physically verified
- USB communication: physically verified for the approved harmless commands
- Target cryptography: functionally verified with test-only data
- Physical RRAM reads: partial evidence, non-`0xFF` state detected
- Physical RRAM writes, persistence, atomicity and recovery: not run
- Production security: not established

**Final verdict: BLOCKED for full hardware validation and real-secret use.**
