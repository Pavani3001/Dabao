# VaultOS — Hardware-Backed Secure Storage Demonstration

VaultOS is an embedded security project for the Baochip-1x / Dabao evaluation board, built on top of the Dabao SDK.

> [!CAUTION]
> **Real-secret use is BLOCKED.** VaultOS is a hardware-backed secure-storage demonstration and validation project, not a production-ready operating system or password manager. Do not store real secrets on the device.

## Project Status

- **Software & host regression:** Conditionally complete through Batch 3D Stage 7C (18 host test suites, 345 passing results, 0 failures against simulated RRAM and a host USB model).
- **Firmware installation & USB protocol:** `vaultos_usb` (VOSP/2) physically flashed and verified for USB CDC enumeration (`1209:0001`, `DABAO0001`) and harmless protocol commands (`STATUS`, `HELP`, `LOCK`, parser error codes, and DTR disconnect/reconnect).
- **Target cryptography:** Functionally verified on hardware via `vault_crypto_selftest_usb` (`RESULT=PASS failures=0`).
- **Physical RRAM:** Read-only scan (`vault_rram_scan_usb`) observed a non-`0xFF` initial state across `[0x60210000, 0x60310000)`. RRAM writes, `FORMAT`/`PROV`, persistence, atomicity, and recovery tests have **not** been run.
- **Overall verdict:** **BLOCKED** for full hardware validation and real-secret use.

## Features

- **Cryptography:** AES-256 encryption/decryption, SHA-256, HMAC-SHA256, HKDF-SHA256 key derivation, and hardware TRNG nonce generation
- **VOSP/2 USB CDC protocol:** Command/response protocol (`vaultos_usb`) with stop-and-wait TX gating, `ERR 308` disconnect notices, and opt-in TinyUSB CDC buffer zeroing (`cdc_device.c`)
- **Storage architecture (host-validated):** Dual-copy metadata (`vault_meta`), data-presence classifier (`vault_presence`), and 127-slot encrypted store (`vault_store`) over a bounded RRAM adapter (`0x60210000`–`0x60310000`)
- **Host provisioning tool:** `tools/vaultos_provision.py` for generating and validating offline `.vaultos-bundle.json` secret bundles (Python 3.12+ standard library only)
- **Target diagnostics:** `vault_crypto_selftest_usb` (hardware crypto self-test + interactive RAM-only `DEMO` command) and `vault_rram_scan_usb` (read-only RRAM byte-class scanner)

## Firmware Examples

- `vaultos_usb` — Main VaultOS VOSP/2 USB CDC firmware (supports `build-vosp1` for the legacy VOSP/1 variant)
- `vault_crypto_selftest_usb` — No-RRAM hardware cryptography self-test (`RESULT=PASS failures=0`) and interactive RAM-only `DEMO <text>` demonstration
- `vault_rram_scan_usb` — Read-only RRAM scanner over `[0x60210000, 0x60310000)`

## Build and Flash

From `vaultos-project/` in PowerShell:

```powershell
# Build the main VOSP/2 firmware (outputs build\vaultos_usb.uf2)
.\bao_flash.bat build vaultos_usb

# Optional: build the VOSP/1 variant (outputs build\vaultos_usb_vosp1.uf2)
.\bao_flash.bat build-vosp1 vaultos_usb

# Build target diagnostic/self-test examples
.\bao_flash.bat build vault_crypto_selftest_usb
.\bao_flash.bat build vault_rram_scan_usb

# Flash to the board in boot1 mode (COM port may differ on your system)
.\bao_flash.bat flash COM4 vaultos_usb
```

Open the application USB CDC serial terminal (for example `COM5`, may differ on other computers):

```powershell
python -m serial.tools.miniterm COM5 115200
```

For interactive input with local echo (such as `DEMO HelloVault123` on `vault_crypto_selftest_usb`):

```powershell
python -m serial.tools.miniterm COM5 115200 --echo
```

## Host-Side Tools and Tests

- **Provisioning bundle tool:** See [docs/VAULTOS_PROVISIONING_TOOL.md](docs/VAULTOS_PROVISIONING_TOOL.md).
  ```powershell
  python tools/vaultos_provision.py --help
  ```
- **Host test suites:** Located under `tests/*_host/` (including `vault_proto2_host`, `vault_session_host`, `vault_store_host`, `vault_format_host`, `vault_repair_host`, `vault_keys_host`, `vault_record_host`, `vault_cdc_host`, `vault_tinyusb_cdc_host`, `vault_txpath_host`, `vault_provision_host`, etc.), each with a `build_and_run.ps1` script.

## Repository Structure

- `docs/` — Validation reports, software audits, test plans, and SDK documentation
- `examples/` — VaultOS firmware (`vaultos_usb`, `vault_crypto_selftest_usb`, `vault_rram_scan_usb`) and Dabao SDK examples
- `src/` — SDK and hardware driver sources
- `tests/` — Host-side unit and integration test suites
- `third_party/` — Third-party dependencies (including TinyUSB with opt-in CDC buffer scrubbing and FatFs)
- `tools/` — Provisioning (`vaultos_provision.py`), flashing, signing, and emulation utilities

## Key Documentation

- [Hardware Validation Report](docs/VAULTOS_HARDWARE_VALIDATION_REPORT.md)
- [Software Readiness Report](docs/VAULTOS_SOFTWARE_READINESS_REPORT.md)
- [Batch 3D Final Software Audit](docs/VAULTOS_BATCH3D_FINAL_SOFTWARE_AUDIT.md)
- [Provisioning Tool Guide](docs/VAULTOS_PROVISIONING_TOOL.md)
- [Original Dabao SDK README](docs/DABAO_SDK_README.md)

## Security Limitations

- **No physical RRAM persistence validation:** RRAM writes, `FORMAT`/`PROV`, power-loss recovery, page atomicity, and corruption recovery have not been tested on silicon. `vault_crypto_selftest_usb` is RAM-only.
- **Unresolved USB/DCD & timing findings:**
  - Corigine UDC IN/OUT IFRAM staging buffers retain plaintext until overwritten.
  - One armed IN transfer (up to 511 bytes) can survive a DTR drop (`R-USB1`), and a DTR SETUP-to-ACK race can arm one additional chunk.
  - USB suspend, resume, and unplug events are not reported by the Corigine DCD, and failed bulk completions can be dropped.
  - Idle lock timeout and unlock backoff are disabled (`VAULTOS_TIME_RELIABLE=0`).
  - Partial in-flight final lines (`F1-M1`) cannot be recalled once queued to USB.
  - Firmware callbacks, latches, and TX gating assume single-threaded main-loop execution (not ISR-safe).
- **No production hardening or certification:** Uses the public SDK developer signing key and has no independent security audit, TRNG entropy certification, or resistance to physical and side-channel attacks. Recorded test results are not a cryptographic certification.

## Upstream SDK and Attribution

VaultOS builds on and extends the Dabao SDK for Baochip-1x.

- Upstream repository: https://github.com/ArmstrongSubero/dabao-sdk
- Original SDK README: [docs/DABAO_SDK_README.md](docs/DABAO_SDK_README.md)

Refer to `LICENSE` and third-party notices for applicable licensing terms.
