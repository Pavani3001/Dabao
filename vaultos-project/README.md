# VaultOS — Hardware-Backed Secure Storage Demonstration

VaultOS is an embedded security project for the Baochip-1x / Dabao evaluation board.

## Features

- AES-256 encryption and decryption
- SHA-256 hashing
- HMAC-SHA256 authentication
- HKDF key derivation
- Hardware TRNG-based nonce generation
- USB CDC serial demonstrations
- Authentication and tamper-detection checks
- Key-access locking and buffer-zeroization checks
- ReRAM-related firmware examples

## Hardware demonstration

The interactive firmware accepts printable ASCII input over USB serial.

Example command:

    DEMO HelloVault123

The recorded demonstration successfully tested encryption, decryption, authentication, tamper detection, key locking, and buffer wiping.

The automated hardware self-test recorded:

    RESULT=PASS failures=0

## Build and flash

From the project directory in PowerShell:

    .\bao_flash.bat build vault_crypto_selftest_usb

    .\bao_flash.bat flash COM4 vault_crypto_selftest_usb

In the demonstrated setup, the firmware USB serial interface appeared as COM5. The COM port may differ on other computers.

Open the serial terminal:

    python -m serial.tools.miniterm COM5 115200

For interactive input with local echo:

    python -m serial.tools.miniterm COM5 115200 --echo

## Repository structure

- `docs/` — Project reports and documentation
- `examples/` — Firmware examples and USB demonstrations
- `src/` — SDK and hardware driver sources
- `tests/` — Host-side tests
- `third_party/` — Third-party dependencies
- `tools/` — Provisioning and development utilities

## Security limitations

This is a hardware-backed secure-storage demonstration, not a production-ready operating system or password manager.

The interactive encryption demonstration is RAM-only. Persistent encrypted ReRAM storage and power-loss recovery have not been established by this demonstration. Production key isolation, TRNG entropy certification, independent security auditing, and resistance to physical and side-channel attacks have not been established.

The recorded test results are not a cryptographic certification.

## Upstream SDK and attribution

VaultOS builds on and extends the Dabao SDK for Baochip-1x.

Upstream repository: https://github.com/ArmstrongSubero/dabao-sdk

The original SDK README is preserved in `docs/DABAO_SDK_README.md`. Refer to the included license files and third-party notices for applicable licensing terms.

## Project status

Hardware demonstration and software validation in progress.
