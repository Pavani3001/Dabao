# VaultOS – Hardware-Backed Secure Storage Demonstration

**A hardware-oriented secure storage demonstration built on the Baochip Dabao development board.**

VaultOS explores how hardware cryptographic capabilities can be combined with secure key handling, authenticated records, and USB-based communication to build a foundation for secure embedded storage.

## 1. Problem Statement

Embedded devices can store sensitive information such as credentials, configuration data, and application secrets. Protecting this information requires more than simply writing data to memory.

VaultOS explores cryptographic protection, key separation, integrity verification, tamper detection, and controlled key access in a resource-constrained hardware environment.

## 2. Project Objectives

- Explore Baochip Dabao hardware cryptographic capabilities.
- Implement authenticated data protection workflows.
- Demonstrate secure key derivation and key handling.
- Detect unauthorized modification of encrypted data.
- Provide a USB serial interface for testing and demonstration.
- Establish a foundation for future persistent secure storage.

## 3. Key Features

- AES-256 cryptographic testing.
- SHA-256 hashing.
- HMAC-SHA256 authentication.
- HKDF-based key derivation.
- Hardware TRNG-based nonce generation.
- Ciphertext and authentication-tag tamper detection.
- Record-boundary validation.
- Key-access locking and buffer-clearing checks.
- USB CDC communication and interactive demonstration.

## 4. Hardware and Software

**Hardware**
- Baochip Dabao development board.
- USB connection for firmware flashing and serial communication.

**Software**
- C firmware.
- RISC-V GCC toolchain.
- TinyUSB.
- Python-based supporting tools and tests.
- Windows PowerShell for the demonstrated workflow.

## 5. How to Build and Run

### Clone the repository

```powershell
git clone https://github.com/Pavani3001/Dabao.git
cd Dabao/vaultos-project
```

### Build the cryptographic self-test firmware

```powershell
.\bao_flash.bat build vault_crypto_selftest_usb
```

### Flash the firmware

Place the board in bootloader mode and identify its COM port.

```powershell
.\bao_flash.bat flash COM4 vault_crypto_selftest_usb
```

Replace `COM4` with the actual bootloader port if necessary.

### Run the tests

After flashing, the firmware exposes a USB serial interface. Connect to its serial port at 115200 baud and inspect the test output.

A successful hardware self-test reports:

```text
RESULT=PASS failures=0
```

## 6. Hardware Validation

The cryptographic self-test firmware was built, flashed, and executed on a physical Baochip Dabao board.

The validation covered:

- AES-256 known-answer testing.
- SHA-256 known-answer testing.
- HMAC-SHA256 known-answer testing.
- HKDF RFC 5869 test vector.
- Key derivation separation.
- Context separation.
- Nonce uniqueness checks.
- Ciphertext and authentication-tag tamper rejection.
- Record-boundary validation.
- Key-access locking and clearing checks.

**Observed result:** 13 hardware self-tests passed with zero reported failures.

## 7. Security Considerations and Limitations

VaultOS is an experimental secure-storage demonstration and not a production-certified security solution.

The current hardware validation demonstrates cryptographic operations and security checks. It does not establish:

- Production-grade key isolation.
- Certified TRNG entropy quality.
- Persistent ReRAM storage reliability across power cycles.
- Production security certification.

Persistent storage and further hardware security validation remain future work.

## 8. Repository Structure

```text
vaultos-project/
├── docs/          # Design and validation documentation
├── examples/      # Baochip hardware and VaultOS examples
├── src/           # Hardware drivers and cryptographic support
├── tests/         # Host-side validation tests
├── third_party/   # Third-party dependencies
├── tools/         # Development and provisioning utilities
├── bao_flash.bat # Windows build and flash script
└── README.md
```

## 9. Future Improvements

- Complete persistent ReRAM storage validation.
- Perform power-cycle recovery testing.
- Extend hardware-backed key protection.
- Improve provisioning and recovery workflows.
- Expand automated hardware and host-side testing.

## 10. Acknowledgements

Built using the Baochip Dabao SDK and TinyUSB. See the included license and third-party documentation for attribution.

## 11. License

Refer to the repository's `LICENSE` file.
