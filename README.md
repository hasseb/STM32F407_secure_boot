# STM32F407 Secure Boot Project

A secure bootloader implementation for the STM32F407 microcontroller featuring firmware signature verification, software downgrade protection, and audit logging capabilities.

## Project Overview

This project demonstrates secure boot for the STM32F407: the bootloader verifies a firmware image's signature and security version before execution.

These controls may support technical measures relevant to the EU Cyber Resilience Act (CRA), including protecting software integrity and helping secure firmware updates. A secure bootloader alone does not establish CRA compliance. Product-level compliance also depends on the product's risk assessment, vulnerability handling, documentation, and applicable conformity-assessment obligations.

## Architecture

The project consists of three main components:

### 1. **Secure Bootloader** (`secure_bootloader/`)
The core bootloader application that:
- Initializes the STM32F407 hardware
- Validates firmware signatures using ECDSA P-256
- Enforces software downgrade protection through security versions
- Maintains audit logs for security events
- Supports over-the-air firmware updates via USB DFU (Device Firmware Update)

**Deployment security**

- **Protect only the bootloader sectors:** Configure the STM32F407 write-protection (WRP) option bytes for the flash sectors occupied by the bootloader. WRP prevents those sectors from being erased or programmed; it does not provide per-sector readout protection.
- **RDP Level 2 is device-wide:** It protects the entire STM32F407, not just the bootloader, and is irreversible. It disables debug access, so apply it only after validating firmware updates and the recovery/servicing process.

**Key Features:**
- **Firmware Signature Verification**: Uses ECDSA P-256 with SHA-256 hashing
- **OTP-Based Software Downgrade Protection**: Prevents downgrading to older firmware versions
- **Audit Logging**: Records security-critical events to OTP (one time programmable) memory bits
- **USB DFU Support**: Secure firmware update mechanism
- **mbedTLS Integration**: Cryptographic operations using industry-standard library

### 2. **Example Application** (`example_application/`)
A minimal demonstration application that blinks an LED after successful bootloader verification.

### 3. **Utilities** (`utils/`)
Helper scripts:
- Firmware signing and key generation utilities
- `keys/`: location for your own signing keys (none are included, see below)

#### Firmware signing keys

Firmware is signed with an ECDSA P-256 key pair stored in `utils/keys/`. No keys are included in the repository. Create your own:

1. Generate a key pair from the repository root:

   ```
   python utils/sign_firmware.py --generate-key
   ```

   This creates `private_key.pem`, `public_key.pem` and `public_key.h` in `utils/keys/`. You can also place an existing P-256 private key there as `private_key.pem`, or pass another location with `--key <path>`.

2. Copy the 64-byte array from `public_key.h` into `firmware_public_key` in `secure_bootloader/Core/Inc/firmware_signature.h`, remove the `#error` line above it, then rebuild and flash the bootloader.

3. Sign firmware with `python utils/sign_firmware.py`.

**Keep the private key secret.** Anyone with `private_key.pem` can sign firmware that the bootloader accepts. Never commit or share it, and keep a secure backup. Without it you can't sign updates for devices that are already deployed. The `utils/keys/` folder is ignored by git.

## Memory Layout

```
0x08000000 - 0x0801FFFF: Bootloader (128 KB)
0x08020000 - 0x0807FFFF: Application Firmware (384 KB)
            └─ 0x08020000: Firmware Header (1 KB)
            └─ 0x08020400: Actual Firmware Code
```
