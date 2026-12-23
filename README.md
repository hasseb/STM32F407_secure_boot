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
- Validates firmware signatures using ECDSA P-256 or RSA-2048/PSS
- Enforces software downgrade protection through security versions
- Maintains audit logs for security events
- Supports firmware updates via USB DFU (Device Firmware Update)

**Deployment security**

- **Protect only the bootloader sectors:** Configure the STM32F407 write-protection (WRP) option bytes for the flash sectors occupied by the bootloader. WRP prevents those sectors from being erased or programmed; it does not provide per-sector readout protection.
- **RDP Level 2 is device-wide:** It protects the entire STM32F407, not just the bootloader, and is irreversible. It disables debug access, so apply it only after validating firmware updates and the recovery/servicing process.

**Key Features:**
- **Firmware Signature Verification**: Uses ECDSA P-256 or RSA-2048/PSS with SHA-256 hashing
- **OTP-Based Software Downgrade Protection**: Prevents downgrading to older firmware versions
- **Audit Logging**: Records security-critical events to OTP (one time programmable) memory bits
- **USB DFU Support**: Secure firmware update mechanism
- **mbedTLS Integration**: Cryptographic operations using industry-standard library

### 2. **Example Application** (`example_application/`)
A minimal demonstration application that blinks an LED after successful bootloader verification.

To use your own application with this bootloader:

1. Configure its flash linker script so the application and its `.isr_vector` section start at `0x08020200`, after the bootloader and the 512-byte firmware header. On the STM32F407VETx, the available flash from this address is 383.5 KiB.
2. In the application's `system_stm32f4xx.c`, enable `USER_VECT_TAB_ADDRESS` and set `VECT_TAB_OFFSET` to `0x00020200U` with `VECT_TAB_BASE_ADDRESS` set to `FLASH_BASE`. This relocates the interrupt vector table to the application's start address.

See the flash origin in `example_application/STM32F407VETX_FLASH.ld` and the vector-table settings in `example_application/Core/Src/system_stm32f4xx.c` for reference. Ensure your linker script's flash length does not extend beyond the device's flash.

### 3. **Utilities** (`utils/`)
Helper scripts:
- Firmware signing and key generation utilities
- `keys/`: location for your own signing keys (none are included, see below)

#### Firmware signing keys

The bootloader uses one signature algorithm selected at build time: RSA-2048/PSS by default, or ECDSA P-256. No signing keys are included in the repository. Create your own:

1. Generate a key pair from the repository root:

   ```
   python utils/sign_firmware.py --generate-key
   ```

   This creates `private_key.pem`, `public_key.pem` and `public_key.h` in `utils/keys/`. To generate an ECDSA key instead, add `--algorithm ecdsa`. You can also use an existing key with `--key <path>`; RSA keys must be 2048-bit with exponent 65537. Generating a key also writes `public_key.pem` and `public_key.h` beside the private key.

2. The default bootloader algorithm is RSA. To use ECDSA, set `FIRMWARE_SIGNATURE_ALGORITHM` to `FIRMWARE_SIGNATURE_ECDSA` in `secure_bootloader/Core/Inc/firmware_signature_algorithm.h`. Copy the matching array from `public_key.h` into the corresponding `firmware_public_key` definition in `secure_bootloader/Core/Inc/firmware_signature.h`, remove the `#error` line above it, then rebuild and flash the bootloader.

3. Sign firmware with `python utils/sign_firmware.py` for RSA, or add `--algorithm ecdsa` for ECDSA. Pass `--key <path>` if needed. The algorithm and key must match the bootloader; a bootloader does not accept both algorithms.

**Keep the private key secret.** Anyone with `private_key.pem` can sign firmware that the bootloader accepts. Never commit or share it, and keep a secure backup. Without it you can't sign updates for devices that are already deployed. The `utils/keys/` folder is ignored by git.

## Memory Layout

```
0x08000000 - 0x0801FFFF: Bootloader (128 KB)
0x08020000 - 0x0807FFFF: Application Firmware (384 KB)
            └─ 0x08020000: Firmware Header (512 bytes)
            └─ 0x08020200: Actual Firmware Code
```

## Bootloader Code Size

The ECDSA bootloader is approximately 75 kB in a debug build and less than 64 kB in a release build. The release build leaves flash sector 4 unused; that sector can be made available for user firmware or data by adjusting the flash layout accordingly. Check the build output for RSA flash usage.
## Firmware Signing and Header Structure

The firmware utility signs a raw `.bin` image with an ECDSA P-256 or RSA-2048 private key and prepends a 512-byte header. The resulting signed image must be flashed at `0x08020000`; the bootloader starts executing the firmware image at `0x08020200`.

This layout is incompatible with the previous 1 KB header. Rebuild the bootloader and application, then sign the rebuilt application with the updated signing utility. Previously signed images and bootloaders using the old layout cannot be used with the new layout.

### Signing a Firmware Image

Generate a private/public key pair once:

```sh
python utils/sign_firmware.py --generate-key
```

This creates:

- `utils/keys/private_key.pem`: signing key; keep this secret and never commit it
- `utils/keys/public_key.pem`: public key in PEM format
- `utils/keys/public_key.h`: public key for the bootloader

Build `example_application/Release/example_application.bin`, then create the signed image:

```sh
python utils/sign_firmware.py
```

The default output is `example_application/Release/example_application_signed.bin`. The firmware version is read from `FW_VERSION_MAJOR`, `FW_VERSION_MINOR`, and `FW_SECURITY_VERSION` in `example_application/Core/Inc/fw_version.h`. They can be overridden on the command line:

```sh
python utils/sign_firmware.py --version 1.2 --security-version 3
```

The utility defaults to RSA signing; add `--algorithm ecdsa` for ECDSA. The public key and algorithm embedded in the bootloader must match the signing key and algorithm. Switching algorithms or deploying a new signing key requires rebuilding and redeploying the bootloader; existing devices cannot accept images signed with a different key or algorithm without that change.

## Updating Application Firmware

Application firmware updates are transferred to the device using USB DFU. The update utility, `utils/install.bat`, downloads a signed firmware image to flash address `0x08020000`.

### Prerequisites

- Build the application and generate a signed firmware image.
- Keep `utils/dfu-util.exe` next to `utils/install.bat`.
- Connect the device by USB.
- Set the update input `UPDATE` (`PA3`) high when the device resets. The bootloader reads this pin and enters USB DFU mode.

### Installing the Default Signed Image

Run the following command from the repository root:

```bat
utils\install.bat
```

By default, the script uses:

```text
example_application\Release\example_application_signed.bin
```

It verifies that `dfu-util.exe` and the signed image exist, then runs:

```bat
dfu-util.exe -d 0483:df11 -a 0 -s 0x08020000 -D example_application_signed.bin
```

### Installing a Specific Signed Image

Pass a signed `.bin` path to install a firmware image stored anywhere on the PC:

```bat
utils\install.bat C:\firmware\example_application_signed.bin
```

Only one optional argument is accepted. The script reports an error if `dfu-util.exe`, the image, or the USB DFU transfer is unavailable.

### After the Download

1. Wait for `Download completed` from `install.bat`.
2. Reset the device or set `PA3` low and reset it.
3. The bootloader validates the image signature and image length.
4. The bootloader accepts the security version or rejects a firmware downgrade through OTP anti-rollback protection.
5. On success, the application starts at `0x08020200`.

## Audit Log

The bootloader records security events in STM32F407 one-time programmable (OTP) memory. OTP blocks 12 and 13 are reserved for the audit log (64 bytes at `0x1FFF7980`).

Each event has a dedicated bit. A cleared bit means the event has occurred; an erased bit means it has not been recorded.

### Using the Audit Log in an Application

The application is a separate firmware image and must provide its own audit-log code:

1. Add `secure_bootloader/Core/Inc/audit_log.h` to the application's include path and compile `secure_bootloader/Core/Src/audit_log.c` as part of the application.
2. Provide the STM32F4 HAL flash implementation and a `printf` implementation. To see printed output, configure `printf` for the application's own console or other output channel.
3. Include `audit_log.h` and use `audit_log_is_event_logged(event)` to check a flag, or `audit_log_print_status()` to print the known events and raw OTP data.

The application can also define and record its own events. For example, in its copy of `audit_log.h`, add an event after the existing ones and increase `AUDIT_EVENT_MAX`:

```c
AUDIT_EVENT_SIGNATURE_INVALID = 2,
AUDIT_EVENT_APPLICATION_FAULT = 3,
AUDIT_EVENT_MAX = 4
```

Assign each event a unique bit and keep the application's mapping consistent across firmware versions. The existing bootloader knows only its own event names; coordinate any future bootloader event additions to avoid reusing application event bits. Audit bits are permanent: repeated events do not record a count, and a programmed bit cannot be reset. A failed write may leave an event unrecorded.

## Firmware Image Format

### Signed Header Layout

The complete header is 512 bytes (`0x200`) and is stored in little-endian format for integer fields.

| Offset | Size | Field | Description |
|---:|---:|---|---|
| `0x00` | 4 bytes | `magic` | `b"SECB"` identifying a signed firmware image |
| `0x04` | 1 byte | `fw_version_major` | Firmware major version |
| `0x05` | 1 byte | `fw_version_minor` | Firmware minor version |
| `0x06` | 2 bytes | `fw_security_version` | Anti-rollback security version counter |
| `0x08` | 4 bytes | `image_length` | Raw firmware image length in bytes |
| `0x0C` | 64 or 256 bytes | `signature` | ECDSA: 32-byte `r` followed by 32-byte `s`, both big-endian; RSA: 256-byte PSS signature |
| `0x4C` or `0x10C` | 436 or 244 bytes | `padding` | Reserved bytes filled with `0xFF` |
| `0x200` | `image_length` | firmware image | Raw `.bin` firmware data |

### Signature Coverage

The signer computes an ECDSA P-256/SHA-256 or RSA-2048/PSS/SHA-256 signature over:

1. The 12-byte header prefix containing magic, firmware version, security version, and image length.
2. The complete raw firmware image.

RSA-PSS uses MGF1 with SHA-256 and a 32-byte salt. The signature algorithm is selected by the bootloader build, not by the image. Header padding is not signed.

At boot, the bootloader:

1. Validates the magic and image length.
2. Streams the 12-byte header prefix and firmware image through SHA-256.
3. Verifies the signature using its configured algorithm and embedded public key.
4. If verification succeeds, compares the security version with the OTP anti-rollback counter.
5. Rejects downgrade attempts and permanently advances the OTP counter for a newer security version.
