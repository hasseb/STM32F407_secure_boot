# Firmware signing keys

This folder holds the ECDSA P-256 key pair used to sign firmware for the
secure bootloader. No keys are included in the repository. Create your own.

## Adding keys

1. Generate a key pair from the repository root:

   ```
   python utils/sign_firmware.py --generate-key
   ```

   This creates `private_key.pem`, `public_key.pem` and `public_key.h` in this
   folder. You can also place an existing P-256 private key here as
   `private_key.pem`, or pass another location with `--key <path>`.

2. Copy the 64-byte array from `public_key.h` into `firmware_public_key` in
   `secure_bootloader/Core/Inc/firmware_signature.h`, remove the `#error`
   line above it, then rebuild and flash the bootloader.

3. Sign firmware with `python utils/sign_firmware.py`.

## Keep the private key secret

Anyone with `private_key.pem` can sign firmware that the bootloader accepts.
Never commit or share it, and keep a secure backup. Without it you can't sign
updates for devices that are already deployed. The files in this folder are
ignored by git.
