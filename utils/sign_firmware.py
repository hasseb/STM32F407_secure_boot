#!/usr/bin/env python3
"""
Sign the example_application firmware image.

Reads example_application/Release/example_application.bin, prepends a header
and writes example_application/Release/example_application_signed.bin. Flash
the signed binary at 0x08020000; the firmware image starts at 0x08020400.

Header layout (little-endian, 0x400 bytes):
    offset  size  field
    0       4     magic            b"SECB"
    4       1     fw_version_major
    5       1     fw_version_minor
    6       2     security_version (uint16)
    8       4     image_length     length of the raw .bin in bytes
    12      64    signature        ECDSA P-256 / SHA-256, raw r||s (32 + 32 bytes, big-endian each)
    76      948   padding          0xFF

The signature covers header bytes 0..11 (magic, version, security version,
length) followed by the full firmware image. The padding is not signed.

Firmware version is parsed from example_application/Core/Inc/fw_version.h
(FW_VERSION_MAJOR/MINOR) unless given with --version. The security version
defaults to FW_SECURITY_VERSION in the same header and can be overridden with
--security-version. Increment it for each security release; rollback rejection
must be enforced by the bootloader.

Usage:
    python utils/sign_firmware.py --generate-key  # once, creates key pair
    python utils/sign_firmware.py                 # sign example_application release
"""

import argparse
import hashlib
import re
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

PROJECT_DIR = Path(__file__).resolve().parent.parent
APPLICATION_DIR = PROJECT_DIR / "example_application"
DEFAULT_BIN = APPLICATION_DIR / "Release" / "example_application.bin"
DEFAULT_KEY = PROJECT_DIR / "utils" / "keys" / "private_key.pem"
VERSION_HEADER = APPLICATION_DIR / "Core" / "Inc" / "fw_version.h"

MAGIC = b"SECB"
HEADER_FMT = "<4sBBHI"  # magic, major, minor, security_version, image_length
SIGNATURE_SIZE = 64
HEADER_FIELDS_SIZE = struct.calcsize(HEADER_FMT)
HEADER_SIZE = 0x400


def read_version_from_header(path: Path) -> tuple[int, int]:
    return (
        read_define_from_header(path, "FW_VERSION_MAJOR"),
        read_define_from_header(path, "FW_VERSION_MINOR"),
    )


def read_define_from_header(path: Path, name: str) -> int:
    text = path.read_text(encoding="utf-8", errors="ignore")
    m = re.search(rf"#define\s+{name}\s+(0x[0-9A-Fa-f]+|\d+)", text)
    if not m:
        sys.exit(f"error: {name} not found in {path}")
    return int(m.group(1), 0)


def parse_version(text: str) -> tuple[int, int]:
    m = re.fullmatch(r"(\d+)\.(\d+)", text)
    if not m:
        raise argparse.ArgumentTypeError("version must be MAJOR.MINOR, e.g. 3.0")
    major, minor = int(m.group(1)), int(m.group(2))
    if major > 255 or minor > 255:
        raise argparse.ArgumentTypeError("version fields must be 0..255")
    return major, minor


def parse_security_version(text: str) -> int:
    try:
        security_version = int(text, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "security version must be an integer in the range 0..65535"
        ) from exc
    if not 0 <= security_version <= 0xFFFF:
        raise argparse.ArgumentTypeError(
            "security version must be an integer in the range 0..65535"
        )
    return security_version


def generate_key(key_path: Path) -> None:
    if key_path.exists():
        sys.exit(f"error: {key_path} already exists, refusing to overwrite")
    key_path.parent.mkdir(parents=True, exist_ok=True)
    private_key = ec.generate_private_key(ec.SECP256R1())
    key_path.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public_key = private_key.public_key()
    pub_pem_path = key_path.with_name("public_key.pem")
    pub_pem_path.write_bytes(
        public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    # Uncompressed X||Y (without the 0x04 prefix) as a C array for the bootloader
    raw = public_key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )[1:]
    c_array = ",\n".join(
        "    " + ", ".join(f"0x{b:02X}" for b in raw[i : i + 8])
        for i in range(0, len(raw), 8)
    )
    pub_c_path = key_path.with_name("public_key.h")
    pub_c_path.write_text(
        "#ifndef PUBLIC_KEY_H\n#define PUBLIC_KEY_H\n\n#include <stdint.h>\n\n"
        "/* ECDSA P-256 public key, uncompressed X||Y */\n"
        f"static const uint8_t firmware_public_key[64] = {{\n{c_array}\n}};\n\n"
        "#endif /* PUBLIC_KEY_H */\n"
    )
    print(f"Private key: {key_path}  (keep secret, do not commit)")
    print(f"Public key:  {pub_pem_path}")
    print(f"C header:    {pub_c_path}")


def load_private_key(key_path: Path) -> ec.EllipticCurvePrivateKey:
    if not key_path.exists():
        sys.exit(f"error: key {key_path} not found (create one with --generate-key)")
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        sys.exit("error: key must be an ECDSA P-256 (secp256r1) private key")
    return key


def sign_image(
    image: bytes,
    version: tuple[int, int],
    security_version: int,
    key: ec.EllipticCurvePrivateKey,
) -> bytes:
    header = struct.pack(
        HEADER_FMT, MAGIC, version[0], version[1], security_version, len(image)
    )
    der_sig = key.sign(header + image, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")

    # Sanity check: verify the signature we just created
    key.public_key().verify(
        encode_dss_signature(r, s), header + image, ec.ECDSA(hashes.SHA256())
    )
    padding = b"\xff" * (HEADER_SIZE - HEADER_FIELDS_SIZE - SIGNATURE_SIZE)
    return header + signature + padding + image


def main() -> None:
    parser = argparse.ArgumentParser(description="Sign example_application firmware image")
    parser.add_argument("-i", "--input", type=Path, default=DEFAULT_BIN,
                        help=f"input .bin (default: {DEFAULT_BIN})")
    parser.add_argument("-o", "--output", type=Path,
                        help="output file (default: <input>_signed.bin)")
    parser.add_argument("-k", "--key", type=Path, default=DEFAULT_KEY,
                        help=f"PEM private key (default: {DEFAULT_KEY})")
    parser.add_argument("-v", "--version", type=parse_version,
                        help="firmware version MAJOR.MINOR (default: read from fw_version.h)")
    parser.add_argument("--security-version", type=parse_security_version,
                        help="security version counter (default: read from fw_version.h)")
    parser.add_argument("--generate-key", action="store_true",
                        help="generate a new P-256 key pair at --key and exit")
    args = parser.parse_args()

    if args.generate_key:
        generate_key(args.key)
        return

    if not args.input.exists():
        sys.exit(f"error: input image {args.input} not found, build the project first")

    image = args.input.read_bytes()
    if not image:
        sys.exit(f"error: input image {args.input} is empty")

    version = args.version or read_version_from_header(VERSION_HEADER)
    security_version = args.security_version
    if security_version is None:
        security_version = read_define_from_header(
            VERSION_HEADER, "FW_SECURITY_VERSION"
        )
    key = load_private_key(args.key)
    signed = sign_image(image, version, security_version, key)

    output = args.output or args.input.with_name(args.input.stem + "_signed.bin")
    output.write_bytes(signed)

    print(f"Input:     {args.input}")
    print(f"Output:    {output}")
    print(f"Version:   {version[0]}.{version[1]}")
    print(f"Security:  {security_version}")
    print(f"Length:    {len(image)} bytes")
    print(f"SHA-256:   {hashlib.sha256(image).hexdigest()}")
    print(f"Signature: {signed[HEADER_FIELDS_SIZE:HEADER_FIELDS_SIZE + SIGNATURE_SIZE].hex()}")
    print(f"Header:    {HEADER_SIZE} bytes")
    print("Flash at:  0x08020000 (firmware starts at 0x08020400)")


if __name__ == "__main__":
    main()
