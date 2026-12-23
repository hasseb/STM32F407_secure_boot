#!/usr/bin/env python3
"""
Sign the example_application firmware image.

Reads example_application/Release/example_application.bin, prepends a header
and writes example_application/Release/example_application_signed.bin. Flash
the signed binary at 0x08020000; the firmware image starts at 0x08020200.

Header layout (little-endian, 0x200 bytes):
    offset  size  field
    0       4     magic            b"SECB"
    4       1     fw_version_major
    5       1     fw_version_minor
    6       2     security_version (uint16)
    8       4     image_length     length of the raw .bin in bytes
    12      64 or 256  signature   ECDSA P-256 raw r||s, or RSA-2048 PSS
    76 or 268          padding     0xFF up to offset 0x200

The signature covers header bytes 0..11 (magic, version, security version,
length) followed by the full firmware image. The padding is not signed.

Firmware version is parsed from example_application/Core/Inc/fw_version.h
(FW_VERSION_MAJOR/MINOR) unless given with --version. The security version
defaults to FW_SECURITY_VERSION in the same header and can be overridden with
--security-version. Increment it for each security release; rollback rejection
must be enforced by the bootloader.

Usage:
    python utils/sign_firmware.py --generate-key                    # RSA-2048/PSS (default)
    python utils/sign_firmware.py --generate-key --algorithm ecdsa  # ECDSA P-256
    python utils/sign_firmware.py                                   # sign with RSA
    python utils/sign_firmware.py --algorithm ecdsa                 # sign with ECDSA

Use --key <path> to choose the private key location. The signing algorithm and
key must match the bootloader's build-time configuration and public key.
"""

import argparse
import hashlib
import re
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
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
RSA_SIGNATURE_SIZE = 256
HEADER_FIELDS_SIZE = struct.calcsize(HEADER_FMT)
HEADER_SIZE = 0x200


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


def generate_key(key_path: Path, algorithm: str = "rsa") -> None:
    if key_path.exists():
        sys.exit(f"error: {key_path} already exists, refusing to overwrite")
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if algorithm == "rsa":
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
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
    if isinstance(public_key, rsa.RSAPublicKey):
        raw = public_key.public_numbers().n.to_bytes(RSA_SIGNATURE_SIZE, "big")
        key_description = "RSA-2048 modulus, big-endian; exponent 65537"
    else:
        raw = public_key.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )[1:]
        key_description = "ECDSA P-256 public key, uncompressed X||Y"
    c_array = ",\n".join(
        "    " + ", ".join(f"0x{b:02X}" for b in raw[i : i + 8])
        for i in range(0, len(raw), 8)
    )
    pub_c_path = key_path.with_name("public_key.h")
    pub_c_path.write_text(
        "#ifndef PUBLIC_KEY_H\n#define PUBLIC_KEY_H\n\n#include <stdint.h>\n\n"
        f"/* {key_description} */\n"
        f"static const uint8_t firmware_public_key[{len(raw)}] = {{\n{c_array}\n}};\n\n"
        "#endif /* PUBLIC_KEY_H */\n"
    )
    print(f"Private key: {key_path}  (keep secret, do not commit)")
    print(f"Public key:  {pub_pem_path}")
    print(f"C header:    {pub_c_path}")


def load_private_key(
    key_path: Path, algorithm: str = "rsa"
) -> ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey:
    if not key_path.exists():
        sys.exit(f"error: key {key_path} not found (create one with --generate-key)")
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if algorithm == "rsa":
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != 2048 or (
            key.public_key().public_numbers().e != 65537
        ):
            sys.exit("error: key must be RSA-2048 with public exponent 65537")
    elif not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
            key.curve, ec.SECP256R1):
        sys.exit("error: key must be an ECDSA P-256 (secp256r1) private key")
    return key


def sign_image(
    image: bytes,
    version: tuple[int, int],
    security_version: int,
    key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey,
) -> bytes:
    header = struct.pack(
        HEADER_FMT, MAGIC, version[0], version[1], security_version, len(image)
    )
    if isinstance(key, rsa.RSAPrivateKey):
        if key.key_size != 2048 or key.public_key().public_numbers().e != 65537:
            raise ValueError("key must be RSA-2048 with public exponent 65537")
        pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
        signature = key.sign(header + image, pss, hashes.SHA256())
        key.public_key().verify(signature, header + image, pss, hashes.SHA256())
    else:
        der_sig = key.sign(header + image, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        key.public_key().verify(
            encode_dss_signature(r, s), header + image, ec.ECDSA(hashes.SHA256())
        )
    header_padding = b"\xff" * (HEADER_SIZE - HEADER_FIELDS_SIZE - len(signature))
    return header + signature + header_padding + image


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
    parser.add_argument("--algorithm", choices=("ecdsa", "rsa"), default="rsa",
                        help="signature algorithm (default: rsa)")
    parser.add_argument("--generate-key", action="store_true",
                        help="generate a new key pair at --key and exit")
    args = parser.parse_args()

    if args.generate_key:
        generate_key(args.key, args.algorithm)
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
    key = load_private_key(args.key, args.algorithm)
    signed = sign_image(image, version, security_version, key)

    output = args.output or args.input.with_name(args.input.stem + "_signed.bin")
    output.write_bytes(signed)

    print(f"Input:     {args.input}")
    print(f"Output:    {output}")
    print(f"Version:   {version[0]}.{version[1]}")
    print(f"Security:  {security_version}")
    print(f"Length:    {len(image)} bytes")
    print(f"SHA-256:   {hashlib.sha256(image).hexdigest()}")
    signature_size = RSA_SIGNATURE_SIZE if args.algorithm == "rsa" else SIGNATURE_SIZE
    print(f"Signature: {signed[HEADER_FIELDS_SIZE:HEADER_FIELDS_SIZE + signature_size].hex()}")
    print(f"Header:    {HEADER_SIZE} bytes")
    print("Flash at:  0x08020000 (firmware starts at 0x08020200)")


if __name__ == "__main__":
    main()
