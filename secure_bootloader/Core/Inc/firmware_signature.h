/*
 * firmware_signature.h
 *
 *  Created on: 8 Dec 2026
 *      Author: hasseb
 */

#ifndef FIRMWARE_SIGNATURE_H
#define FIRMWARE_SIGNATURE_H

#include <stdint.h>
#include <stddef.h>

/* ECDSA P-256 public key, uncompressed X||Y (from utils/keys/public_key.h).
 * Paste your own key here and remove the #error, see "Firmware signing keys" in README.md. */
#error "Firmware public key not set, see Firmware signing keys in README.md"
static const uint8_t firmware_public_key[64] = { 0 };

/* Header structure matching the Python signing script */
typedef struct {
    uint32_t magic;
    uint8_t  fw_version_major;
    uint8_t  fw_version_minor;
    uint16_t fw_security_version;
    uint32_t image_length;
} firmware_header_t;

/* Firmware signature verification */
typedef struct {
    uint32_t app_base_addr;   /* base address of firmware (e.g., 0x08020000) */
    uint32_t header_offset;   /* offset to header (usually 0) */
    uint32_t signature_offset;/* offset to signature in header (12 bytes) */
    uint32_t header_size;     /* total header size (0x400 bytes) */
} signature_params_t;

/**
 * @brief Authenticate firmware and enforce/advance the OTP security version.
 * Must be called with DFU inactive. A successful call can permanently program OTP.
 * @param app_base_addr Base address of the firmware (e.g., 0x08010000)
 * @param header_size   Size of header containing signature (typically 0x400)
 * @return 1 if authenticated and accepted by OTP policy, 0 otherwise
 */
int firmware_verify_signature(uint32_t app_base_addr, uint32_t header_size);

#endif /* FIRMWARE_SIGNATURE_H */
