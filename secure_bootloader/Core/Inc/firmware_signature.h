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

/* ECDSA P-256 public key, uncompressed X||Y (from signing script) */
static const uint8_t firmware_public_key[64] = {
    0x96, 0xCB, 0xD2, 0x4D, 0x23, 0xFC, 0xAA, 0xA8,
    0x17, 0x3A, 0x41, 0x02, 0x16, 0x65, 0xA2, 0xD1,
    0x9C, 0xA9, 0xFF, 0x93, 0xC8, 0x80, 0xE4, 0xC0,
    0x89, 0x8E, 0x8D, 0xE6, 0x39, 0x3E, 0x3A, 0x3D,
    0xA4, 0xFE, 0x2E, 0x7E, 0x14, 0x0A, 0x0C, 0x8C,
    0xDE, 0x75, 0xED, 0x31, 0x2A, 0xC3, 0x3A, 0xD0,
    0x57, 0xFF, 0xE8, 0xD9, 0x90, 0x89, 0xA1, 0x11,
    0x6D, 0xE3, 0xFC, 0x64, 0xC3, 0x49, 0xBE, 0xF7
};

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
