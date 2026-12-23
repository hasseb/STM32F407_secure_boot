/*
 * firmware_signature.c
 *
 *  Created on: 8 Dec 2026
 *      Author: hasseb
 */

#include "firmware_signature.h"
#include "firmware_security.h"
#include "audit_log.h"
#if FIRMWARE_SIGNATURE_ALGORITHM == FIRMWARE_SIGNATURE_RSA
#include "mbedtls/rsa.h"
#else
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#endif
#include "mbedtls/sha256.h"
#include "mbedtls/bignum.h"
#include <string.h>
#include <stdio.h>

/* Magic number for firmware header */
#define FIRMWARE_MAGIC 0x42434553  /* "SECB" in little-endian */
#if FIRMWARE_SIGNATURE_ALGORITHM == FIRMWARE_SIGNATURE_RSA
#define SIGNATURE_SIZE 256
#else
#define SIGNATURE_SIZE 64
#endif
#define CHUNK_SIZE 4096             /* Chunk size for streaming verification (1KB) */

/* Static allocation for large mbedtls structures to avoid stack overflow */
#if FIRMWARE_SIGNATURE_ALGORITHM == FIRMWARE_SIGNATURE_RSA
static mbedtls_rsa_context static_rsa;
#else
static mbedtls_ecp_group static_grp;
static mbedtls_ecp_point static_Q;
static mbedtls_mpi static_r, static_s;
#endif
static mbedtls_sha256_context static_sha_ctx;

/**
 * @brief Read little-endian 32-bit value from memory
 */
static uint32_t read_u32_le(const uint8_t *data) {
    return ((uint32_t)data[0]) |
           ((uint32_t)data[1] << 8) |
           ((uint32_t)data[2] << 16) |
           ((uint32_t)data[3] << 24);
}

/**
 * @brief Authenticate firmware, then enforce and advance the OTP security counter.
 * Uses streaming SHA-256 to avoid allocating large buffers
 * @param app_base_addr Base address of the firmware (e.g., 0x08010000)
 * @param header_size   Size of header containing signature (typically 0x200)
 * @return 1 if authenticated and accepted by OTP policy, 0 otherwise
 */
int firmware_verify_signature(uint32_t app_base_addr, uint32_t header_size)
{
    const uint8_t *header_ptr = (const uint8_t *)app_base_addr;
    const uint8_t *firmware_ptr = header_ptr + header_size;
    uint8_t signature[SIGNATURE_SIZE];
    uint8_t header_data[12];  /* magic + major + minor + security version + length */
    uint8_t hash[32];
    uint32_t magic;
    uint32_t image_length;
    int ret;

    printf("Verifying firmware signature...\n");
    printf("  App base: 0x%08lx\n", app_base_addr);
    printf("  Header size: 0x%lx\n", header_size);

    /* Validate input parameters - prevent hard fault from invalid memory access */
    if (app_base_addr < 0x08000000 || app_base_addr > 0x0807FFFF) {
        printf("  ERROR: Invalid app_base_addr 0x%08lx (must be in flash range 0x08000000-0x0807FFFF)\n", 
               app_base_addr);
        return 0;
    }

    if (header_size < 12U + SIGNATURE_SIZE || header_size > 0x1000U ||
        header_size > 0x08080000U - app_base_addr) {
        printf("  ERROR: Invalid or out-of-flash header_size 0x%lx\n",
               header_size);
        return 0;
    }

    /* Read and validate magic number */
    magic = read_u32_le(header_ptr);
    if (magic != FIRMWARE_MAGIC) {
        printf("  ERROR: Invalid magic number 0x%08lx (expected 0x%08x)\n", 
               magic, FIRMWARE_MAGIC);
        return 0;
    }

    printf("  Magic: OK\n");

    /* Read firmware version */
    uint8_t version_major = header_ptr[4];
    uint8_t version_minor = header_ptr[5];
    printf("  Firmware version: %u.%u\n", version_major, version_minor);

    /* Read image length from header (little-endian at offset 8) */
    image_length = read_u32_le(header_ptr + 8);
    printf("  Image length: %lu bytes (0x%lx)\n", image_length, image_length);
    if (image_length < 8U || image_length > 0x08080000U - app_base_addr - header_size) {
        printf("  ERROR: Invalid or out-of-flash image length\n");
        return 0;
    }

    /* Prepare header data for signature verification (first 12 bytes) */
    memcpy(header_data, header_ptr, 12);

    /* Read signature from header (offset 12) */
    memcpy(signature, header_ptr + 12, SIGNATURE_SIZE);

    printf("  Signature (hex): ");
    for (int i = 0; i < 8; i++) {
        printf("%02X", signature[i]);
    }
    printf("... (truncated)\n");

    /* Initialize SHA-256 for streaming - use static context */
    mbedtls_sha256_init(&static_sha_ctx);
    mbedtls_sha256_starts(&static_sha_ctx, 0);  /* 0 = SHA-256 */

    /* Hash the 12-byte header */
    mbedtls_sha256_update(&static_sha_ctx, header_data, 12);

    /* Hash the firmware image in chunks */
    uint32_t bytes_hashed = 0;
    while (bytes_hashed < image_length) {
        uint32_t chunk_len = image_length - bytes_hashed;
        if (chunk_len > CHUNK_SIZE) {
            chunk_len = CHUNK_SIZE;
        }
        mbedtls_sha256_update(&static_sha_ctx, firmware_ptr + bytes_hashed, chunk_len);
        bytes_hashed += chunk_len;
    }

    /* Finalize hash */
    mbedtls_sha256_finish(&static_sha_ctx, hash);
    mbedtls_sha256_free(&static_sha_ctx);

    printf("  Streamed %lu bytes for hashing\n", 12 + image_length);

#if FIRMWARE_SIGNATURE_ALGORITHM == FIRMWARE_SIGNATURE_RSA
    {
        static const uint8_t exponent[] = { 0x01, 0x00, 0x01 };
        mbedtls_rsa_init(&static_rsa, MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256);
        ret = mbedtls_rsa_import_raw(&static_rsa,
                                     firmware_public_key, sizeof(firmware_public_key),
                                     NULL, 0, NULL, 0, NULL, 0,
                                     exponent, sizeof(exponent));
        if (ret == 0) {
            ret = mbedtls_rsa_complete(&static_rsa);
        }
        if (ret == 0) {
            ret = mbedtls_rsa_check_pubkey(&static_rsa);
        }
        if (ret == 0) {
            ret = mbedtls_rsa_rsassa_pss_verify_ext(
                &static_rsa, NULL, NULL, MBEDTLS_RSA_PUBLIC, MBEDTLS_MD_SHA256,
                sizeof(hash), hash, MBEDTLS_MD_SHA256, 32, signature);
        }
        mbedtls_rsa_free(&static_rsa);
    }
#else
    /* Initialize MPI and ECP structures for signature verification - use static allocation */
    mbedtls_ecp_group_init(&static_grp);
    mbedtls_ecp_point_init(&static_Q);
    mbedtls_mpi_init(&static_r);
    mbedtls_mpi_init(&static_s);

    /* Setup P-256 curve */
    ret = mbedtls_ecp_group_load(&static_grp, MBEDTLS_ECP_DP_SECP256R1);
    if (ret != 0) {
        printf("  ERROR: Failed to load P-256 curve (ret=%d)\n", ret);
        goto cleanup;
    }

    /* Parse signature: R and S are both big-endian, 32 bytes each */
    ret = mbedtls_mpi_read_binary(&static_r, signature, 32);
    if (ret != 0) {
        printf("  ERROR: Failed to parse signature R component\n");
        goto cleanup;
    }

    ret = mbedtls_mpi_read_binary(&static_s, signature + 32, 32);
    if (ret != 0) {
        printf("  ERROR: Failed to parse signature S component\n");
        goto cleanup;
    }

    /* Parse public key: X and Y are 32 bytes each, big-endian */
    /* Create buffer with 0x04 prefix for uncompressed point format */
    uint8_t pub_key_buffer[65];
    pub_key_buffer[0] = 0x04;
    memcpy(pub_key_buffer + 1, firmware_public_key, 64);
    
    ret = mbedtls_ecp_point_read_binary(&static_grp, &static_Q, pub_key_buffer, 65);
    if (ret != 0) {
        printf("  ERROR: Failed to parse public key\n");
        goto cleanup;
    }

    /* Set Z = 1 (point is in affine coordinates) */
    ret = mbedtls_mpi_lset(&static_Q.Z, 1);
    if (ret != 0) {
        printf("  ERROR: Failed to set public key Z coordinate\n");
        goto cleanup;
    }

    /* Verify ECDSA signature */
    ret = mbedtls_ecdsa_verify(&static_grp, hash, 32, &static_Q, &static_r, &static_s);

cleanup:
    mbedtls_ecp_group_free(&static_grp);
    mbedtls_ecp_point_free(&static_Q);
    mbedtls_mpi_free(&static_r);
    mbedtls_mpi_free(&static_s);
#endif

    if (ret == 0) {
        printf("  Signature verified successfully!\n");
        uint16_t security_version = (uint16_t)((uint16_t)header_data[6] |
                                              ((uint16_t)header_data[7] << 8));
        return firmware_security_accept_version(security_version);
    } else {
        audit_log_event(AUDIT_EVENT_SIGNATURE_INVALID);
        printf("  ERROR: Signature verification failed (ret=%d)\n", ret);
        return 0;
    }
}
