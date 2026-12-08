/*
 * firmware_security.c
 *
 *  Created on: 8 Dec 2026
 *      Author: hasseb
 */

#include "firmware_security.h"
#include "stm32f4xx_hal.h"
#include "audit_log.h"
#include <stdio.h>

#define OTP_BLOCK_SIZE 32U
#define OTP_FIRST_BLOCK 14U
#define OTP_BLOCK_COUNT 2U
#define OTP_COUNTER_BASE (FLASH_OTP_BASE + OTP_FIRST_BLOCK * OTP_BLOCK_SIZE)
#define OTP_LOCK_BASE (FLASH_OTP_BASE + 512U)

static int read_security_version(uint16_t *version)
{
    const volatile uint8_t *otp = (const volatile uint8_t *)OTP_COUNTER_BASE;
    uint16_t count = 0;
    int found_one = 0;

    /* A valid counter is the number of cleared bits, least-significant bit first. */
    for (uint32_t i = 0; i < OTP_BLOCK_COUNT * OTP_BLOCK_SIZE; ++i) {
        uint8_t value = otp[i];
        for (uint32_t bit = 0; bit < 8U; ++bit) {
            if ((value & (1U << bit)) != 0U) {
                found_one = 1;
            } else if (found_one) {
                printf("  ERROR: Invalid OTP security counter at byte %lu\n",
                       (unsigned long)i);
                return 0;
            } else {
                ++count;
            }
        }
    }

    *version = count;
    return 1;
}

int firmware_security_accept_version(uint16_t security_version)
{
    uint16_t current_version;
    int success = 1;

    if (security_version > FIRMWARE_SECURITY_MAX_VERSION) {
        printf("  ERROR: Security version %u exceeds OTP capacity %u\n",
               security_version, FIRMWARE_SECURITY_MAX_VERSION);
        return 0;
    }
    if (!read_security_version(&current_version)) {
        return 0;
    }

    printf("  Security version: image=%u, OTP=%u\n", security_version, current_version);
    if (security_version < current_version) {
        audit_log_event(AUDIT_EVENT_FIRMWARE_SECURITY_DOWNGRADE);
        printf("  ERROR: Firmware security downgrade rejected\n");
        return 0;
    }
    if (security_version == current_version) {
        return 1;
    }

    const volatile uint8_t *locks = (const volatile uint8_t *)OTP_LOCK_BASE;
    for (uint32_t block = current_version / (OTP_BLOCK_SIZE * 8U);
         block <= (security_version - 1U) / (OTP_BLOCK_SIZE * 8U); ++block) {
        if (locks[OTP_FIRST_BLOCK + block] != 0xFFU) {
            printf("  ERROR: OTP block %lu is locked\n",
                   (unsigned long)(OTP_FIRST_BLOCK + block));
            return 0;
        }
    }

    if (HAL_FLASH_Unlock() != HAL_OK) {
        printf("  ERROR: Cannot unlock flash for OTP security counter\n");
        return 0;
    }
    __HAL_FLASH_CLEAR_FLAG(FLASH_FLAG_EOP | FLASH_FLAG_OPERR | FLASH_FLAG_WRPERR |
                           FLASH_FLAG_PGAERR | FLASH_FLAG_PGPERR | FLASH_FLAG_PGSERR);

    while (current_version < security_version) {
        uint32_t address = OTP_COUNTER_BASE + current_version / 8U;
        volatile uint8_t *byte = (volatile uint8_t *)address;
        uint8_t value = (uint8_t)(*byte & ~(1U << (current_version % 8U)));

        /* One new bit per write bounds an interrupted advance to one version step. */
        if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_BYTE, address, value) != HAL_OK) {
            printf("  ERROR: OTP programming failed (flash error=0x%08lx)\n",
                   (unsigned long)HAL_FLASH_GetError());
            success = 0;
            break;
        }
        if (*byte != value) {
            printf("  ERROR: OTP security counter readback failed\n");
            success = 0;
            break;
        }
        ++current_version;
    }

    if (HAL_FLASH_Lock() != HAL_OK) {
        printf("  ERROR: Cannot relock flash after OTP security counter update\n");
        success = 0;
    }
    if (!success || !read_security_version(&current_version)) {
        return 0;
    }
    if (current_version != security_version) {
        printf("  ERROR: OTP security counter does not match requested version\n");
        return 0;
    }

    printf("  OTP security counter advanced to %u\n", current_version);
    return 1;
}
