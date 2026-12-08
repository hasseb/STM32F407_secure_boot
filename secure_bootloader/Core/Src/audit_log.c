/*
 * audit_log.c
 *
 *  Created on: 8 Dec 2026
 *      Author: hasseb
 *
 * Audit log implementation using OTP (One-Time Programmable) flash memory.
 */

#include "audit_log.h"
#include "stm32f4xx_hal.h"
#include <stdio.h>

/* OTP configuration - dedicate OTP blocks 12-13 for audit log (before security version in blocks 14-15) */
#define OTP_BLOCK_SIZE 32U
#define OTP_AUDIT_FIRST_BLOCK 12U
#define OTP_AUDIT_BLOCK_COUNT 2U
#define OTP_AUDIT_BASE (FLASH_OTP_BASE + OTP_AUDIT_FIRST_BLOCK * OTP_BLOCK_SIZE)
#define OTP_AUDIT_SIZE (OTP_AUDIT_BLOCK_COUNT * OTP_BLOCK_SIZE)
#define OTP_AUDIT_LOCK_BASE (FLASH_OTP_BASE + 512U)

/* Event names for console output */
static const char *audit_event_names[] = {
    "FIRMWARE_AUTH_FAILED",
    "FIRMWARE_SECURITY_DOWNGRADE",
    "SIGNATURE_INVALID",
    "RESERVED"
};

bool audit_log_event(audit_event_t event)
{
    if (event >= AUDIT_EVENT_MAX) {
        printf("ERROR: Invalid audit event %u\n", event);
        return false;
    }

    /* Calculate OTP byte and bit position */
    uint32_t byte_offset = event / 8U;
    uint8_t bit_position = event % 8U;

    if (byte_offset >= OTP_AUDIT_SIZE) {
        printf("ERROR: Audit event %u exceeds OTP capacity\n", event);
        return false;
    }

    uint32_t address = OTP_AUDIT_BASE + byte_offset;
    volatile uint8_t *otp_byte = (volatile uint8_t *)address;
    uint8_t current_value = *otp_byte;

    /* Check if event is already logged */
    if ((current_value & (1U << bit_position)) == 0U) {
        printf("Audit: %s already logged\n", audit_event_names[event]);
        return true;
    }

    /* Clear the bit to log the event */
    uint8_t new_value = current_value & ~(1U << bit_position);

    if (HAL_FLASH_Unlock() != HAL_OK) {
        printf("ERROR: Cannot unlock flash for audit log\n");
        return false;
    }

    __HAL_FLASH_CLEAR_FLAG(FLASH_FLAG_EOP | FLASH_FLAG_OPERR | FLASH_FLAG_WRPERR |
                           FLASH_FLAG_PGAERR | FLASH_FLAG_PGPERR | FLASH_FLAG_PGSERR);

    if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_BYTE, address, new_value) != HAL_OK) {
        printf("ERROR: OTP programming failed for audit event %u (flash error=0x%08lx)\n",
               event, (unsigned long)HAL_FLASH_GetError());
        HAL_FLASH_Lock();
        return false;
    }

    /* Verify the write */
    if (*otp_byte != new_value) {
        printf("ERROR: Audit OTP readback failed for event %u\n", event);
        HAL_FLASH_Lock();
        return false;
    }

    if (HAL_FLASH_Lock() != HAL_OK) {
        printf("ERROR: Cannot relock flash after audit log update\n");
        return false;
    }

    printf("Audit: %s\n", audit_event_names[event]);
    return true;
}

bool audit_log_is_event_logged(audit_event_t event)
{
    if (event >= AUDIT_EVENT_MAX) {
        return false;
    }

    uint32_t byte_offset = event / 8U;
    uint8_t bit_position = event % 8U;

    if (byte_offset >= OTP_AUDIT_SIZE) {
        return false;
    }

    const volatile uint8_t *otp = (const volatile uint8_t *)OTP_AUDIT_BASE;
    uint8_t value = otp[byte_offset];

    /* Event is logged if bit is cleared (0) */
    return (value & (1U << bit_position)) == 0U;
}

void audit_log_get_data(uint8_t *buffer, uint32_t *length)
{
    if (buffer == NULL || length == NULL) {
        return;
    }

    const volatile uint8_t *otp = (const volatile uint8_t *)OTP_AUDIT_BASE;
    uint32_t copy_length = OTP_AUDIT_SIZE;

    if (*length < copy_length) {
        copy_length = *length;
    }

    for (uint32_t i = 0; i < copy_length; ++i) {
        buffer[i] = otp[i];
    }

    *length = copy_length;
}

void audit_log_print_status(void)
{
    printf("\n=== Audit Log Status ===\n");
    printf("OTP Location: 0x%08lx (blocks %u-%u)\n",
           (unsigned long)OTP_AUDIT_BASE,
           OTP_AUDIT_FIRST_BLOCK,
           OTP_AUDIT_FIRST_BLOCK + OTP_AUDIT_BLOCK_COUNT - 1);
    printf("\nLogged Events:\n");

    uint32_t event_count = 0;
    for (audit_event_t event = AUDIT_EVENT_FIRMWARE_AUTH_FAILED; event < AUDIT_EVENT_MAX; ++event) {
        if (audit_log_is_event_logged(event)) {
            printf("  [%2u] %s\n", event, audit_event_names[event]);
            event_count++;
        }
    }

    if (event_count == 0) {
        printf("  No events logged\n");
    }

    printf("\nRaw OTP Data (hex):\n  ");
    const volatile uint8_t *otp = (const volatile uint8_t *)OTP_AUDIT_BASE;
    for (uint32_t i = 0; i < OTP_AUDIT_SIZE; ++i) {
        printf("%02X ", otp[i]);
        if ((i + 1) % 16 == 0) {
            printf("\n  ");
        }
    }
    printf("\n");
}
