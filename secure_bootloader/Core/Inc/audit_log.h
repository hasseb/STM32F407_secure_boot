/*
 * audit_log.h
 *
 *  Created on: 8 Dec 2026
 *      Author: hasseb
 *
 * Audit log implementation using OTP (One-Time Programmable) flash memory.
 * Each bit in OTP corresponds to one audit event. When an event occurs,
 * the corresponding bit is cleared (programmed to 0), creating a permanent
 * record of events that have occurred.
 */

#ifndef INC_AUDIT_LOG_H_
#define INC_AUDIT_LOG_H_

#include <stdint.h>
#include <stdbool.h>

/* Audit event types - each event occupies one bit in OTP memory */
typedef enum
{
    AUDIT_EVENT_FIRMWARE_AUTH_FAILED = 0,        /* Firmware authentication failed */
    AUDIT_EVENT_FIRMWARE_SECURITY_DOWNGRADE = 1, /* Firmware security downgrade attempted */
    AUDIT_EVENT_SIGNATURE_INVALID = 2,           /* Firmware signature invalid */
    AUDIT_EVENT_MAX = 3                          /* Maximum event value (reserved) */
} audit_event_t;

/* Log an audit event by clearing the corresponding OTP bit */
bool audit_log_event(audit_event_t event);

/* Check if an event has been logged (bit cleared) */
bool audit_log_is_event_logged(audit_event_t event);

/* Get raw OTP audit data for external inspection */
void audit_log_get_data(uint8_t *buffer, uint32_t *length);

/* Print audit log status to console */
void audit_log_print_status(void);

#endif /* INC_AUDIT_LOG_H_ */
