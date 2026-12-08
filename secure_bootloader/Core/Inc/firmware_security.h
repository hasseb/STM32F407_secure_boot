/*
 * firmware_security.h
 *
 *  Created on: 8 Dec 2026
 *      Author: hasseb
 */

#ifndef FIRMWARE_SECURITY_H
#define FIRMWARE_SECURITY_H

#include <stdint.h>

/* Dedicated OTP blocks 14-15: 0x1FFF79C0-0x1FFF79FF. Never relocate after use. */
#define FIRMWARE_SECURITY_MAX_VERSION 512U

/*
 * Call only after authenticating the header and complete image, with DFU inactive.
 * Accept equal versions, reject downgrades, and permanently advance OTP before boot.
 * Returns 1 on success, 0 on invalid OTP, unsupported version, or programming error.
 * OTP must initially be erased. Lock bytes are never programmed by this module.
 */
int firmware_security_accept_version(uint16_t security_version);

#endif /* FIRMWARE_SECURITY_H */
