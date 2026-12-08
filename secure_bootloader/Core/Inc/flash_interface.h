/*
 * flash_interface.h
 *
 *  Created on: 4 Dec 2026
 *      Author: hasseb
 */

#ifndef INC_FLASH_INTERFACE_H_
#define INC_FLASH_INTERFACE_H_

#include <stdbool.h>
#include <stdint.h>

void FLASH_init(void);
bool FLASH_erase_sector(int address);
bool FLASH_write(uint8_t *src, uint8_t *dest, uint32_t len);

#endif /* INC_FLASH_INTERFACE_H_ */
