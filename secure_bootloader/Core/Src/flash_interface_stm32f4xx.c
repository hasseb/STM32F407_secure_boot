/*
 * flash_interface_stm32f4xx.c
 *
 *  Created on: 4 Dec 2026
 *      Author: hasseb
 */

#include "flash_interface.h"

#include "stm32f4xx_hal.h"

#define FLASH_SIZE (512 * 1024) // 512 KB flash
#define BOOTLOADER_SIZE (128 * 1024) // 128 KB bootloader
#define FLASH_SECTOR_COUNT 8

static bool s_sector_erased[FLASH_SECTOR_COUNT];

static uint32_t s_sector_size[FLASH_SECTOR_COUNT];

/**
 * @brief  Initialize the flash interface.
 */
void FLASH_init(void)
{
    for (int i = 0; i < FLASH_SECTOR_COUNT; i++)
    {
        s_sector_erased[i] = false;
        switch (i)
        {
            case 0:
            case 1:
            case 2:
            case 3:
                s_sector_size[i] = 16 * 1024; // 16 KB
                break;
            case 4:
                s_sector_size[i] = 64 * 1024; // 64 KB
                break;
            case 5:
            case 6:
            case 7:
                s_sector_size[i] = 128 * 1024; // 128 KB
                break;
            default:
                s_sector_size[i] = 0;
                break;
        }
    }
}

/**
 * @brief  Erase a flash sector.
 * @param  address: The address within the sector to erase.
 * @retval true if the sector was successfully erased, false otherwise.
 */
bool FLASH_erase_sector(int address)
{
    if (address < FLASH_BASE + BOOTLOADER_SIZE || address >= FLASH_BASE + FLASH_SIZE)
    {
        return false;
    }

    int sector = -1;
    uint32_t sector_end_address = FLASH_BASE;
    for (int i = 0; i < FLASH_SECTOR_COUNT; i++)
    {
        sector_end_address += s_sector_size[i];
        if (address >= sector_end_address - s_sector_size[i] && address < sector_end_address)
        {
            sector = i;
            break;
        }
    }

    if (sector == -1)
    {
        return false;
    }

    if (s_sector_erased[sector])
    {
        return true;
    }

    // Unlock the flash for writing
    HAL_FLASH_Unlock();

    FLASH_EraseInitTypeDef erase_init;
    uint32_t sector_error;

    erase_init.TypeErase = FLASH_TYPEERASE_SECTORS;
    erase_init.VoltageRange = FLASH_VOLTAGE_RANGE_3;
    erase_init.Sector = sector;
    erase_init.NbSectors = 1;

    if (HAL_FLASHEx_Erase(&erase_init, &sector_error) == HAL_OK)
    {
        s_sector_erased[sector] = true;
        HAL_FLASH_Lock();
        return true;
    }

    HAL_FLASH_Lock();

    return false;
}

/**
 * @brief  Write data to flash.
 * @param  src: Pointer to the source data.
 * @param  dest: Pointer to the destination address in flash.
 * @param  len: Length of the data to write.
 * @retval true if the write was successful, false otherwise.
 */
bool FLASH_write(uint8_t *src, uint8_t *dest, uint32_t len)
{
    // Check that the destination address and length are valid
    if (dest == NULL || src == NULL || len == 0)
    {
        return false;
    }
    // Don't allow writing to the bootloader region
    else if ((uint32_t)dest < FLASH_BASE + BOOTLOADER_SIZE || (uint32_t)dest + len > FLASH_BASE + FLASH_SIZE)
    {
        return false;
    }

    // Unlock the flash for writing
    HAL_FLASH_Unlock();
    
    // Erase all application firmware sectors if not erased
    for (int i = 5; i < FLASH_SECTOR_COUNT; i++)
    {
        if (!s_sector_erased[i])
        {
            FLASH_EraseInitTypeDef erase_init;
            uint32_t sector_error;

            erase_init.TypeErase = FLASH_TYPEERASE_SECTORS;
            erase_init.VoltageRange = FLASH_VOLTAGE_RANGE_3;
            erase_init.Sector = i;
            erase_init.NbSectors = 1;

            if (HAL_FLASHEx_Erase(&erase_init, &sector_error) == HAL_OK)
            {
                s_sector_erased[i] = true;
            }
        }
    }

    // Write the data to flash
    for (uint32_t i = 0; i < len; i++)
    {
        if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_BYTE, (uint32_t)(dest + i), src[i]) != HAL_OK)
        {
            HAL_FLASH_Lock();
            return false;
        }
    }
    
    HAL_FLASH_Lock();

    return true; // Return true if the write was successful, false otherwise
}
