#ifndef FLASH_H
#define FLASH_H

#include <stdint.h>

int hal_flash_erase_sector(uint8_t sector);
int hal_flash_program_word(uint32_t addr, uint32_t value);


#endif