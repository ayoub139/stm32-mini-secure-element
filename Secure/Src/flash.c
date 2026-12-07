#include "drivers/flash.h"
#include "drivers/reg.h"

#define FLASH_BASE 0x40023C00u

#define FLASH_KEYR     REG32(FLASH_BASE + 0x04)
#define FLASH_SR       REG32(FLASH_BASE + 0x0C)
#define FLASH_CR       REG32(FLASH_BASE + 0x10)

#define FLASH_SR_BSY   (1u << 16)
#define FLASH_CR_PG    (1u <<  0)
#define FLASH_CR_SER   (1u <<  1)
#define FLASH_CR_STRT (1u << 16)
#define FLASH_CR_LOCK  (1u << 31)

#define FLASH_KEY1  0x45670123u
#define FLASH_KEY2  0xCDEF89ABu

#define FLASH_CR_SNB_Pos    3u
#define FLASH_CR_SNB_Msk    (0x1Fu << FLASH_CR_SNB_Pos)
#define FLASH_CR_PSIZE_Pos  8u
#define FLASH_CR_PSIZE_Msk  (0x3u << FLASH_CR_PSIZE_Pos)
#define FLASH_CR_PSIZE_X32  (0x2u << FLASH_CR_PSIZE_Pos)
#define FLASH_SR_ERRORS     ((1u << 1) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7))
#define FLASH_STORAGE_SECTOR_A 22U
#define FLASH_STORAGE_SECTOR_B 23U
#define FLASH_STORAGE_SECTOR_A_SNB  0x1Au
#define FLASH_STORAGE_SECTOR_B_SNB  0x1Bu

#define FLASH_STORAGE_START_B  0x081E0000u
#define FLASH_STORAGE_END_B    0x08200000u

#define FLASH_STORAGE_START_A  0x081C0000u
#define FLASH_STORAGE_END_A    0x081E0000u  

static int sector_to_snb(uint8_t sector, uint32_t *snb)
{
    switch(sector)
    {
        case 22u: *snb = FLASH_STORAGE_SECTOR_A_SNB; return 0;
        case 23u: *snb = FLASH_STORAGE_SECTOR_B_SNB; return 0;
        default: return -1;
    }
}
static void flash_unlock()
{
    // based on the chip doc if try to unlock while chip is already 
    // unocked, the hardware considers it as an attack and it locks
    // the flash until next reset 
    if ((FLASH_CR & FLASH_CR_LOCK) != 0) 
    {
        FLASH_KEYR = FLASH_KEY1;
        FLASH_KEYR = FLASH_KEY2;
    } 
}

// we use lock function after each operation as a defensive programming 
static void flash_lock()
{
    FLASH_CR |= FLASH_CR_LOCK;
}

int hal_flash_erase_sector(uint8_t sector)
{
    uint32_t snb;
    if(sector_to_snb(sector, &snb) != 0)
        return -1;
    
    int result = 0;
    flash_unlock();
    while((FLASH_SR & FLASH_SR_BSY) != 0) {};
    FLASH_SR = FLASH_SR_ERRORS;
    FLASH_CR = ((FLASH_CR & ~FLASH_CR_PSIZE_Msk) | FLASH_CR_PSIZE_X32 );
    FLASH_CR = (FLASH_CR & ~FLASH_CR_SNB_Msk) | (snb << FLASH_CR_SNB_Pos);
    FLASH_CR |= FLASH_CR_SER;
    FLASH_CR |= FLASH_CR_STRT;
    while((FLASH_SR & FLASH_SR_BSY) != 0) {};
    if((FLASH_SR & FLASH_SR_ERRORS) != 0)
        result = -1;
    
    FLASH_CR &= ~FLASH_CR_SER;
    flash_lock();
    return result;
}

int hal_flash_program_word(uint32_t addr, uint32_t value)
{
    int result = 0;
    //Least privilege: only aligned 32-bit words inside the storage sector.
    //END is exclusive and we write 4 bytes, so the last valid word is END - 4.
    if ((addr < FLASH_STORAGE_START_A) || (addr > (FLASH_STORAGE_END_B - 4u))
        || ((addr & 0x3u) != 0u))
    {
        return -1;
    }

    flash_unlock();
    while((FLASH_SR & FLASH_SR_BSY) != 0) {};
    FLASH_SR = FLASH_SR_ERRORS;
    FLASH_CR = ((FLASH_CR & ~FLASH_CR_PSIZE_Msk) | FLASH_CR_PSIZE_X32);
    FLASH_CR |= FLASH_CR_PG;
    *(volatile uint32_t*)addr = value;
    while((FLASH_SR & FLASH_SR_BSY) != 0) {};
    if((FLASH_SR & FLASH_SR_ERRORS) != 0)
        result = -1;
    
    FLASH_CR &= ~FLASH_CR_PG;
    flash_lock();
    // read-after-write verify
    if(*(volatile uint32_t*)addr != value)
        result = -1;

    return result;
}
