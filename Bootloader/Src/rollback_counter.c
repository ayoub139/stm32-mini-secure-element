#include "rollback_counter.h"
#include  <stddef.h>

#define REG32(addr) (*(volatile uint32_t *)(addr))


#define FLASH_BASE 0x40023C00u

#define FLASH_KEYR     REG32(FLASH_BASE + 0x04)
#define FLASH_SR       REG32(FLASH_BASE + 0x0C)
#define FLASH_CR       REG32(FLASH_BASE + 0x10)

#define FLASH_SR_BSY   (1u << 16)
#define FLASH_CR_PG    (1u <<  0)
#define FLASH_CR_LOCK  (1u << 31)

#define FLASH_KEY1  0x45670123u
#define FLASH_KEY2  0xCDEF89ABu

#define FLASH_CR_PSIZE_Pos  8u
#define FLASH_CR_PSIZE_Msk  (0x3u << FLASH_CR_PSIZE_Pos)
#define FLASH_CR_PSIZE_X8   (0x0u << FLASH_CR_PSIZE_Pos)
#define FLASH_SR_ERRORS     ((1u << 1) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7))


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

/* whitelist: true only for OTP block 0 (0x1FFF7800-0x1FFF781F).
 * everything else is refused, lock bytes (0x1FFF7A00) included. */
static int otp_addr_is_allowed(uint32_t addr)
{
    return (addr >= OTP_BLOCK0) && (addr < OTP_BLOCK0 + OTP_COUNTER_LEN);
}

static int otp_burn_byte(uint32_t addr)
{
    int result = 0;
    if(!otp_addr_is_allowed(addr))
    {
        result = -1;
    }
    else
    {
        if (*(volatile uint8_t *)addr != 0xFFu)
        {
            result = -1;
        }
        else
        {
            flash_unlock();
            while((FLASH_SR & FLASH_SR_BSY) != 0) {};
            FLASH_SR = FLASH_SR_ERRORS;
            FLASH_CR = (FLASH_CR & ~FLASH_CR_PSIZE_Msk) | FLASH_CR_PSIZE_X8;
            FLASH_CR |= FLASH_CR_PG;
            *(volatile uint8_t *)addr = 0x00u;
            while((FLASH_SR & FLASH_SR_BSY) != 0) {};
            if((FLASH_SR & FLASH_SR_ERRORS) != 0)
                result = -1;
            FLASH_CR &= ~FLASH_CR_PG;
            flash_lock();
            // read after write 
            if (*(volatile uint8_t *)addr != 0x00u)
                result = -1;
        }  
    }

    return result;
}


uint32_t rollback_counter_read(void)
{
    uint8_t byte;
    uint32_t counter = 0;
    for(size_t i = 0; i < OTP_COUNTER_LEN; i++)
    {
        byte = *(volatile uint8_t *)(OTP_BLOCK0+i);
        if (byte != 0xFFu)
        {
            counter++;
        }
    }
    return counter;
}

int rollback_counter_increase_to(uint32_t version)
{
    if (version > OTP_COUNTER_LEN)
    {
        return -1;
    }
    while(rollback_counter_read() < version)
    {
        for (uint32_t i  = 0; i < OTP_COUNTER_LEN; i++)
        {
            if(*(volatile uint8_t *)(OTP_BLOCK0 + i) == 0xFFu)
            {
                if(otp_burn_byte(OTP_BLOCK0 + i) != 0)
                    return -1;
                
                break;
            }
        }
    }

    return 0;
}
