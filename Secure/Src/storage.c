#include <stdint.h>
#include "security/pin_auth.h"
#include "drivers/flash.h"
#include "security/storage.h"

#define STORAGE_MAGIC 0xC0DEu

#define STORAGE_EMPTY_WORD    0xFFFFFFFFu

#define STORAGE_SECTOR_A  22u
#define STORAGE_SECTOR_B  23u

// record = [MAGIC][value][~value]
static uint32_t storage_encode(uint8_t value)
{
    uint32_t record = 0u;
    record |= STORAGE_MAGIC << 16;
    record |= value << 8;
    record |= ~(value) & 0xFF;

    return record;
}

static int storage_decode(uint32_t record, uint8_t *value)
{
    uint16_t magic = (uint16_t)(record >> 16);
    uint8_t counter = (uint8_t)((record >> 8) & 0xFFu);
    uint8_t controle = (uint8_t)(record & 0xFFu);

    if (magic != STORAGE_MAGIC)
    {
        return 0;
    }

    /* Check 2: controle must be the exact inverse of counter.
     * counter ^ ~counter = 0xFF. Rejects a torn write (e.g. 0xC0DE04FF). */
    if ((uint8_t)(counter ^ controle) != 0xFFu)
    {
        return 0;
    }

    *value = counter;
    return 1;
}

static uint32_t storage_scan_page(uint32_t start, uint32_t end, uint8_t *last_value,
                                    uint32_t* next_free)
{
    uint32_t count = 0u;
    *next_free = end;
    for (uint32_t addr = start; addr < end ; addr+=4)
    {
        uint32_t word = *(const volatile uint32_t *)addr;
        if (word == STORAGE_EMPTY_WORD)
        {
            *next_free = addr;
            break;
        }

        if (storage_decode(word, last_value) != 0)
            count++;
    }

    return count;
}

pin_store_result_t storage_load(void* user, uint8_t* attempts_remaining)
{
    flash_storage_t *storage = user;
    uint8_t value_a = 0u;
    uint8_t value_b = 0u;
    uint32_t free_a, free_b;

    uint32_t count_a = storage_scan_page(STORAGE_PAGE_A_START, STORAGE_PAGE_A_END,
                                            &value_a, &free_a);
    uint32_t count_b = storage_scan_page(STORAGE_PAGE_B_START, STORAGE_PAGE_B_END,
                                            &value_b, &free_b);

    if (count_a == 0u && count_b == 0u)
    {
        storage->page_start = STORAGE_PAGE_A_START;
        storage->page_end   = STORAGE_PAGE_A_END;
        storage->next_free  = free_a;
        return PIN_STORE_NOT_FOUND;
    }   

    /* Case 2: A is empty -> B is the active page. */
    if (count_a == 0u)
    {
        storage->page_start = STORAGE_PAGE_B_START;
        storage->page_end   = STORAGE_PAGE_B_END;
        storage->next_free  = free_b;
        *attempts_remaining = value_b;
        return PIN_STORE_OK;
    }

    /* Case 3: B is empty -> A is the active page. */
    if (count_b == 0u)
    {
        storage->page_start = STORAGE_PAGE_A_START;
        storage->page_end   = STORAGE_PAGE_A_END;
        storage->next_free  = free_a;
        *attempts_remaining = value_a;
        return PIN_STORE_OK;
    }
    
    /* Case 4: both pages hold records -> power was cut during the A/B copy.
     * Active page = the one with FEWER records (the fresh copy). */
    if (count_a > count_b)
    {
        storage->page_start = STORAGE_PAGE_B_START;
        storage->page_end   = STORAGE_PAGE_B_END;
        storage->next_free  = free_b;
    }
    else
    {
        storage->page_start = STORAGE_PAGE_A_START;
        storage->page_end   = STORAGE_PAGE_A_END;
        storage->next_free  = free_a;
    }

    /* Fail closed: if the two copies disagree, keep the SMALLER value.
     * Never give the attacker more tries than one of the copies says. */
    if (value_a < value_b)
    {
        *attempts_remaining = value_a;
    }
    else
    {
        *attempts_remaining = value_b;
    }

    return PIN_STORE_OK;
}

/* Returns non-zero on success, 0 on failure (pin_auth convention).
 * WARNING: the flash driver uses the OPPOSITE convention (0 = success). */
int storage_save(void *user, uint8_t value)
{
    flash_storage_t *storage = user;
    uint32_t record = storage_encode(value);

    if (storage->next_free < storage->page_end)
    {
        uint32_t addr = storage->next_free;
        // we advance before writing to flash
        // because even though une ecriture raté a peut
        // etre mis des queliqes bits a 0
        storage->next_free += 4u;

        /* Never ignore the result (CWE-252): if the write failed, the
         * decrement is NOT persisted, so pin_auth must not compare the PIN. */
        if (hal_flash_program_word(addr, record) != 0)
        {
            return 0;
        }
        return 1;
    }

    /* Page full: A/B switch 
     * Fail closed: report an error so pin_auth locks the card. */
    uint8_t old_sector, new_sector;
    uint32_t new_start, new_end;

    if (storage->page_start == STORAGE_PAGE_A_START)
    {
        // Page A is full
        old_sector = STORAGE_SECTOR_A;
        new_sector = STORAGE_SECTOR_B;
        new_start  = STORAGE_PAGE_B_START;
        new_end    = STORAGE_PAGE_B_END;
    }
    else
    {
        old_sector = STORAGE_SECTOR_B;
        new_sector = STORAGE_SECTOR_A;
        new_start  = STORAGE_PAGE_A_START;
        new_end    = STORAGE_PAGE_A_END;
    }

    // clear new page
    if(hal_flash_erase_sector(new_sector) != 0)
        return 0 ;
    
    // write record to new start 
    if(hal_flash_program_word(new_start, record) != 0)
        return 0;
    
    storage->page_start = new_start;
    storage->page_end   = new_end;
    storage->next_free  = new_start + 4u;

    if(hal_flash_erase_sector(old_sector) != 0)
        return 0;

    return 1;
}

