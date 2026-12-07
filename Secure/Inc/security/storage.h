#ifndef STORAGE_H
#define STORAGE_H

#include <stdint.h>
#include "security/pin_auth.h"

#define STORAGE_PAGE_A_START  0x081C0000u
#define STORAGE_PAGE_A_END    0x081E0000u
#define STORAGE_PAGE_B_START  0x081E0000u
#define STORAGE_PAGE_B_END    0x08200000u

typedef struct {
    uint32_t page_start;
    uint32_t page_end;
    uint32_t next_free;
} flash_storage_t;

pin_store_result_t storage_load(void* user, uint8_t* attempts_remaining);
int storage_save(void *user, uint8_t value);

#endif
