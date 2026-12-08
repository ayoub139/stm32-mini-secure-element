#include "firmware_header.h"

const firmware_header_t firmware_header __attribute__((section(".firmware_header"))) = {
    .magic = FIRMWARE_MAGIC,     /* "FIRM" in ASCII */
    .size = 0,          /* APP code size after header */
    .version = 2,       /* firmware version */
    .signature = {0}    
};
