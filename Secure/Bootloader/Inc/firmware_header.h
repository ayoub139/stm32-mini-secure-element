#ifndef FIRMWARE_HEADER_H
#define FIRMWARE_HEADER_H

#include <stdint.h>

#define FIRMWARE_MAGIC 0x4D524946   /* FIRM in ASCII (little endian)*/

typedef struct {
    uint32_t magic;       /* magic number to identify the firmware */
    uint32_t size;        /* size of the firmware in bytes */
    uint32_t version;     /* firmware version */
    uint8_t signature[64];   /* signature of the firmware */
} firmware_header_t;
_Static_assert(sizeof(firmware_header_t) == 76u, "firmware_header must be 76 bytes");

#endif 