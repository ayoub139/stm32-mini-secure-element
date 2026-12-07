#ifndef fw_public_key_h
#define fw_public_key_h

#include <stdint.h>

#define FW_PUBLIC_KEY_LEN 65u

extern const uint8_t fw_public_key[FW_PUBLIC_KEY_LEN];  /* p-256 public key: x (32 bytes) then y (32 bytes), with the 0x04 marker */

#endif