#ifndef SECURE_BOOT_H
#define SECURE_BOOT_H

#include <stdint.h>

typedef enum {
    SB_OK            = 0x7A4D8DCD,  /* defense against fault injection (voltage / clock glitch, laser):
                                        a glitch often forces a register to 0. if SB_OK were 0, a glitch
                                        on status (SB_BAD_SIGNATURE -> 0) would make the bootloader
                                        run an unsigned app. a glitch is very unlikely to produce exactly
                                        0x7A4D8DCD, so the check stays closed. */
    SB_BAD_MAGIC     = 1,
    SB_BAD_SIZE,
    SB_HASH_ERROR,
    SB_BAD_SIGNATURE,
    SB_BAD_STACK,
    SB_BAD_ENTRY,
    SB_ROLLBACK,
    SB_OTP_ERROR,
} sb_status_t;

sb_status_t secure_boot_verify(uint32_t *stack, uint32_t *entry);

__attribute__((noreturn)) void secure_boot_jump(uint32_t stack, uint32_t entry);

#endif
