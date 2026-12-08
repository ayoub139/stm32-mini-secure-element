#ifndef ROLLBACK_COUNTER_H
#define ROLLBACK_COUNTER_H

#include <stdint.h>

#define OTP_BLOCK0 0x1FFF7800u
#define OTP_COUNTER_LEN 32u   /* OTP block 0 */

uint32_t rollback_counter_read(void);
int rollback_counter_increase_to(uint32_t version);


#endif