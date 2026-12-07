#ifndef REG_H
#define REG_H

#include <stdint.h>

#define REG32(addr) (*(volatile uint32_t *)(addr))

#endif 