#ifndef UART_H
#define UART_H

#include <stdint.h>
#include <stddef.h>

#define UART_WRITE_STR(s)  hal_uart_write((const uint8_t *)(s), sizeof(s) - 1u)

void    hal_uart_init(void);
uint8_t hal_uart_read_byte(void);                          /* bloquant */
void    hal_uart_write_byte(uint8_t byte);                 /* bloquant */
void    hal_uart_read(uint8_t *buffer, size_t length);     /* lit exactement length octets */
void    hal_uart_write(const uint8_t *buffer, size_t length);
void    uart_write_hex32(uint32_t value);
void    hal_uart_flush(void);                              /* bloquant : attend TC (tout est sorti) */



#endif