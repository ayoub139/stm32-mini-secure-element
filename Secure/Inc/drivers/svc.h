#ifndef SVC_H
#define SVC_H

#include <stdint.h>
#include <stddef.h>

#define SVC_UART_WRITE_BYTE 0u
#define SVC_UART_READ_BYTE  1u
#define SVC_PIN_VERIFY      2u

void svc_write_str(const char *str);
void svc_write_hex32(uint32_t value);
uint8_t svc_uart_read_byte(void);
void svc_uart_read(uint8_t *buffer, size_t length);
void svc_uart_write(const uint8_t *buffer, size_t length);
uint16_t svc_pin_verify(const uint8_t *pin, size_t length);

#endif