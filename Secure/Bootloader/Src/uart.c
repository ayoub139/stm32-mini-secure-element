#include <stdint.h>
#include "drivers/uart.h"

#define REG32(address) (*(volatile uint32_t *)(address))

#define RCC_AHB1ENR  REG32(0x40023830u)
#define RCC_APB2ENR  REG32(0x40023844u)

#define GPIOA_MODER  REG32(0x40020000u)
#define GPIOA_OTYPER REG32(0x40020004u)
#define GPIOA_PUPDR  REG32(0x4002000Cu)
#define GPIOA_AFRH   REG32(0x40020024u)

#define USART1_SR    REG32(0x40011000u)
#define USART1_DR    REG32(0x40011004u)
#define USART1_BRR   REG32(0x40011008u)
#define USART1_CR1   REG32(0x4001100Cu)
#define USART1_CR2   REG32(0x40011010u)
#define USART1_CR3   REG32(0x40011014u)

#define USART_SR_RXNE (1u << 5)
#define USART_SR_TC   (1u << 6)   /* transmission complete: DR AND shift register empty */
#define USART_SR_TXE  (1u << 7)   /* DR empty only: the last byte may still be on the wire */

void hal_uart_init(void)
{
    /* Enable GPIOA's AHB1 clock and USART1's APB2 clock. */
    RCC_AHB1ENR |= (1u << 0);
    (void)RCC_AHB1ENR;
    RCC_APB2ENR |= (1u << 4);
    (void)RCC_APB2ENR;

    /* PA9 and PA10: alternate-function mode (10b). */
    GPIOA_MODER = (GPIOA_MODER & ~((3u << 18) | (3u << 20)))
                  | (2u << 18) | (2u << 20);

    /* Configure both pins as push-pull, with no internal pull resistors. */
    GPIOA_OTYPER &= ~((1u << 9) | (1u << 10));
    GPIOA_PUPDR &= ~((3u << 18) | (3u << 20));

    /* PA9 and PA10 use AF7 for USART1. AFRH has four bits per pin. */
    GPIOA_AFRH = (GPIOA_AFRH & ~((0xFu << 4) | (0xFu << 8)))
                 | (7u << 4) | (7u << 8);

    /*
     * Assumes PCLK2 is 16 MHz and OVER8=0:
     * BRR = 16 MHz / (16 * 115200), encoded as mantissa 8, fraction 11.
     */
    USART1_BRR = 0x008Bu;

    /* M=0: 8 data bits; PCE=0: no parity; STOP=00: one stop bit. */
    USART1_CR2 = 0u;
    USART1_CR3 = 0u;

    /* Enable transmitter and receiver, then enable USART1. */
    USART1_CR1 = (1u << 3) | (1u << 2);
    USART1_CR1 |= (1u << 13);
}

uint8_t hal_uart_read_byte(void)
{
    while ((USART1_SR & (USART_SR_RXNE)) == 0u)
    {
    }
    uint8_t received = (uint8_t)USART1_DR;
    return received;
}

void hal_uart_write_byte(uint8_t byte)
{
    while((USART1_SR & (USART_SR_TXE)) == 0u)
    {
    }
    USART1_DR = byte;
}

/* wait until every byte is really out on the wire (TC = 1).
 * call it before handing the UART to another program (jump to the app). */
void hal_uart_flush(void)
{
    while ((USART1_SR & USART_SR_TC) == 0u)
    {
    }
}

void hal_uart_read(uint8_t *buffer, size_t length)
{
    for (size_t i = 0; i < length; ++i)
    {
        buffer[i] = hal_uart_read_byte();
    }
}

void hal_uart_write(const uint8_t *buffer, size_t length)
{
    for (size_t i = 0; i < length; ++i)
    {
        hal_uart_write_byte(buffer[i]);
    }
}

// prints a 32 bit value as 8 hex chars (ex 0x20000260 -> "20000260")
// 1 hex digit = 4 bits, we start from the left nibble (shift 28) down to shift 0
void uart_write_hex32(uint32_t value)
{
    int index = 32;
    while(index >= 4)
    {
        // & 0xF keeps only 4 bits so val is 0..15, never outside the table
        // (with & ~0xF i had index 32 and 64 -> out of bounds read, CWE-125)
        uint8_t val = (value >> (index - 4)) & 0xFu;
        hal_uart_write_byte("0123456789ABCDEF"[val]);
        index -= 4;
    }

}