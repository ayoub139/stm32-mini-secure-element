#include "drivers/svc.h"
#include "drivers/uart.h"
#include "security/pin_auth.h"
#include "security/pin_service.h"

__attribute__((naked)) void SVC_Handler(void)
{
    __asm volatile (
        "tst   lr, #4            \n"  // test bit 2 of lr (4 = 0b100)
        "ite   eq                \n"  // if bit 2 == 0 ... else ...
        "mrseq r0, msp           \n"  //   then r0 = msp
        "mrsne r0, psp           \n"  //   else r0 = psp
        "b     svc_dispatch      \n"  // jump to C with r0 = frame
    );
}

void svc_dispatch(uint32_t* frame)
{
    // PC point to the instruction just after the SVC instruction, 
    // so the SVC number is at PC - 2 
    // SVC instruction is 2 bytes long (16 bits) in Thumb mode
    // Little-endian 
    // -2 on the ADDRESS (in parentheses), not on the value read
    uint16_t svc_instruction = *(const uint16_t *)(frame[6] - 2u);
    // SVC number is the lowest byte
    // hughets bytes is 0xDF = "SVC"
    // & 0xFF keeps the 8 low bits (~(1u << 8) only cleared bit 8)
    uint8_t svc_number = (uint8_t)(svc_instruction & 0xFFu);

    switch(svc_number)
    {
        case SVC_UART_WRITE_BYTE:
            hal_uart_write_byte((uint8_t)(frame[0]));
            break;
        case SVC_UART_READ_BYTE:
            frame[0] = (uint32_t)hal_uart_read_byte();
            break;
        case SVC_PIN_VERIFY:
            uint16_t sw = pin_service_verify((const uint8_t *)(frame[0]),
                                                (frame[1]));
            frame[0] = (uint32_t)sw;
            break;

        default:
            UART_WRITE_STR("Unknown SVC number\r\n");
            while(1){ }; // hang here, fail closed ( here we halt in case an attacker or some bug happens so we have an idea of whats happening)
    }
}

uint16_t svc_pin_verify(const uint8_t *pin, size_t length)
{
    register uint32_t r0   __asm("r0") = (uint32_t)pin;
    register uint32_t r1   __asm("r1") = (uint32_t)length;
    __asm volatile("svc %[n]" : "+r"(r0) : "r"(r1), [n] "i"(SVC_PIN_VERIFY) : "memory");

    return (uint16_t)r0;
}

static void svc_uart_write_byte(uint8_t byte)
{
    register uint32_t r0 __asm("r0") = (uint32_t)byte;
    __asm volatile ("svc %[n]" :: "r"(r0), [n]  "i"(SVC_UART_WRITE_BYTE) : "memory");
}

uint8_t svc_uart_read_byte(void)
{
    register uint32_t r0 __asm("r0");
    __asm volatile("svc %[n]": "=r"(r0) : [n] "i"(SVC_UART_READ_BYTE) : "memory");
    return (uint8_t)r0;
}

void svc_uart_read(uint8_t *buffer, size_t length)
{
    for(size_t i = 0; i < length; ++i)
    {
        buffer[i] = svc_uart_read_byte();
    }
}

void svc_uart_write(const uint8_t *buffer, size_t length)
{
    for(size_t i = 0; i < length; ++i)
    {
        svc_uart_write_byte(buffer[i]);
    }
}

void svc_write_str(const char *str)
{
    while (*str != '\0')
    {
        svc_uart_write_byte((uint8_t)(*str));
        str++;
    }
}

void svc_write_hex32(uint32_t value)
{
    size_t index = 32;
    while(index >= 4)
    {
        uint8_t val = (value >> (index - 4)) & 0xFu;
        svc_uart_write_byte("0123456789ABCDEF"[val]);
        index -= 4;
    }
}