#include "security/pin_service.h"
#include "apdu/apdu.h"

static flash_storage_t pin_storage      __attribute__((section(".bss.secure_ram")));
static pin_auth_context_t pin_context   __attribute__((section(".bss.secure_ram")));
static const uint8_t expected_pin[PIN_AUTH_PIN_LENGTH] 
        __attribute__((section(".rodata.secure_flash"))) = { '1', '2', '3', '4' };    

int pin_service_init(void)
{
    pin_auth_init_result_t init_result = pin_auth_init(&pin_context,
                                                       (expected_pin),
                                                       storage_load,
                                                       storage_save,
                                                       &pin_storage);
    if (init_result != PIN_AUTH_INIT_OK)
    {
        return -1;
    }

    return 0;
}

uint16_t pin_service_verify(const uint8_t *pin, uint32_t length)
{
    uint32_t start = (uint32_t)&apdu_buffer[0]; // start addresse of the apdu command received from the host
    uint32_t end   = start + sizeof(apdu_buffer); // end address of the apdu command received from the host
    uint32_t addr  = (uint32_t)pin; // address of the pin buffer received from the host
    if (pin == NULL || length != PIN_AUTH_PIN_LENGTH || (addr < (uint32_t)start || addr > end || 
                                                        (length > end - addr)))
    {
        return APDU_SW_INTERNAL_ERROR;
    }
    
    return pin_auth_verify(&pin_context, pin, (uint8_t)length);
}