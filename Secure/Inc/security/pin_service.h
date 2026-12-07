#ifndef PIN_SERVICE_H
#define PIN_SERVICE_H

#include "security/pin_auth.h"
#include "security/storage.h"

int pin_service_init(void);
uint16_t pin_service_verify(const uint8_t *pin, uint32_t length);

#endif