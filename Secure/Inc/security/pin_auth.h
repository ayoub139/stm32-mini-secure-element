#ifndef PIN_AUTH_H
#define PIN_AUTH_H

#include <stdint.h>

#define PIN_AUTH_PIN_LENGTH 4u
#define PIN_AUTH_MAX_ATTEMPTS 5u

typedef enum
{
    PIN_STORE_OK,
    PIN_STORE_NOT_FOUND,
    PIN_STORE_ERROR
} pin_store_result_t;

typedef pin_store_result_t (*pin_attempts_load_fn)(void *user,
                                                   uint8_t *attempts_remaining);
typedef int (*pin_attempts_save_fn)(void *user,
                                    uint8_t attempts_remaining);

typedef struct
{
    const uint8_t *expected_pin;
    pin_attempts_load_fn load_attempts;
    pin_attempts_save_fn save_attempts;
    void *storage_user;
    uint8_t attempts_remaining;
    uint8_t authenticated;
    uint8_t locked;
} pin_auth_context_t;

typedef enum
{
    PIN_AUTH_INIT_OK,
    PIN_AUTH_INIT_INVALID_ARGUMENT,
    PIN_AUTH_INIT_STORAGE_ERROR
} pin_auth_init_result_t;

pin_auth_init_result_t pin_auth_init(pin_auth_context_t *context,
                                     const uint8_t expected_pin[PIN_AUTH_PIN_LENGTH],
                                     pin_attempts_load_fn load_attempts,
                                     pin_attempts_save_fn save_attempts,
                                     void *storage_user);

uint16_t pin_auth_verify(pin_auth_context_t *context,
                         const uint8_t *pin,
                         uint8_t pin_length);

void pin_auth_clear_session(pin_auth_context_t *context);

#endif /* PIN_AUTH_H */
