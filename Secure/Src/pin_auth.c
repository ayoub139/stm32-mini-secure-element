#include "security/pin_auth.h"

#include "apdu/apdu.h"

static uint16_t attempts_remaining_status(uint8_t attempts_remaining)
{
    return (uint16_t)(0x63C0u | attempts_remaining);
}

/* Constant-time comparison, forward order: every byte is processed, with no
 * branch that depends on the secret. Returns 0 only if all bytes match. */
static uint8_t pin_difference_forward(const uint8_t *expected, const uint8_t *pin)
{
    uint8_t difference = 0u;
    for (uint8_t i = 0u; i < PIN_AUTH_PIN_LENGTH; ++i)
    {
        difference |= (uint8_t)(expected[i] ^ pin[i]);
    }
    return difference;
}

/* Same comparison, but computed independently in reverse order. Used as a
 * second check: a single fault (skipped instruction, corrupted register)
 * cannot make both computations wrongly return 0. */
static uint8_t pin_difference_reverse(const uint8_t *expected, const uint8_t *pin)
{
    uint8_t difference = 0u;
    for (uint8_t i = PIN_AUTH_PIN_LENGTH; i > 0u; --i)
    {
        difference |= (uint8_t)(expected[i - 1u] ^ pin[i - 1u]);
    }
    return difference;
}

pin_auth_init_result_t pin_auth_init(pin_auth_context_t *context,
                                     const uint8_t expected_pin[PIN_AUTH_PIN_LENGTH],
                                     pin_attempts_load_fn load_attempts,
                                     pin_attempts_save_fn save_attempts,
                                     void *storage_user)
{
    if (context == NULL || expected_pin == NULL
        || load_attempts == NULL || save_attempts == NULL)
    {
        return PIN_AUTH_INIT_INVALID_ARGUMENT;
    }

    for (uint8_t i = 0u; i < PIN_AUTH_PIN_LENGTH; ++i)
    {
        if (expected_pin[i] < (uint8_t)'0' || expected_pin[i] > (uint8_t)'9')
        {
            return PIN_AUTH_INIT_INVALID_ARGUMENT;
        }
    }

    *context = (pin_auth_context_t){0};
    context->expected_pin = expected_pin;
    context->load_attempts = load_attempts;
    context->save_attempts = save_attempts;
    context->storage_user = storage_user;

    uint8_t attempts_remaining = 0u;
    pin_store_result_t load_result = load_attempts(storage_user,
                                                   &attempts_remaining);

    switch (load_result)
    {
    case PIN_STORE_NOT_FOUND:
        attempts_remaining = PIN_AUTH_MAX_ATTEMPTS;
        if (save_attempts(storage_user, attempts_remaining) == 0)
        {
            return PIN_AUTH_INIT_STORAGE_ERROR;
        }
        break;

    case PIN_STORE_OK:
        if (attempts_remaining > PIN_AUTH_MAX_ATTEMPTS)
        {
        /* Invalid persisted state fails closed rather than granting attempts. */
            attempts_remaining = 0u;
            context->locked = 1u;
            if (save_attempts(storage_user, attempts_remaining) == 0)
            {
                return PIN_AUTH_INIT_STORAGE_ERROR;
            }
        }
        break;

    case PIN_STORE_ERROR:
    default:
        return PIN_AUTH_INIT_STORAGE_ERROR;
    }

    context->attempts_remaining = attempts_remaining;
    if (attempts_remaining == 0u)
    {
        context->locked = 1u;
    }

    return PIN_AUTH_INIT_OK;
}

uint16_t pin_auth_verify(pin_auth_context_t *context,
                         const uint8_t *pin,
                         uint8_t pin_length)
{
    if (context == NULL || context->expected_pin == NULL
        || context->save_attempts == NULL
        || context->attempts_remaining > PIN_AUTH_MAX_ATTEMPTS)
    {
        return APDU_SW_INTERNAL_ERROR;
    }

    context->authenticated = 0u;

    if (context->locked != 0u || context->attempts_remaining == 0u)
    {
        context->locked = 1u;
        return APDU_SW_PIN_BLOCKED;
    }

    if (pin == NULL || pin_length != PIN_AUTH_PIN_LENGTH)
    {
        return APDU_SW_WRONG_LENGTH;
    }

    // anti tearing (security so that attacker can not find out when i wrote in flash)
    // he can find out usin ocillo and flash write usese more electric signal 
    uint8_t remaining = (uint8_t)(context->attempts_remaining - 1u);
    if (context->save_attempts(context->storage_user, remaining) == 0)
    {
        context->attempts_remaining = 0u;
        context->locked = 1u;
        return APDU_SW_INTERNAL_ERROR;
    }
    context->attempts_remaining = remaining;

    /* volatile: forces the compiler to really re-read the value at each check.
     * Without it, an optimizer would see that "difference != 0" can never be
     * true inside "if (difference == 0)" and silently delete the double check. */
    volatile uint8_t difference =
        pin_difference_forward(context->expected_pin, pin);

    if (difference == 0u)
    {
        /* Fault-injection countermeasure (double check).
         * A glitch can skip the branch above and land here with a wrong PIN.
         * Re-check the stored result AND an independent reverse-order
         * computation: an attacker would need several precisely timed faults.
         * Normal execution never enters this block. */
        if (difference != 0u
            || pin_difference_reverse(context->expected_pin, pin) != 0u)
        {
            /* Fault detected: fail closed. The try was already paid
             * (counter decremented above), and the session is locked. */
            context->authenticated = 0u;
            context->attempts_remaining = 0u;
            context->locked = 1u;
            return APDU_SW_INTERNAL_ERROR;
        }

        if (context->save_attempts(context->storage_user,
                                   PIN_AUTH_MAX_ATTEMPTS) == 0)
        {
            context->authenticated = 0u;
            context->attempts_remaining = 0u;
            context->locked = 1u;
            return APDU_SW_INTERNAL_ERROR;
        }

        context->attempts_remaining = PIN_AUTH_MAX_ATTEMPTS;
        context->authenticated = 1u;
        return APDU_SW_SUCCESS;
    }

    if (remaining == 0u)
    {
        context->locked = 1u;
        return APDU_SW_PIN_BLOCKED;
    }

    return attempts_remaining_status(remaining);
}

void pin_auth_clear_session(pin_auth_context_t *context)
{
    if (context != NULL)
    {
        context->authenticated = 0u;
    }
}
