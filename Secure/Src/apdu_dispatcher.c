#include "apdu/apdu.h"
#include "drivers/svc.h"

static uint16_t dispatch_get_data(const apdu_command_t *command,
                                  uint8_t *response_data,
                                  size_t response_capacity,
                                  size_t *response_length)
{
    static const uint8_t demo_data[] = {'D', 'E', 'M', 'O'};
    const size_t demo_data_length = sizeof(demo_data);

    if (command->case_type != APDU_CASE_2 || command->has_le == 0u)
    {
        return APDU_SW_WRONG_LENGTH;
    }

    if (command->P1 != 0x00u || command->P2 != 0x01u)
    {
        return APDU_SW_REFERENCED_DATA_NOT_FOUND;
    }

    if (command->Le < demo_data_length)
    {
        return APDU_SW_CORRECT_LE_4;
    }

    if (response_capacity < demo_data_length || response_data == NULL)
    {
        return APDU_SW_INTERNAL_ERROR;
    }

    for (size_t i = 0u; i < demo_data_length; ++i)
    {
        response_data[i] = demo_data[i];
    }

    *response_length = demo_data_length;
    return APDU_SW_SUCCESS;
}

uint16_t apdu_dispatch(const apdu_command_t *command,
                       uint8_t *response_data,
                       size_t response_capacity,
                       size_t *response_length)
{
    if (response_length == NULL)
    {
        return APDU_SW_INTERNAL_ERROR;
    }

    *response_length = 0u;

    if (command == NULL || (response_capacity > 0u && response_data == NULL))
    {
        return APDU_SW_INTERNAL_ERROR;
    }

    if (command->cla != 0x00u)
    {
        return APDU_SW_CLA_NOT_SUPPORTED;
    }

    switch (command->INS)
    {
    case INS_VERIFY:
        if (command->P1 != 0x00u || command->P2 != 0x80u)
        {
            return APDU_SW_INCORRECT_P1P2;
        }
        if (command->case_type != APDU_CASE_3
            || command->Lc != PIN_AUTH_PIN_LENGTH)
        {
            return APDU_SW_WRONG_LENGTH;
        }
        return svc_pin_verify(command->data, command->Lc);

    case INS_GET_DATA:
        return dispatch_get_data(command, response_data, response_capacity,
                                 response_length);

    case INS_SELECT:
        /* Recognized by this profile, but handlers are not implemented yet. */
        return APDU_SW_FUNCTION_NOT_SUPPORTED;

    default:
        return APDU_SW_INS_NOT_SUPPORTED;
    }
}