#include "apdu/apdu.h"

apdu_status_t apdu_parse_short(const uint8_t *buffer, size_t length, apdu_command_t *out)
{
    if (buffer == NULL || out == NULL)
    {
        return APDU_PARSE_INVALID_ARGUMENT;
    }

    if (length < 4u)
    {
        return APDU_PARSE_MALFORMED;
    }

    apdu_command_t parsed = {0};
    parsed.cla = buffer[0];
    parsed.INS = buffer[1];
    parsed.P1 = buffer[2];
    parsed.P2 = buffer[3];

    if (length == 4u)
    {
        parsed.case_type = APDU_CASE_1;
    }
    else if (length == 5u)
    {
        parsed.case_type = APDU_CASE_2;
        parsed.has_le = 1u;
        parsed.Le = (buffer[4] == 0u) ? 256u : buffer[4];
    }
    else
    {
        uint8_t lc = buffer[4];

        if (lc == 0u)
        {
            return APDU_PARSE_EXTENDED_UNSUPPORTED;
        }

        if (length == 5u + (size_t)lc)
        {
            parsed.case_type = APDU_CASE_3;
            parsed.Lc = lc;
            parsed.data = &buffer[5];
        }
        else if (length == 6u + (size_t)lc)
        {
            parsed.case_type = APDU_CASE_4;
            parsed.Lc = lc;
            parsed.data = &buffer[5];
            parsed.has_le = 1u;
            parsed.Le = (buffer[5u + (size_t)lc] == 0u)
                            ? 256u
                            : buffer[5u + (size_t)lc];
        }
        else
        {
            return APDU_PARSE_MALFORMED;
        }
    }

    *out = parsed;
    return APDU_PARSE_OK;
}
