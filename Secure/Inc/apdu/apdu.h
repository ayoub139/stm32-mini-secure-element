#ifndef APDU_H
#define APDU_H

#include <stdint.h>
#include <stddef.h>

#include "security/pin_auth.h"

/* Largest short APDU: 4 header + 1 Lc + 255 data + 1 Le. */
#define APDU_MAX_LENGTH      261u
/* Largest short response: Le = 0x00 means 256 bytes. */
#define RESPONSE_MAX_LENGTH  256u

extern uint8_t apdu_buffer[APDU_MAX_LENGTH];

typedef enum
{
    APDU_PARSE_OK,
    APDU_PARSE_INVALID_ARGUMENT,
    APDU_PARSE_MALFORMED,
    APDU_PARSE_EXTENDED_UNSUPPORTED
} apdu_status_t;

typedef enum 
{
    APDU_CASE_1,
    APDU_CASE_2,
    APDU_CASE_3,
    APDU_CASE_4
} apdu_case_t;

typedef struct
{
    uint8_t cla;
    uint8_t INS;
    uint8_t P1;
    uint8_t P2;
    uint8_t Lc;
    const uint8_t *data;
    uint16_t Le;
    uint8_t has_le;
    apdu_case_t case_type;
} apdu_command_t;

typedef enum
{
    INS_VERIFY = 0x20,
    INS_SELECT = 0xA4,
    INS_GET_DATA = 0xCA
} supported_ins_t;

typedef enum
{
    APDU_SW_SUCCESS = 0x9000,
    APDU_SW_WRONG_LENGTH = 0x6700,
    APDU_SW_SECURITY_STATUS_NOT_SATISFIED = 0x6982,
    APDU_SW_PIN_BLOCKED = 0x6983,
    APDU_SW_FUNCTION_NOT_SUPPORTED = 0x6A81,
    APDU_SW_INCORRECT_P1P2 = 0x6A86,
    APDU_SW_REFERENCED_DATA_NOT_FOUND = 0x6A88,
    APDU_SW_CORRECT_LE_4 = 0x6C04,
    APDU_SW_INS_NOT_SUPPORTED = 0x6D00,
    APDU_SW_CLA_NOT_SUPPORTED = 0x6E00,
    APDU_SW_INTERNAL_ERROR = 0x6F00
} apdu_status_word_t;

apdu_status_t apdu_parse_short(const uint8_t *buffer, size_t length,
                               apdu_command_t *out);

uint16_t apdu_dispatch(const apdu_command_t *command,
                       uint8_t *response_data,
                       size_t response_capacity,
                       size_t *response_length);

#endif /* APDU_H */