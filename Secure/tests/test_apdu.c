#ifdef APDU_HOST_TEST

#include "apdu/apdu.h"

#include <assert.h>
#include <stdio.h>

typedef struct
{
    uint8_t attempts_remaining;
    uint8_t initialized;
    uint8_t fail_save;
    uint8_t save_log[8];   /* every successful write, in order */
    uint8_t save_count;
} test_pin_storage_t;

static pin_store_result_t test_load_attempts(void *user,
                                             uint8_t *attempts_remaining)
{
    test_pin_storage_t *storage = user;
    if (storage == NULL || attempts_remaining == NULL)
    {
        return PIN_STORE_ERROR;
    }
    if (storage->initialized == 0u)
    {
        return PIN_STORE_NOT_FOUND;
    }
    *attempts_remaining = storage->attempts_remaining;
    return PIN_STORE_OK;
}

static int test_save_attempts(void *user, uint8_t attempts_remaining)
{
    test_pin_storage_t *storage = user;
    if (storage == NULL || storage->fail_save != 0u)
    {
        return 0;
    }
    storage->attempts_remaining = attempts_remaining;
    storage->initialized = 1u;
    if (storage->save_count < sizeof(storage->save_log))
    {
        storage->save_log[storage->save_count] = attempts_remaining;
    }
    storage->save_count++;
    return 1;
}

/* Anti-tearing: the counter must be decremented and persisted BEFORE the
 * comparison, then restored only on success. A correct PIN must therefore
 * produce exactly two writes: (max - 1), then max. */
static void test_verify_persists_decrement_before_compare(void)
{
    static const uint8_t expected_pin[PIN_AUTH_PIN_LENGTH] = {'1', '2', '3', '4'};
    const uint8_t correct[] = {
        0x00u, INS_VERIFY, 0x00u, 0x80u, 0x04u, '1', '2', '3', '4'
    };
    const uint8_t wrong[] = {
        0x00u, INS_VERIFY, 0x00u, 0x80u, 0x04u, '9', '9', '9', '9'
    };
    test_pin_storage_t storage = {0};
    pin_auth_context_t pin_auth;
    apdu_command_t command;
    size_t response_length = 0u;

    assert(pin_auth_init(&pin_auth, expected_pin, test_load_attempts,
                         test_save_attempts, &storage) == PIN_AUTH_INIT_OK);
    storage.save_count = 0u; /* ignore the initial write done by init */

    /* Correct PIN: decrement first, then restore. */
    assert(apdu_parse_short(correct, sizeof(correct), &command) == APDU_PARSE_OK);
    assert(apdu_dispatch(&command, &pin_auth, NULL, 0u, &response_length)
           == APDU_SW_SUCCESS);
    assert(storage.save_count == 2u);
    assert(storage.save_log[0] == PIN_AUTH_MAX_ATTEMPTS - 1u);
    assert(storage.save_log[1] == PIN_AUTH_MAX_ATTEMPTS);

    /* Wrong PIN: exactly one write (the decrement), nothing after compare. */
    storage.save_count = 0u;
    assert(apdu_parse_short(wrong, sizeof(wrong), &command) == APDU_PARSE_OK);
    assert(apdu_dispatch(&command, &pin_auth, NULL, 0u, &response_length)
           == 0x63C4u);
    assert(storage.save_count == 1u);
    assert(storage.save_log[0] == PIN_AUTH_MAX_ATTEMPTS - 1u);
}

static void test_case_1(void)
{
    const uint8_t bytes[] = {0x00u, 0x84u, 0x00u, 0x00u};
    apdu_command_t command;

    assert(apdu_parse_short(bytes, sizeof(bytes), &command) == APDU_PARSE_OK);
    assert(command.cla == 0x00u);
    assert(command.INS == 0x84u);
    assert(command.case_type == APDU_CASE_1);
    assert(command.has_le == 0u);
    assert(command.data == NULL);
    assert(command.Lc == 0u);
}

static void test_case_2s_zero_le_means_256(void)
{
    const uint8_t bytes[] = {0x00u, 0x84u, 0x00u, 0x00u, 0x00u};
    apdu_command_t command;

    assert(apdu_parse_short(bytes, sizeof(bytes), &command) == APDU_PARSE_OK);
    assert(command.case_type == APDU_CASE_2);
    assert(command.has_le == 1u);
    assert(command.Le == 256u);
}

static void test_case_3s(void)
{
    const uint8_t bytes[] = {
        0x00u, 0xDAu, 0x00u, 0x00u, 0x02u, 0xAAu, 0xBBu
    };
    apdu_command_t command;

    assert(apdu_parse_short(bytes, sizeof(bytes), &command) == APDU_PARSE_OK);
    assert(command.case_type == APDU_CASE_3);
    assert(command.Lc == 2u);
    assert(command.data == &bytes[5]);
    assert(command.data[0] == 0xAAu);
    assert(command.data[1] == 0xBBu);
    assert(command.has_le == 0u);
}

static void test_case_4s_zero_le_means_256(void)
{
    const uint8_t bytes[] = {
        0x00u, 0xDAu, 0x00u, 0x00u, 0x02u, 0xAAu, 0xBBu, 0x00u
    };
    apdu_command_t command;

    assert(apdu_parse_short(bytes, sizeof(bytes), &command) == APDU_PARSE_OK);
    assert(command.case_type == APDU_CASE_4);
    assert(command.Lc == 2u);
    assert(command.has_le == 1u);
    assert(command.Le == 256u);
}

static void test_truncated_data_is_rejected(void)
{
    const uint8_t bytes[] = {
        0x00u, 0xDAu, 0x00u, 0x00u, 0x02u, 0xAAu
    };
    apdu_command_t command;

    assert(apdu_parse_short(bytes, sizeof(bytes), &command) == APDU_PARSE_MALFORMED);
}

static void test_extended_apdu_is_rejected(void)
{
    const uint8_t bytes[] = {
        0x00u, 0xDAu, 0x00u, 0x00u, 0x00u, 0x01u, 0xAAu
    };
    apdu_command_t command;

    assert(apdu_parse_short(bytes, sizeof(bytes), &command)
           == APDU_PARSE_EXTENDED_UNSUPPORTED);
}

static void test_dispatcher_status_words(void)
{
    apdu_command_t command = {0};
    size_t response_length = 99u;

    command.cla = 0x00u;
    command.INS = INS_SELECT;
    assert(apdu_dispatch(&command, NULL, NULL, 0u, &response_length)
           == APDU_SW_FUNCTION_NOT_SUPPORTED);
    assert(response_length == 0u);

    command.cla = 0x80u;
    assert(apdu_dispatch(&command, NULL, NULL, 0u, &response_length)
           == APDU_SW_CLA_NOT_SUPPORTED);

    command.cla = 0x00u;
    command.INS = 0xFFu;
    assert(apdu_dispatch(&command, NULL, NULL, 0u, &response_length)
           == APDU_SW_INS_NOT_SUPPORTED);
}

static void test_get_data_returns_demo_value(void)
{
    const uint8_t bytes[] = {0x00u, INS_GET_DATA, 0x00u, 0x01u, 0x04u};
    const uint8_t expected[] = {'D', 'E', 'M', 'O'};
    uint8_t response[sizeof(expected)] = {0u};
    apdu_command_t command;
    size_t response_length = 0u;

    assert(apdu_parse_short(bytes, sizeof(bytes), &command) == APDU_PARSE_OK);
    assert(apdu_dispatch(&command, NULL, response, sizeof(response), &response_length)
           == APDU_SW_SUCCESS);
    assert(response_length == sizeof(expected));
    for (size_t i = 0u; i < sizeof(expected); ++i)
    {
        assert(response[i] == expected[i]);
    }
}

static void test_get_data_requires_sufficient_le(void)
{
    const uint8_t bytes[] = {0x00u, INS_GET_DATA, 0x00u, 0x01u, 0x03u};
    uint8_t response[4];
    apdu_command_t command;
    size_t response_length = 99u;

    assert(apdu_parse_short(bytes, sizeof(bytes), &command) == APDU_PARSE_OK);
    assert(apdu_dispatch(&command, NULL, response, sizeof(response), &response_length)
           == APDU_SW_CORRECT_LE_4);
    assert(response_length == 0u);
}

static void test_get_data_rejects_unknown_selector(void)
{
    const uint8_t bytes[] = {0x00u, INS_GET_DATA, 0x00u, 0x02u, 0x04u};
    uint8_t response[4];
    apdu_command_t command;
    size_t response_length = 99u;

    assert(apdu_parse_short(bytes, sizeof(bytes), &command) == APDU_PARSE_OK);
    assert(apdu_dispatch(&command, NULL, response, sizeof(response), &response_length)
           == APDU_SW_REFERENCED_DATA_NOT_FOUND);
    assert(response_length == 0u);
}

static void test_get_data_rejects_small_response_buffer(void)
{
    const uint8_t bytes[] = {0x00u, INS_GET_DATA, 0x00u, 0x01u, 0x04u};
    uint8_t response[3];
    apdu_command_t command;
    size_t response_length = 99u;

    assert(apdu_parse_short(bytes, sizeof(bytes), &command) == APDU_PARSE_OK);
    assert(apdu_dispatch(&command, NULL, response, sizeof(response), &response_length)
           == APDU_SW_INTERNAL_ERROR);
    assert(response_length == 0u);
}

static void test_verify_correct_pin_and_reset_session(void)
{
    static const uint8_t expected_pin[PIN_AUTH_PIN_LENGTH] = {'1', '2', '3', '4'};
    const uint8_t bytes[] = {
        0x00u, INS_VERIFY, 0x00u, 0x80u, 0x04u, '1', '2', '3', '4'
    };
    test_pin_storage_t storage = {0};
    pin_auth_context_t pin_auth;
    apdu_command_t command;
    size_t response_length = 0u;

    assert(pin_auth_init(&pin_auth, expected_pin, test_load_attempts,
                         test_save_attempts, &storage) == PIN_AUTH_INIT_OK);
    assert(apdu_parse_short(bytes, sizeof(bytes), &command) == APDU_PARSE_OK);
    assert(apdu_dispatch(&command, &pin_auth, NULL, 0u, &response_length)
           == APDU_SW_SUCCESS);
    assert(pin_auth.authenticated == 1u);
    assert(pin_auth.attempts_remaining == PIN_AUTH_MAX_ATTEMPTS);

    pin_auth_clear_session(&pin_auth);
    assert(pin_auth.authenticated == 0u);
    assert(storage.attempts_remaining == PIN_AUTH_MAX_ATTEMPTS);
}

static void test_verify_wrong_pin_decrements_and_persists(void)
{
    static const uint8_t expected_pin[PIN_AUTH_PIN_LENGTH] = {'1', '2', '3', '4'};
    const uint8_t bytes[] = {
        0x00u, INS_VERIFY, 0x00u, 0x80u, 0x04u, '9', '9', '9', '9'
    };
    test_pin_storage_t storage = {0};
    pin_auth_context_t pin_auth;
    apdu_command_t command;
    size_t response_length = 0u;

    assert(pin_auth_init(&pin_auth, expected_pin, test_load_attempts,
                         test_save_attempts, &storage) == PIN_AUTH_INIT_OK);
    assert(apdu_parse_short(bytes, sizeof(bytes), &command) == APDU_PARSE_OK);
    assert(apdu_dispatch(&command, &pin_auth, NULL, 0u, &response_length)
           == 0x63C4u);
    assert(pin_auth.attempts_remaining == 4u);
    assert(storage.attempts_remaining == 4u);
}

static void test_verify_locks_after_five_failures_and_survives_reinit(void)
{
    static const uint8_t expected_pin[PIN_AUTH_PIN_LENGTH] = {'1', '2', '3', '4'};
    const uint8_t wrong_bytes[] = {
        0x00u, INS_VERIFY, 0x00u, 0x80u, 0x04u, '9', '9', '9', '9'
    };
    const uint8_t correct_bytes[] = {
        0x00u, INS_VERIFY, 0x00u, 0x80u, 0x04u, '1', '2', '3', '4'
    };
    test_pin_storage_t storage = {0};
    pin_auth_context_t pin_auth;
    pin_auth_context_t after_reset;
    apdu_command_t command;
    size_t response_length = 0u;

    assert(pin_auth_init(&pin_auth, expected_pin, test_load_attempts,
                         test_save_attempts, &storage) == PIN_AUTH_INIT_OK);
    assert(apdu_parse_short(wrong_bytes, sizeof(wrong_bytes), &command) == APDU_PARSE_OK);

    assert(apdu_dispatch(&command, &pin_auth, NULL, 0u, &response_length) == 0x63C4u);
    assert(apdu_dispatch(&command, &pin_auth, NULL, 0u, &response_length) == 0x63C3u);
    assert(apdu_dispatch(&command, &pin_auth, NULL, 0u, &response_length) == 0x63C2u);
    assert(apdu_dispatch(&command, &pin_auth, NULL, 0u, &response_length) == 0x63C1u);
    assert(apdu_dispatch(&command, &pin_auth, NULL, 0u, &response_length)
           == APDU_SW_PIN_BLOCKED);
    assert(storage.attempts_remaining == 0u);

    assert(pin_auth_init(&after_reset, expected_pin, test_load_attempts,
                         test_save_attempts, &storage) == PIN_AUTH_INIT_OK);
    assert(apdu_parse_short(correct_bytes, sizeof(correct_bytes), &command) == APDU_PARSE_OK);
    assert(apdu_dispatch(&command, &after_reset, NULL, 0u, &response_length)
           == APDU_SW_PIN_BLOCKED);
    assert(after_reset.authenticated == 0u);
}

static void test_verify_rejects_bad_reference_and_length(void)
{
    static const uint8_t expected_pin[PIN_AUTH_PIN_LENGTH] = {'1', '2', '3', '4'};
    const uint8_t wrong_reference[] = {
        0x00u, INS_VERIFY, 0x00u, 0x81u, 0x04u, '1', '2', '3', '4'
    };
    const uint8_t wrong_length[] = {
        0x00u, INS_VERIFY, 0x00u, 0x80u, 0x03u, '1', '2', '3'
    };
    test_pin_storage_t storage = {0};
    pin_auth_context_t pin_auth;
    apdu_command_t command;
    size_t response_length = 0u;

    assert(pin_auth_init(&pin_auth, expected_pin, test_load_attempts,
                         test_save_attempts, &storage) == PIN_AUTH_INIT_OK);
    assert(apdu_parse_short(wrong_reference, sizeof(wrong_reference), &command) == APDU_PARSE_OK);
    assert(apdu_dispatch(&command, &pin_auth, NULL, 0u, &response_length)
           == APDU_SW_INCORRECT_P1P2);
    assert(storage.attempts_remaining == PIN_AUTH_MAX_ATTEMPTS);

    assert(apdu_parse_short(wrong_length, sizeof(wrong_length), &command) == APDU_PARSE_OK);
    assert(apdu_dispatch(&command, &pin_auth, NULL, 0u, &response_length)
           == APDU_SW_WRONG_LENGTH);
    assert(storage.attempts_remaining == PIN_AUTH_MAX_ATTEMPTS);
}

static void test_verify_storage_failure_fails_closed(void)
{
    static const uint8_t expected_pin[PIN_AUTH_PIN_LENGTH] = {'1', '2', '3', '4'};
    const uint8_t bytes[] = {
        0x00u, INS_VERIFY, 0x00u, 0x80u, 0x04u, '9', '9', '9', '9'
    };
    test_pin_storage_t storage = {0};
    pin_auth_context_t pin_auth;
    apdu_command_t command;
    size_t response_length = 0u;

    assert(pin_auth_init(&pin_auth, expected_pin, test_load_attempts,
                         test_save_attempts, &storage) == PIN_AUTH_INIT_OK);
    assert(apdu_parse_short(bytes, sizeof(bytes), &command) == APDU_PARSE_OK);

    storage.fail_save = 1u;
    assert(apdu_dispatch(&command, &pin_auth, NULL, 0u, &response_length)
           == APDU_SW_INTERNAL_ERROR);
    assert(pin_auth.locked == 1u);
    assert(pin_auth.authenticated == 0u);
    assert(pin_auth.attempts_remaining == 0u);
}

int main(void)
{
    test_case_1();
    test_case_2s_zero_le_means_256();
    test_case_3s();
    test_case_4s_zero_le_means_256();
    test_truncated_data_is_rejected();
    test_extended_apdu_is_rejected();
    test_dispatcher_status_words();
    test_get_data_returns_demo_value();
    test_get_data_requires_sufficient_le();
    test_get_data_rejects_unknown_selector();
    test_get_data_rejects_small_response_buffer();
    test_verify_correct_pin_and_reset_session();
    test_verify_wrong_pin_decrements_and_persists();
    test_verify_locks_after_five_failures_and_survives_reinit();
    test_verify_rejects_bad_reference_and_length();
    test_verify_storage_failure_fails_closed();
    test_verify_persists_decrement_before_compare();

    puts("APDU parser and dispatcher tests passed.");
    return 0;
}

#endif /* APDU_HOST_TEST */
