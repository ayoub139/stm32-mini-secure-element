/**
 *
 * Frame format (both directions), LEN on 2 bytes, big-endian:
 *   PC -> card : [LEN_H][LEN_L][APDU ...]
 *   card -> PC : [LEN_H][LEN_L][DATA ...][SW1][SW2]   (LEN = len(DATA) + 2)
 *
 */

#include <stdint.h>
#include <stddef.h>
#include "drivers/svc.h"

#include "drivers/uart.h"
#include "security/pin_auth.h"
#include "apdu/apdu.h"
#include "security/storage.h"
#include "drivers/mpu.h"
#include "security/pin_service.h"
#include "mbedtls/sha256.h"
#include <string.h>
#include "test_vectors.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/bignum.h"
#include "drivers/reg.h"


#if !defined(__SOFT_FP__) && defined(__ARM_FP)
  #warning "FPU is not initialized, but the project is compiling for an FPU. Please initialize the FPU before use."
#endif

#define SCB_VTOR REG32(0xE000ED00U + 0x08u) // base SCB 0xE000ED00 + offset 0x08
extern uint8_t g_pfnVectors[]; /* in startup_stm32f4xx.s */

uint8_t apdu_buffer[APDU_MAX_LENGTH];

/* Sends [LEN_H][LEN_L][data...][SW1][SW2]. Every multi-byte value is
 * serialized with shifts, so the byte order never depends on CPU endianness. */
static void send_response(const uint8_t *data, size_t data_length, uint16_t sw)
{
    const uint16_t frame_length = (uint16_t)(data_length + 2u);
    const uint8_t header[2] = {
        (uint8_t)(frame_length >> 8),
        (uint8_t)(frame_length & 0xFFu)
    };
    const uint8_t status[2] = {
        (uint8_t)(sw >> 8),
        (uint8_t)(sw & 0xFFu)
    };

    svc_uart_write(header, sizeof(header));
    if (data != NULL && data_length > 0u)
    {
        svc_uart_write(data, data_length);
    }
    svc_uart_write(status, sizeof(status));
}

int main(void)
{
    SCB_VTOR = (uint32_t)g_pfnVectors; /* vector table relocated to app flash start */
    __asm volatile ("dsb" ::: "memory"); /* PUT back PRIMASK to 1 so exeption or interruption could be executed sinc we we used cpsid in booltoader to block them*/
    __asm volatile ("cpsie i" ::: "memory"); /* enable interrupts */
    static uint8_t response[RESPONSE_MAX_LENGTH];
    /* UART first: even if something fails afterwards, the card can still
     * report it to the terminal instead of going silent. */
    hal_uart_init();
    mpu_init();

    #ifdef MPU_FAULT_TEST
        mpu_test_write();         /* must fault: MPU FAULT @ 0x2000xxxx */
    #endif

    #ifdef MPU_XN_TEST
        mpu_test_exec();          /* Must fault : MPU FAULT @ 0x????????  */ 
    #endif

    #ifdef READ_CONTROL_TEST
        mpu_drop_privilege();     /* Must drop privilege: CONTROL=0x00000001 */
        read_control();           /* Must print CONTROL register value */
    #endif

    #ifdef SVC_TEST
        UART_WRITE_STR("SVC TEST\r\n");
        __asm volatile ("svc 0x42");
        UART_WRITE_STR("SVC TEST DONE\r\n");
    #endif
    
    #ifdef SHA256_TEST
        static void print_byte(uint8_t byte)
        {
            hal_uart_write_byte("0123456789ABCDEF"[(byte >> 4) & 0x0F]);
            hal_uart_write_byte("0123456789ABCDEF"[byte & 0x0F]);
        }
        uint8_t hash[32];
        int mbedtls_sha256_ret = mbedtls_sha256((const unsigned char *)"abd", sizeof("abd") - 1, hash, 0);
        if(mbedtls_sha256_ret != 0)
        {
            UART_WRITE_STR("SHA256 TEST FAILED\r\n");
        }
        else
        {
            UART_WRITE_STR("SHA256 TEST OK\r\n");
            for(int i = 0; i < 32; ++i)
            {
                print_byte(hash[i]);
            }
            UART_WRITE_STR("\r\n");
        }
    #endif

    #ifdef ATTACK_PIN
        mpu_drop_privilege();     /* Must drop privilege: CONTROL=0x00000001 */
        volatile uint8_t leak = _secure_flash_start[0]; /* Must fault: MPU FAULT @ 0x0800xxxx */
        (void)leak; 
    #endif

    #ifdef ECDSA_TEST
        uint8_t hash[32];
        int mbedtls_sha256_ret = mbedtls_sha256((const unsigned char *)"abc", sizeof("abc") - 1, hash, 0);
        if(mbedtls_sha256_ret != 0)
        {
            UART_WRITE_STR("SHA256 TEST FAILED\r\n");
        }
        else
        {
            UART_WRITE_STR("SHA256 TEST OK\r\n");
        }

        uint8_t pub_point[65];
        pub_point[0] = 0x04; // uncompressed point marker
        memcpy(&pub_point[1], pub_key, sizeof(pub_key)); // copy x and y coordinates
        mbedtls_ecp_group grp;
        mbedtls_ecp_group_init(&grp);
        int ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1); // Load the secp256r1 curve parameters
        if (ret != 0)  
        {
            UART_WRITE_STR("EC GROUP LOAD FAILED\r\n");
        }
        else
        {
            UART_WRITE_STR("EC GROUP LOAD OK\r\n");
        }
        mbedtls_ecp_point Q;
        mbedtls_ecp_point_init(&Q); // Initialize the point structure
        ret = mbedtls_ecp_point_read_binary(&grp, &Q, pub_point, sizeof(pub_point)); // Read the public key point
        if (ret != 0)
        {
            UART_WRITE_STR("EC POINT READ FAILED\r\n");
        }
        else
        {
            UART_WRITE_STR("EC POINT READ OK\r\n");
        }
        mbedtls_mpi r, s;
        mbedtls_mpi_init(&r);
        mbedtls_mpi_init(&s);
        ret = mbedtls_mpi_read_binary(&r, signature, 32); // Read r from the signature
        if (ret != 0)
        {
            UART_WRITE_STR("EC MPI READ FAILED\r\n");
        }
        ret = mbedtls_mpi_read_binary(&s, signature + 32, 32); // Read s from the signature
        if (ret != 0)
        {
            UART_WRITE_STR("EC MPI READ FAILED\r\n");
        }
        ret = mbedtls_ecdsa_verify(&grp, hash, sizeof(hash), &Q, &r, &s); // Verify the signature
        if (ret == 0)
        {
            UART_WRITE_STR("ECDSA VERIFY OK\r\n");
        }
        else
        {
            UART_WRITE_STR("ECDSA VERIFY FAILED\r\n");
            uart_write_hex32((uint32_t)ret);       // a negative int shown as 32 bits
            UART_WRITE_STR("\r\n");
        }

        mbedtls_ecp_group_free(&grp);
        mbedtls_ecp_point_free(&Q);
        mbedtls_mpi_free(&r);
        mbedtls_mpi_free(&s);
    #endif


        
        
    const uint8_t card_ok = (pin_service_init() == 0);

    mpu_drop_privilege(); /* Must drop privilege: CONTROL=0x00000001 */

    /* A card never stops: every error is answered with a status word and the
     * loop goes on waiting for the next command. */
    for (;;)
    {
        /* 1. Length header. uint16_t, NOT uint8_t: a uint8_t would silently
         *    drop the high byte and make the bound check below useless. */
        const uint8_t hi = svc_uart_read_byte();
        const uint8_t lo = svc_uart_read_byte();
        const uint16_t length = (uint16_t)(((uint16_t)hi << 8) | lo);

        /* 2. LEN comes from the outside world: check it BEFORE using it as a
         *    size, otherwise it is a buffer overflow. */
        if (length < 4u || length > sizeof(apdu_buffer))
        {
            /* Known limitation: the bytes that follow are not drained, so the
             * stream may be out of sync until the terminal resets.
             * Fix later with a receive timeout. */
            send_response(NULL, 0u, APDU_SW_WRONG_LENGTH);
            continue;
        }

        /* 3. APDU body. */
        svc_uart_read(apdu_buffer, length);

        /* 4. If init failed, fail closed: refuse every command. */
        if (!card_ok)
        {
            send_response(NULL, 0u, APDU_SW_INTERNAL_ERROR);
            continue;
        }

        /* 5. Parse. A malformed APDU never reaches the dispatcher. */
        apdu_command_t command;
        if (apdu_parse_short(apdu_buffer, length, &command) != APDU_PARSE_OK)
        {
            send_response(NULL, 0u, APDU_SW_WRONG_LENGTH);
            continue;
        }

        /* 6. Dispatch. main() knows nothing about PIN or commands: it just
         *    forwards whatever the dispatcher decided. */
        size_t response_length = 0u;
        const uint16_t sw = apdu_dispatch(&command, response, sizeof(response),
                                          &response_length);

        /* 7. Reply. */
        send_response(response, response_length, sw);
    }
}
