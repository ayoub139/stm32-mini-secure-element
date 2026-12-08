#include <stdint.h>
#include "secure_boot.h"
#include "drivers/uart.h"
#include "firmware_header.h"
#include "fw_public_key.h"
#include "mbedtls/sha256.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/bignum.h"
#include "rollback_counter.h"

/* application zone = Secure .ld FLASH: ORIGIN 0x08010000, LENGTH 1728K
 * (sectors 4-21, RM0090 "Flash module organization"); end = start of page A */
#define APP_START   0x08010000u
#define APP_VECTORS (APP_START + 0x200u)
#define APP_END     0x081C0000u   /* first address OUTSIDE the application */

/* RAM = RM0090 memory map, 192K = 0x30000 */
#define RAM_START 0x20000000u
#define RAM_END   0x20030000u   /* valid initial stack (stack grows down) */

#define HASH_LEN 32u

static const firmware_header_t *const header = (const firmware_header_t *)APP_START;

/* returns 0 if the hash was computed, a mbedTLS error code otherwise */
static int hash_compute(uint8_t *hash)
{
  /* hash magic + size + version + app_code */
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    int ret = mbedtls_sha256_starts(&ctx, 0); /* 0 = SHA-256 (1 = SHA-224)  */
    if (ret == 0)
    {
        ret = mbedtls_sha256_update(&ctx, (const unsigned char*)APP_START,
                sizeof(header->magic) + sizeof(header->size) + sizeof(header->version));
    }
    if (ret == 0)
    {
        ret = mbedtls_sha256_update(&ctx, (const unsigned char*)APP_VECTORS, header->size);
    }
    if (ret == 0)
    {
        ret = mbedtls_sha256_finish(&ctx, hash);
    }

    mbedtls_sha256_free(&ctx);
    return ret;
}

/* returns 0 ONLY if the signature is valid; any other value = refuse */
static int ECDSA_signature_verify(const uint8_t *hash)
{
  /* Verfiy ECDSA SIGNATURE */
    mbedtls_ecp_group grp;
    mbedtls_ecp_point Q;
    /*
    * ECDSA signature pair (r, s) stored as multi-precision integers (bignums)
    * because their bit-length matches the curve size (256-bit), exceeding uint64_t.
    */
    mbedtls_mpi r, s;

    /* init everything first, so the _free calls at the end are always safe */
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);

    /* each step runs only if the previous one succeeded (ret == 0) */
    /* load the secp256r1 curve params */
    int ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    if (ret != 0)
    {
        UART_WRITE_STR("EC GROUP LOAD FAILED\r\n");
    }
    /* Read the public key point (04 | x | y) */
    if (ret == 0)
    {
        ret = mbedtls_ecp_point_read_binary(&grp, &Q, fw_public_key, sizeof(fw_public_key));
        if (ret != 0)
        {
            UART_WRITE_STR("EC POINT READ FAILED\r\n");
        }
    }
    /* Read r then s from the signature stored in the application header (big-endian) */
    if (ret == 0)
    {
        ret = mbedtls_mpi_read_binary(&r, header->signature, 32);
        if (ret != 0)
        {
            UART_WRITE_STR("EC MPI READ (r) FAILED\r\n");
        }
    }
    if (ret == 0)
    {
        ret = mbedtls_mpi_read_binary(&s, header->signature + 32, 32);
        if (ret != 0)
        {
            UART_WRITE_STR("EC MPI READ (s) FAILED\r\n");
        }
    }
    /* Verfiy the signature */
    if (ret == 0)
    {
        ret = mbedtls_ecdsa_verify(&grp, hash, HASH_LEN, &Q, &r, &s);
        if (ret == 0)
        {
            UART_WRITE_STR("ECDSA VERIFY OK\r\n");
        }
        else
        {
            UART_WRITE_STR("ECDSA VERIFY FAILED\r\n");
        }
    }

    /* always, even on error */
    mbedtls_ecp_group_free(&grp);
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    return ret;
}

static void print_ret(int ret)
{
    UART_WRITE_STR("ret=0x");
    uart_write_hex32((uint32_t)ret);
    UART_WRITE_STR("\r\n");
}

sb_status_t secure_boot_verify(uint32_t *stack, uint32_t *entry)
{
    *stack = 0u;
    *entry = 0u;

    if (header->magic != FIRMWARE_MAGIC)
    {
        return SB_BAD_MAGIC;
    }

    uint32_t size = header->size;
    if ((size == 0u) || (size > (APP_END - APP_VECTORS)))
    {
        return SB_BAD_SIZE;
    }

    uint8_t hash[HASH_LEN];
    int ret = hash_compute(hash);
    if (ret != 0)
    {
        print_ret(ret);
        return SB_HASH_ERROR;
    }

    ret = ECDSA_signature_verify(hash);
    if (ret != 0) 
    {
        print_ret(ret);
        return SB_BAD_SIGNATURE;
    }

    /* Place Version verif here so that we are sure the version number is authentificated */
    uint32_t min_version = rollback_counter_read();
    UART_WRITE_STR("MIN_VERSION=0x");
    uart_write_hex32(min_version);
    UART_WRITE_STR("\r\n");

    if (header->version < min_version)
    {
        return SB_ROLLBACK;
    }

    /* the first two words of the application's vector table */
    uint32_t mot1 = *(volatile uint32_t *)APP_VECTORS;          /* initial stack */
    uint32_t mot2 = *(volatile uint32_t *)(APP_VECTORS + 4u);   /* Reset_Handler */

    UART_WRITE_STR("MOT1=0x");
    uart_write_hex32(mot1);
    UART_WRITE_STR("\r\nMOT2=0x");
    uart_write_hex32(mot2);
    UART_WRITE_STR("\r\n");

    /* stack: RAM_END itself is valid (first push writes at RAM_END - 4) */
    if ((mot1 < RAM_START) || (mot1 > RAM_END))
    {
        return SB_BAD_STACK;
    }

    /* entry point: APP_END is NOT in the application -> >= */
    if ((mot2 < APP_VECTORS) || (mot2 >= APP_END))
    {
        return SB_BAD_ENTRY;
    }

    if(rollback_counter_increase_to(header->version) != 0)
    {
        UART_WRITE_STR("failed to update version number\r\n");
        return SB_OTP_ERROR;
    }

    *stack = mot1;
    *entry = mot2;

    return SB_OK;
}

void secure_boot_jump(uint32_t stack, uint32_t entry)
{
    hal_uart_flush();
    __asm volatile("cpsid i" ::: "memory");
    __asm volatile (
          "msr msp, %0 \n" /* %0 = operand 0 = a register holding mot1's value -> MSP (initial stack) */
          "bx %1       \n" /* %1 = operand 1 = a register holding mot2's value -> jump to the app's
                            * Reset_Handler (bit 0 = 1 keeps Thumb state) */
          :
          : "r"(stack), "r"(entry)
    );
    for (;;) { }
}
