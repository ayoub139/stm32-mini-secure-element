#include "drivers/mpu.h"
#include "drivers/uart.h"
#include "security/storage.h"
#include "drivers/svc.h"
#include "drivers/reg.h"

/* ARM Cortex-M4, PM0214
 * mpu and scb are part of the arm core, not st peripherals
 * so the addresses are in PM0214 not RM0090 (same on every cortex-m4) */

// scb base 0xE000ED00, each reg is 4 bytes so base + offset
#define SCB_BASE   0xE000ED00u
#define SCB_SHCSR  REG32(SCB_BASE + 0x24u)
// bit 16 = turn on the memmanage fault, without it a mpu violation goes to hardfault
// and we dont know where it happened
#define SCB_SHCSR_MEMFAULTENA (1u << 16)

// CFSR low byte = MMFSR (why the memmanage fault happened)
#define SCB_CFSR   REG32(SCB_BASE + 0x28u)
// MMFAR = the address the code tried to access
#define SCB_MMFAR  REG32(SCB_BASE + 0x34u)
#define SCB_CFSR_MMARVALID    (1u << 7)   /* MMFAR holds a valid fault address */
#define SCB_CFSR_DACCVIOL     (1u << 1)   /* Data accesss violation */
#define SCB_CFSR_IACCVIOL     (1u << 0)   /* Instruction access violation */


// base is just a number (address of the first reg), REG32 only on the registers
#define MPU_BASE   0xE000ED90u

// Indicates whether the MPU is present, and if so, how many
// regions it supports.
#define MPU_TYPE   REG32(MPU_BASE + 0x00u)

// The MPU_CTRL register:
// - Enables the MPU
// - Enables the default memory map background region
// - Enables use of the MPU when in the hard fault, Non-maskable Interrupt (NMI), and
//   FAULTMASK escalated handlers
#define MPU_CTRL   REG32(MPU_BASE + 0x04u)

// The MPU_RNR register selects which memory region is referenced by the MPU_RBAR and
// MPU_RASR registers.
#define MPU_RNR    REG32(MPU_BASE + 0x08u)

// The MPU_RBAR register defines the base address of the MPU region selected by the
// MPU_RNR register, and can update the value of the MPU_RNR register.
#define MPU_RBAR   REG32(MPU_BASE + 0x0Cu)

// The MPU_RASR register defines the region size and memory attributes of the MPU region
// specified by the MPU_RNR, and enables that region and any subregions.
#define MPU_RASR   REG32(MPU_BASE + 0x10u)


#define MPU_CTRL_ENABLE         (1u << 0)
// privdefena: everything outside the regions stays accessible for privileged code
// without it the flash where the code runs becomes forbidden -> crash
#define MPU_CTRL_PRIVDEFENA     (1u << 2)
#define MPU_RASR_ENABLE         (1u << 0)
// xn = execute never (for step 2, no code execution from ram)
#define MPU_RASR_XN             (1u << 28)
// size field bits 5:1 -> 5 bits -> 0x1F, region size = 2^(SIZE+1)
#define MPU_RASR_SIZE_Pos       1u
#define MPU_RASR_SIZE_Msk       (0x1Fu << MPU_RASR_SIZE_Pos)
// ap field bits 26:24 -> 3 bits -> 0x7
#define MPU_RASR_AP_Pos         24u
#define MPU_RASR_AP_Msk         (0x7u  << MPU_RASR_AP_Pos)

#define MPU_RAM_BASE 0x20000000u 
#define MPU_RAM_SIZE 17u
#define MPU_SECURE_RAM_SIZE 4u

#define MPU_FLASH_BASE 0x08000000u
#define MPU_FLASH_SIZE 20u
#define MPU_STORAGE_SIZE 17u

/* Since _secure_ram_start is a symbol from extern which ld and not a variable we should declare it as extern
    if we don't add [] it means we are accesing the first word of the zone et not the addresse
*/
extern uint8_t _secure_ram_start[];

extern uint8_t _secure_flash_start[];

// test zone for step 1
// - uint8_t x32 = 32 bytes (not uint32_t, that would be 128 bytes)
// - aligned(32): region base must be a multiple of its size, the mpu cuts memory
//   in 32 bytes boxes and protects a whole box. 5 low bits of the address must be 0
// - volatile: nobody reads this zone, so in -O2 the compiler removes the write
//   and the test proves nothing (same problem as memset on a key, CWE-14)
static uint8_t volatile mpu_test_zone[32] __attribute__((aligned(32)));


// send a string literal without its '\0'
// the text is written only once so the size can never be wrong (CWE-125/193)
// only for literals / arrays: on a pointer sizeof gives 4, not the length
#define UART_WRITE_STR(s)  hal_uart_write((const uint8_t *)(s), sizeof(s) - 1u)

#define MPU_REGION_COUNT 8u   // cortex-m4 mpu: regions 0..7 (MPU_TYPE says 8)

// ap = access permissions (3 bits), size = SIZE field (region = 2^(SIZE+1) bytes)
#define MPU_RASR_VALUE(ap, size, xn) \
    ((((ap)   << MPU_RASR_AP_Pos)   & MPU_RASR_AP_Msk)   | \
     (((size) << MPU_RASR_SIZE_Pos) & MPU_RASR_SIZE_Msk) | \
     ((xn) ? MPU_RASR_XN : 0u) | MPU_RASR_ENABLE)

// writes one region: number, base and attributes always go together
// (with 3 separate lines per region i copy pasted MPU_RNR = 1u for region 2
//  and silently erased region 1 -> no warning, no fault, protection gone)
// returns 0 if ok, -1 if the config is wrong
static int mpu_set_region(uint32_t number, uint32_t base, uint32_t rasr)
{
    // number is unsigned so no need to test >= 0
    if (number >= MPU_REGION_COUNT)
    {
        return -1;
    }

    // region size in bytes = 2^(SIZE + 1)
    uint32_t size_field = (rasr & MPU_RASR_SIZE_Msk) >> MPU_RASR_SIZE_Pos;
    if (size_field < 4u)
    {
        return -1;   // minimum region is 32 bytes (SIZE = 4)
    }
    uint32_t region_size = 1u << (size_field + 1u); // 1u << n = 2^n

    // base must be aligned on the region size, otherwise the mpu rounds it down
    // and part of the secret ends up outside the region
    if ((base & (region_size - 1u)) != 0u)
    {
        return -1;
    }

    MPU_RNR  = number;
    MPU_RBAR = base;
    MPU_RASR = rasr;
    return 0;
}

void mpu_init(void)
{
    int error = 0;

    // turn off mpu while we configure it
    MPU_CTRL = 0u;

    // A not configured region must not stay with random values (fail closed)
    // thats why we we decativate all 8 regions and then activate what we need
    for(uint32_t i = 0u; i < MPU_REGION_COUNT; ++i)
    {
        MPU_RNR  = i;
        MPU_RASR = 0u;
    }

    // region 0 : all RAM, RW for everyone (ap 011), execute never
    // 2^(17 + 1) = 256K because 2^17 = 128K < 192K of RAM
    error |= mpu_set_region(0u, MPU_RAM_BASE,
                            MPU_RASR_VALUE(0x3u, MPU_RAM_SIZE, 1u));

    // region 1 : test zone, privileged read only (ap 101), unprivileged nothing
    error |= mpu_set_region(1u, (uint32_t)mpu_test_zone,
                            MPU_RASR_VALUE(0x5u, 4u, 1u));

    // region 2 : free

    // region 3 : flash code, privileged read only (ap 110), unprivileged read only
    // 2^(20 + 1) = 2M because 2^20 = all the flash
    error |= mpu_set_region(3u, MPU_FLASH_BASE,
                            MPU_RASR_VALUE(0x6u, MPU_FLASH_SIZE, 0u));

    // region 4 : PAGE(A/B) (PIN counter), privileged read write only (ap 001), unprivileged nothing
    // 2^(17 + 1) = 256K 
    error |= mpu_set_region(4u, STORAGE_PAGE_A_START,
                            MPU_RASR_VALUE(0x1u, MPU_STORAGE_SIZE, 1u));
    
    //region 5 : a safe in flash memeory for expected_pin (const uint8_t)
    // privileged read only (ap 101), unpriv no access
    // 32 bytes
    error |= mpu_set_region(5u, (uint32_t)_secure_flash_start,
                            MPU_RASR_VALUE(0x5u, 4u, 1u));

    //region 6 : free

    // region 7 : secure zone (pin_context + pin_storage, placed by the .ld)
    // ap 001 = privileged read write only, unprivileged nothing
    error |= mpu_set_region(7u, (uint32_t)_secure_ram_start,
                            MPU_RASR_VALUE(0x1u, MPU_SECURE_RAM_SIZE, 1u));


    
    // fail closed: a wrong config means a protection is missing -> dont start
    // (mpu stays off here, but the card never reaches the apdu loop)
    if (error != 0)
    {
        UART_WRITE_STR("MPU CONFIG ERROR\r\n");
        while (1)
        {
        }
    }

    // Turn on Memmanage (|= here because shcsr has other bits we dont touch)
    SCB_SHCSR  |= (SCB_SHCSR_MEMFAULTENA);
    // turn on MPU, enable + privdefena in the SAME write
    // if enable comes first alone, the code flash is forbidden before privdefena -> crash
    MPU_CTRL   = (MPU_CTRL_ENABLE | MPU_CTRL_PRIVDEFENA);

    // barriers: make sure the new config is applied before the next instruction
    __asm volatile ("dsb" ::: "memory");
    __asm volatile ("isb" ::: "memory");
}

// writes in the read only zone -> must trigger memmanage
// only called with -DMPU_FAULT_TEST (see main.c), not in the normal firmware
void mpu_test_write(void)
{
    mpu_test_zone[0] = 0xAA;
}


/* Overrides the weak MemManage_Handler of the startup file (exact name!). */
// the name must match the startup file exactly, with a small h it compiles
// but the Default_Handler runs instead (silent infinite loop)
// naked: the compiler adds nothing (no push, no sub sp) so sp still points on
// the exception frame the cpu pushed (r0 r1 r2 r3 r12 lr pc xpsr)
// lr bit 2 (EXC_RETURN) tells which stack was used: 0 = msp, 1 = psp
__attribute__((naked)) void MemManage_Handler(void)
{
    __asm volatile (
        "tst   lr, #4            \n"  // test bit 2 of lr (4 = 0b100)
        "ite   eq                \n"  // if bit 2 == 0 ... else ...
        "mrseq r0, msp           \n"  //   then r0 = msp
        "mrsne r0, psp           \n"  //   else r0 = psp
        "b     mem_manage_report \n"  // jump to C with r0 = frame
    );
}

// not static: the only call is hidden in the asm above, the compiler cant see it
// not in mpu.h either: nobody else should call it
// uart must be init before mpu_init because this function uses it
// keep it simple: the program state may be corrupted when we get here
void mem_manage_report(uint32_t *frame)
{
    uint32_t cfsr  = SCB_CFSR;
    uint32_t mmfar = SCB_MMFAR;

    // cfsr printed first, in every case, so even an unexpected fault gives info
    UART_WRITE_STR("MPU FAULT CFSR=0x");
    uart_write_hex32(cfsr);

    // parentheses around the & : != is done before & in C
    // (without them i was testing bit 0 instead of bit 1, -Wparentheses warning)
    if ((cfsr & SCB_CFSR_DACCVIOL) != 0u)
    {
        UART_WRITE_STR(" DATA @ 0x");
        // mmfar is shared with bfar on cortex-m4, only trust it if mmarvalid is set
        if ((cfsr & SCB_CFSR_MMARVALID) != 0u)
        {
            uart_write_hex32(mmfar);
        }
        else
        {
            UART_WRITE_STR("????????");
        }
    }
    else
    {
        if ((cfsr & SCB_CFSR_IACCVIOL) != 0u)
        {
            // xn fault: mmfar is not written, the faulting address is the
            // stacked pc (frame[6] = sp + 0x18, fixed by the architecture)
            UART_WRITE_STR(" EXEC @ 0x");
            uart_write_hex32(frame[6]);
        }
        else
        {
            // stacking fault (mstkerr / munstkerr) or something unexpected
            UART_WRITE_STR(" OTHER");
        }
    }

    UART_WRITE_STR("\r\n");

    /* Fail closed: never resume after a memory violation. */
    // returning = same faulting instruction again, or a 2nd chance for an attacker
    // on a real card: log the event in flash and lock the card / erase keys
    while (1)
    {
    }
}

static uint16_t ram_code[1] = { 0x4770u }; /* bx lr*/

void mpu_test_exec(void)
{
    void (*fn)(void) = (void (*)(void))((uint32_t)ram_code | 1u);
    fn();
    UART_WRITE_STR("XN FAILED\r\n");
}

void read_control(void)
{
    uint32_t value; 
    __asm volatile ("mrs %0, CONTROL" : "=r"(value));
    svc_write_str("CONTROL=0x");
    svc_write_hex32(value);
    svc_write_str("\r\n");
    if ((value & 0x1u) != 0u) svc_write_str("UNPRIVILEGED\r\n");
    else                      svc_write_str("PRIVILEGED\r\n");

}

void mpu_drop_privilege(void)
{
    uint32_t value;
    __asm volatile ("mrs %0, CONTROL" : "=r"(value));
    value |= 0x1u; // set bit 0 = unprivileged
    __asm volatile ("msr control, %0" :: "r"(value) : "memory");
    __asm volatile ("isb" ::: "memory");   // applique le changement avant l'instruction suivante

}