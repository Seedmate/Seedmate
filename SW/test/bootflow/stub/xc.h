// The registers bootloader/src/main.c uses, as plain variables (test_boot_flow.c)
#ifndef BOOTFLOW_XC_H
#define BOOTFLOW_XC_H
#include <stdint.h>
typedef struct { unsigned RA2, RB2, RB5, RB10, RC1; } port_bits_t;
typedef struct { unsigned TRISA2, TRISB5; } tris_bits_t;
typedef struct { unsigned LATB5; } lat_bits_t;
extern port_bits_t PORTAbits, PORTBbits, PORTCbits;
extern tris_bits_t TRISAbits, TRISBbits;
extern lat_bits_t LATBbits;
extern uint32_t SPI1CON, SPI3CON, NVMKEY, NVMCONCLR;
// The two protection registers: a write that does not take is simulated by
// handing out another address every time
volatile uint32_t *reg_pwp(void), *reg_bwp(void);
#define NVMPWP (*reg_pwp())
#define NVMBWP (*reg_bwp())
#define _NVMCON_WREN_MASK 0x4000u
#define _NVMBWP_BWP0_MASK 0x100u
#define _NVMBWP_BWP1_MASK 0x200u
#define _NVMBWP_BWP2_MASK 0x400u
#define _NVMBWP_BWPULOCK_MASK 0x8000u
#define _NVMPWP_PWP_MASK 0x00FFFFFFu
#define _NVMPWP_PWPULOCK_MASK 0x80000000u
#define __builtin_disable_interrupts() ((void)0)
#endif
