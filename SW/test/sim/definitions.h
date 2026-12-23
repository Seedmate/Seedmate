// Seedmate simulator: stands in for the generated config/v2/definitions.h (and
// for <xc.h>) when the firmware is built for the PC. The firmware sources are
// compiled unchanged; every register they name is declared here.
//
// Registers the firmware waits on (keys, timers, status bits) are macros that
// call into sim.c, so each read lets the simulated time advance and the test
// script press keys. The rest are plain variables.
#ifndef DEFINITIONS_H
#define DEFINITIONS_H

#define __USE_MINGW_SETJMP_NON_SEH      // See the note on longjmp() below
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define CPU_CLOCK_FREQUENCY 24000000U
typedef unsigned int uint;          // From <xc.h> on the device

void SYS_Initialize(void *data);
void sim_tick(void);
#define SYS_Tasks() sim_tick()

// Core timer: 12 MHz, from the simulated time
uint32_t sim_count(void);
#ifdef SIM_WHERE                        // Which line reads the core timer, for comparing two builds
uint32_t sim_count_at(int line);
#define _CP0_GET_COUNT() sim_count_at(__LINE__)
#else
#define _CP0_GET_COUNT() sim_count()
#endif

// What the exception of "fault cpu" says: a data bus error (ExcCode 7), and where
#define _CP0_GET_CAUSE() (7u << 2)
#define _CP0_GET_EPC() 0x9D012344u

// Ports: one field per pin the firmware names. Keys read 1 when released.
typedef struct { unsigned RA2, RA4; } sim_porta_t;
typedef struct { unsigned RB2, RB3, RB4, RB5, RB8, RB10; } sim_portb_t;
typedef struct { unsigned RC0, RC1, RC2, RC3; } sim_portc_t;
sim_porta_t *sim_porta(void);
sim_portb_t *sim_portb(void);
sim_portc_t *sim_portc(void);
#define PORTAbits (*sim_porta())
#define PORTBbits (*sim_portb())
#define PORTCbits (*sim_portc())

// Timer 1 (entropy jitter): a free running 16 bit counter
uint32_t sim_tmr1(void);
#define TMR1 sim_tmr1()
typedef struct { unsigned ON, SIDL, TCKPS, TCS, TGATE; } sim_t1con_t;
extern sim_t1con_t T1CONbits;
extern uint32_t PR1;
typedef struct { unsigned T1MD; } sim_pmd4_t;
extern sim_pmd4_t PMD4bits;

// UART2 (QR scanner): a byte written to U2TXREG goes to the simulated GM861,
// what it answers is read from U2RXREG or handed to the read callback
typedef struct { unsigned OERR, FERR, PERR, URXDA, URXEN, UTXBF, UTXEN; } sim_u2sta_t;
typedef struct { unsigned ON, PDSEL, STSEL, UEN; } sim_u2mode_t;
sim_u2sta_t *sim_u2sta(void);
#define U2STAbits (*sim_u2sta())
extern sim_u2mode_t U2MODEbits;
extern uint32_t U2MODE, U2BRG, U2TXREG;
uint32_t sim_u2rx(void);
#define U2RXREG sim_u2rx()
typedef enum { UART_ERROR_NONE = 0, UART_ERROR_PARITY = 8 } UART_ERROR;
typedef void (*UART_CALLBACK)(uintptr_t context);
bool UART2_Read(void *buffer, const size_t size);
bool UART2_ReadAbort(void);
void UART2_ReadCallbackRegister(UART_CALLBACK callback, uintptr_t context);
UART_ERROR UART2_ErrorGet(void);

// SPI3 (SD card): the byte written to SPI3BUF is exchanged with the card when
// the firmware polls SPIRBF, which it does once after every write
typedef struct { unsigned SPIRBF; } sim_spistat_t;
extern sim_spistat_t SPI1STATbits;
sim_spistat_t *sim_spi3stat(void);
#define SPI3STATbits (*sim_spi3stat())
extern uint32_t SPI3BUF, SPI3CON, SPI3BRG, SPI1CON, SPI1BRG, SPI1BUF;

// ADC (battery): every conversion is done at once, the value from the script
typedef struct { unsigned DONE, MODE12, ON, SAMP, SSRC; } sim_ad1con1_t;
typedef struct { unsigned ADCS, SAMC; } sim_ad1con3_t;
typedef struct { unsigned VBGADC; } sim_ancfg_t;
sim_ad1con1_t *sim_ad1con1(void);
#define AD1CON1bits (*sim_ad1con1())
extern sim_ad1con3_t AD1CON3bits;
extern sim_ancfg_t ANCFGbits;
extern uint32_t AD1CON1, AD1CON2, AD1CON3, AD1CHS;
uint32_t sim_adc(void);
#define ADC1BUF0 sim_adc()

// System: unlock key, peripheral disable, software reset (ends the run)
extern uint32_t SYSKEY, PMD1CLR, RSWRSTSET;
uint32_t sim_reset(void);
#define RSWRST sim_reset()
#define _PMD1_ADCMD_MASK   0x00000001u
#define _RSWRST_SWRST_MASK 0x00000001u

// Device serial number and flash write protection (SETTINGS > MCU SERIAL NUMBER)
extern uint32_t UDID1, UDID2, NVMPWP, NVMBWP;
#define _NVMPWP_PWP_MASK      0x00FFFFFFu
#define _NVMPWP_PWPULOCK_MASK 0x80000000u
#define _NVMBWP_BWP0_MASK     0x00000100u
#define _NVMBWP_BWP1_MASK     0x00000200u
#define _NVMBWP_BWP2_MASK     0x00000400u
#define _NVMBWP_BWPULOCK_MASK 0x00008000u

// The stack measurement paints the free stack up to its own frame: here the
// "stack" is a block of sim.c (_splim to _stack) and the frame is its top.
// AUTO UNLOAD leaves a flow with longjmp(): the PC's default one unwinds
// the Windows stack frames, which the firmware's jump is not. The macro at the
// top of this file asks the compiler's setjmp.h for the plain kind (registers
// saved and restored, as on the device).
#include <setjmp.h>
// Only stack_paint() asks for it: sim_stack_top() also clears the PC's own dead
// stack below the caller, as the paint does on the device. Without it a slot
// that a later frame never writes still showed the flow before (ram command).
void *sim_stack_top(void);
#define __builtin_frame_address(n) sim_stack_top()
// STACK OVERFLOW wipes the whole RAM of the device; here only that block, the
// variables being the PC's (test/mplab/run_binary.py ram checks the real one)
#define RAM_START ((uintptr_t)_splim)
#define __builtin_disable_interrupts() 0u

#endif // DEFINITIONS_H
