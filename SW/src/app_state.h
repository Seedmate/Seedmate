/*******************************************************************************
 * Project:     SeedMate
 * File:        app_state.h
 *
 * Summary:
 *   Application state variables defined in main.c and read by screens.c.
 *   Including this header in main.c lets the compiler check each declaration
 *   against its definition.
 ******************************************************************************/

#ifndef APP_STATE_H
#define APP_STATE_H

#include <stdint.h>
#include <stdbool.h>
#include "app_defs.h"
#include "sha256.h"            // BYTE

// Menu / navigation
extern int main_pointer;
extern int obfuscation_pointer;
extern bool seedqr_enabled;
extern uint8_t idle_option;
extern uint8_t kef_steps;
extern bool sdwrite_enabled;
extern bool decoy_enabled;
extern bool stopwatch_enabled;
extern bool prevtx_optional;
extern bool SD_ready;
extern int SD_page;

// Entropy buffer, seed size and entropy progress
extern BYTE data_array_256b[36];
extern int last_input_len;
extern int size_pointer;
extern int bit_count_dice;
extern char dice_string_buf[char_hash_limit];

// SD card sector scratch buffer
extern uint8_t buffer[512];

// Battery voltage (main.c)
bool battery_is_low(void);
bool battery_text(char *line);

// BIP85 child seed configuration
extern int bip85_size;
extern int bip85_index;
extern int bip85_cursor;

// Obfuscation configuration
extern int obfus_cursor;
extern int obfus_dir_op;
extern int obfus_amount;

// XOR merge
extern bool capturing_xor_word;
extern int xor_merge_words_available;

// Mnemonic to cards
extern int card_rank_pointer;
extern int card_suit_pointer;
extern int card_field_pointer;
extern uint8_t card_sequence[132];
extern int card_sequence_len;
extern int card_decks_needed;
extern int card_view_page;
extern const char card_rank_chars[13];
extern const char card_suit_chars[4];
extern const char * const card_entropy_map[52];

// Helpers still defined in main.c (candidates for mnemonic.c / sd_card.c)
int read_entropy_bit(const BYTE data_array[36], int bit_index);
int read_11bit_value(const BYTE data_array[36], int index);
const char* get_confirmed_word_from_entropy(const BYTE data_array[36], int index);
bool sd_init(void);
bool sd_read_block(uint32_t sector, uint8_t *buffer);
bool sd_read_partial(uint32_t sector, uint32_t offset, uint32_t count, uint8_t *dst);

// An encrypted (KEF) seed slot (main.c)
bool sd_sector_is_kef(const uint8_t *b);
uint8_t sd_share_id_code(uint8_t id);
uint8_t sd_slot_share_id(const uint8_t *b);

// Stack measurement (main.c): deepest use since power-on and the stack size
uint32_t stack_peak_bytes(void);
uint32_t stack_size_bytes(void);

#endif // APP_STATE_H
