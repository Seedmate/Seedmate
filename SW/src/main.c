/*******************************************************************************
 * Project:     SeedMate
 * File:        main.c
 *
 * Summary:
 *   Main application entry point for the SeedMate firmware.
 *
 * Description:
 *   This firmware runs on a PIC32MM-based platform with TFT display, buttons,
 *   SD card support, QR generation, and entropy capture features. It provides
 *   an offline workflow to create, load, transform, split, merge, display,
 *   and export BIP39-compatible seed data.
 *
 * Main responsibilities:
 *   - Initialize hardware and application services
 *   - Handle user input and screen navigation
 *   - Capture entropy from supported input sources
 *   - Manage seed generation and validation
 *   - Support XOR and Shamir-based operations
 *   - Export data through QR and SD card features
 *
 * Notes:
 *   - This project is intended for offline use
 *   - Security-sensitive data should be handled carefully at all times
 *
 * Author:      Seedmate
 * Date:        01/10/2026
 * Version:     v1.8                               
 * License
 * 
 * This project is licensed under the MIT License.
 * 
 * MIT License
 * 
 * Copyright (c) 2026 Seedmate
 * 
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 * 
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 * 
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 ******************************************************************************/

// *****************************************************************************
// *****************************************************************************
// Section: Included Files
// *****************************************************************************
// *****************************************************************************

#include <stddef.h>                     // Defines NULL
#include <stdbool.h>                    // Defines true
#include <stdlib.h>                     // Defines EXIT_FAILURE
#include "definitions.h"                // SYS function prototypes
#include "SPI.h"                        // SPI functions
#include "TFT.h"                        // TFT functions
#include "sha256.h"
#include "sha512.h"
#include "kdf.h"
//#include "screens.h"
#include "words_opt.h"
#include <string.h>
#include "SSS/shamir.h"
#include "QRCode-master/src/qrcode.h"
#include "memzero.h"
#include "bytewords.h"
#include "sampler.h"
#include "fountain.h"
#include "bbqr.h"
#include "app_defs.h"
#include "app_state.h"
#include "screens.h"
#include "psbt.h"
#include "sd_files.h"
#include "ur_encode.h"
#include "psbt_sign.h"
#include "descriptor.h"
#include "snake.h"
#include "settings.h"
#include "EFF_short.h"
#include "bip85.h"
#include "vault.h"
#include "sd_clone.h"
#include "nostr.h"
#include "crypto/fault_handler.h"
#include "kef.h"
#include "recovery.h"
#include <setjmp.h>

// The idle timer of AUTO UNLOAD runs in app_tasks(): every wait for a key calls it
static void app_tasks(void);
static void stack_check(void);
static void idle_touch(void);
static bool idle_expired(void);




    #include "crypto/ripemd160.h"
    #include "crypto/bignum.h"
    #include "crypto/bip32.h"
    #include "crypto/secp256k1.h"       
    #include "crypto/segwit_addr.h"     
    
    typedef struct {
        char address[90];
        char fingerprint[9]; 
        char xpub[112];
        char zpub[112];
    } BitcoinBip84Result;

    //SD
    #define SD_CS     PORTBbits.RB5

    // Pin mapping
    #define LED       PORTAbits.RA2   // CPU activity led

    // LCD
    #define LED_LCD   PORTBbits.RB10  // TFT backlight control

    // Buttons
    #define BT1       PORTBbits.RB2   // Button 1
    #define BT2       PORTCbits.RC0  // Button 2
    #define BT_OK     PORTCbits.RC1  // Button 3
    #define BT4       PORTBbits.RB3   // Button 4
    #define BT5       PORTCbits.RC2  // Button 5
    #define BT6       PORTAbits.RA4   // Button 6

    // ============================================================================
    // Bootloader Shared Memory Flags
    // ============================================================================
    #define UPDATE_FLAG_ADDR ((volatile uint32_t *)0x80007FF8)    // Above the RAM of the linker scripts (audit IND-H4)
    #define MAGIC_WORD_UPDATE 0x55AA1234U

    




bool seedqr_enabled = false;        // Permanent settings (settings.c), loaded at power-on
bool sdwrite_enabled = false;       // Writing seeds to the SD card
bool decoy_enabled = false;         // Off by default: a new user would only see a snake game
bool stopwatch_enabled = false;     // STOPWATCH in CREATE: its entropy cannot be checked
bool prevtx_optional = false;       // SIGN WITHOUT PREV TX: inputs without their previous tx are signed, with a warning
int settings_pointer = 0;
















// SSS limits

// Set to 1 to enable SSS coefficient debugging screen. Set to 0 for production.
#define SSS_DEBUG 0


#define SHA512_SIZE 64          // SHA512 output size
#define BLOCK_SIZE 128 // SHA512 block size


char bip84_passphrase[200] = {0}; // Holds the optional BIP39 passphrase


// UP / DOWN held down repeat: first after KEY_REPEAT_FIRST_MS, then every
// KEY_REPEAT_NEXT_MS (lists and numbers). OK, LEFT and RIGHT never do; BACK
// only as DEL in the text editor.
#define KEY_REPEAT_FIRST_MS     500u
#define KEY_REPEAT_NEXT_MS      120u

//Text editor
// Title on line y=2, text in a 5-line window (y 15..63) and the keyboard
// below the separator: 3 rows of 9 keys plus a column for CANCEL / SAVE and
// a last row split in RETURN / QR / die, then the 2x3 control keys at the
// bottom left of the button grid.
#define EDITOR_TEXT_TOP     15
#define EDITOR_TEXT_HEIGHT  50      // 5 lines of 10 px
#define EDITOR_TEXT_CLEAR_Y 64      // Last pixel row of the text area
#define KBD_SEPARATOR_Y     65
#define KBD_TOP             67      // Top outline of the first key row
#define KBD_LEFT            1
#define KBD_CELL_W          12
#define KBD_CELL_H          11
#define KBD_COLS            9
#define KBD_ROWS            3
#define KBD_SIDE_LEFT       112     // Column of CANCEL / SAVE / RETURN
#define KBD_SIDE_RIGHT      158
#define KBD_SPLIT_1         127     // Last row of the side column: RETURN | QR | die
#define KBD_SPLIT_2         142
#define KBD_BOX_COLOR       0x8410  // Dark gray key outlines
// 2x3 control keys (aA, up, #@ / left, down, right): rows aligned with the
// button grid, in their own box that ends 5 px left of it (x 1-58)
#define KBD_CTRL_TOP        105
#define KBD_CTRL_ROW_H      10

// Keyboard focus indices: 0..26 are the keys (26 is the space), then the
// side column; 30..35 are the control keys; 36, 37 the QR and die keys
// next to RETURN
#define KBD_SPACE   26
#define KBD_CANCEL  27
#define KBD_SAVE    28
#define KBD_RETURN  29
#define KBD_QR      36
#define KBD_DIE     37
#define KBD_LAST    37

#define LAYER_ABC 0
#define LAYER_ABC_UPPER 1
#define LAYER_NUM 2
#define LAYER_SYM 3
// 26 keys per layer, in alphabetical / reading order (key 26 is the space).
// NUM and SYM together hold every printable ASCII symbol exactly once;
// empty slots are 0 (drawn blank, nothing inserted).
const char kbd_abc[27] = "abcdefghijklmnopqrstuvwxyz";
const char kbd_ABC[27] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const char kbd_num[27] = "1234567890.,-_!?@#$%&*+=/:";
const char kbd_sym[27] = "()[]{}<>;'\"`~^|\\";

#define PASSPHRASE_MODE false
#define NOTE_MODE true


int erase_pointer = 0;
int main_pointer = 0;               // Function id (cMAIN_*) of the flow in progress
int main_sel = 0;                   // Selected position of the main menu
int opsec_pointer = 0;              // Selected position of the OPSEC menu
int tools_pointer = 0;              // Selected position of the TOOLS menu
int obfuscation_pointer =0;
int sss_pointer = 0;
int resource_pointer = 0;
uint8_t  selected_share_id = 1;
static uint8_t split_n = 9;             // N of the Shamir split, for the arrow of the words screen
int shares_loaded = 0;
int SSS_K = 2;                  // Shamir threshold k

int bip85_size = cSIZE_12;
int bip85_index = 0;
#define BIP85_INDEX_MAX 9999999         // 7 digits: what print_derive_info() and the config screen show (audit IND-L1)
int bip85_cursor = 0;

int bip84_menu_pointer = 0;
static int sign_menu_pointer = 0;
static bool sign_menu_descriptor = false;   // The FROM QR / FROM SD menu imports a descriptor
static bool psbt_inspect_only = false;      // REVIEW PSBT (TOOLS): the PSBT is only shown, never signed
static int address_menu_pointer = cADDRESS_RECEIVE;     // ADDRESSES menu: chain shown
// The index shown on RECEIVE ADDRESS and on CHANGE ADDRESS, one per branch, as
// a wallet keeps them (asked by the user on 2026-12-21): going to receive 5
// leaves change where it was; 16 bits each, the index the screen shows, so
// they take the 4 B the one index of 32 bits took
static uint16_t bip84_address_index[2];
static uint16_t *address_index(void) {
    return &bip84_address_index[(address_menu_pointer == cADDRESS_CHANGE) ? 1 : 0];
}
int bip84_extended_key_page = 0;
bool bip84_qr_return_to_menu = false;
bool bip84_qr_return_to_info = false;

bool bip84_account_cached = false;
char bip84_cached_xpub[115] = {0}; 
char bip84_cached_zpub[115] = {0}; 

HDNode bip84_receive_node_cache;
HDNode bip84_change_node_cache;
static char shown_addr[64];                 // Address on screen, see shown_address(); bc1p... is 62 characters
static uint32_t shown_addr_chain, shown_addr_index;
static uint8_t shown_addr_script;           // bip84_script, plus 0x80 for a multisig address
static uint8_t shown_addr_loads;            // ms_wallet_loads of a multisig address
static bool shown_addr_valid;

HDNode bip84_account_node;
uint32_t bip84_master_fingerprint = 0;
uint32_t bip84_account_parent_fingerprint = 0;

// Multisig (P2WSH, m/48'/0'/0'/2') account, derived only when the BIP84 menu
// is switched to multisig mode
static bool bip84_multisig_mode = false;

// Script type of the wallet, chosen in CONFIG for the session. NATIVE SEGWIT
// and NESTED SEGWIT work, single and multi sig; TAPROOT (BIP86 key path) and
// LEGACY (BIP44 P2PKH) single sig only.
#define SCRIPT_LEGACY   0       // m/44', 1... addresses
#define SCRIPT_NESTED   1       // m/49', 3... (multisig P2SH-P2WSH, m/48'/0'/n'/1')
#define SCRIPT_NATIVE   2       // m/84', bc1q... (multisig P2WSH, m/48'/0'/n'/2')
#define SCRIPT_TAPROOT  3       // m/86', bc1p...
static uint8_t bip84_script = SCRIPT_NATIVE;
static const char *const script_name[4] = {"LEGACY", "NESTED SEGWIT", "NATIVE SEGWIT", "TAPROOT"};
static const char *const script_key[4] = {"LEG", "NEST", "NATV", "TAPR"};      // In a grid cell
static const char *const script_prefix[2][4] = {
    {"1...", "3...", "BC1Q...", "BC1P..."},
    {"M/N...", "2...", "TB1Q...", "TB1P..."}
};

// Network of the wallet, chosen in CONFIG for the session: testnet (also
// signet: the same keys and addresses) uses coin type 1', the tpub family of
// extended keys and tb1 / 2 / m-n addresses. Back to mainnet when the seed
// is unloaded.
static bool bip84_testnet = false;

static uint32_t coin_type(void) {
    return bip84_testnet ? 1 : 0;
}

// Address encodings of a network: bech32 prefix, P2PKH and P2SH versions
static const char *net_hrp(bool testnet) {
    return testnet ? "tb" : "bc";
}
#define NET_P2PKH(t)    ((uint8_t)((t) ? 0x6F : 0x00))
#define NET_P2SH(t)     ((uint8_t)((t) ? 0xC4 : 0x05))

// Extended public key versions (BIP32 and SLIP-132) of the wallet's network
#define KEY_XPUB    0       // xpub / tpub
#define KEY_YPUB    1       // ypub / upub: BIP49
#define KEY_ZPUB    2       // zpub / vpub: BIP84
#define KEY_YPUB_MS 3       // Ypub / Upub: P2SH-P2WSH multisig
#define KEY_ZPUB_MS 4       // Zpub / Vpub: P2WSH multisig
static uint32_t key_version(uint8_t kind) {
    static const uint32_t v[2][5] = {
        {0x0488B21E, 0x049D7CB2, 0x04B24746, 0x0295B43F, 0x02AA7ED3},
        {0x043587CF, 0x044A5262, 0x045F1CF6, 0x024289EF, 0x02575483}
    };
    return v[bip84_testnet][kind];
}

// Name of the account key on screen: XPUB, or the SLIP-132 YPUB (nested) /
// ZPUB; on testnet TPUB, UPUB, VPUB
static const char *key_name(bool slip132) {
    static const char *const n[2][3] = {{"XPUB", "YPUB", "ZPUB"}, {"TPUB", "UPUB", "VPUB"}};
    return n[bip84_testnet][!slip132 ? 0 : (bip84_script == SCRIPT_NESTED) ? 1 : 2];
}

// A screen title, followed on testnet by "TESTNET" in yellow
static void draw_net_title(const char *title, bool testnet) {
    draw_title_pair(title, ST7735_LIGHTGREY, testnet ? "TESTNET" : "", ST7735_YELLOW);
}

// Single sig account: m/49' (P2SH-P2WPKH, 3...) for NESTED SEGWIT, m/86'
// (P2TR, bc1p...) for TAPROOT, m/44' (P2PKH, 1...) for LEGACY, otherwise
// m/84' (P2WPKH, bc1q...)
static bool single_nested(void) {
    return bip84_script == SCRIPT_NESTED;
}

static bool single_taproot(void) {
    return bip84_script == SCRIPT_TAPROOT;
}

static bool single_legacy(void) {
    return bip84_script == SCRIPT_LEGACY;
}

static uint32_t single_purpose(void) {
    return single_nested() ? 49 : single_taproot() ? 86 : single_legacy() ? 44 : 84;
}

// Single sig accounts with the plain xpub only (no SLIP-132 page): taproot, legacy
static bool single_xpub_only(void) {
    return !bip84_multisig_mode && (single_taproot() || single_legacy());
}

// BIP48 script type of the multisig account: 1' P2SH-P2WSH for NESTED
// SEGWIT, otherwise 2' P2WSH
static uint32_t ms_script_index(void) {
    return single_nested() ? 1 : 2;
}

// Hash160 (RIPEMD160 of SHA256) of 'data'; recovery.c uses it too
#define hash160_of recovery_hash160
void recovery_hash160(const uint8_t *data, uint32_t len, uint8_t out[20]) {
    uint8_t sha[32];
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, sha);
    ripemd160(sha, 32, out);
    memzero(sha, sizeof(sha));
}

// The 20 bytes a single sig output pays to for compressed key 'pub': the key
// hash of P2WPKH, or for nested the script hash of its redeem script
// OP_0 <20 byte key hash>
static void single_script_hash(const uint8_t pub[33], bool nested, uint8_t out[20]);

// True if 'script' pays to witness script 'ws': P2WSH, or for nested the P2SH
// of OP_0 <sha256(ws)>
static bool ms_script_matches(const uint8_t *script, uint32_t script_len,
                              const uint8_t *ws, uint32_t ws_len, bool nested) {
    if (!nested) { return psbt_p2wsh_matches(script, script_len, ws, ws_len); }
    uint8_t redeem[34];
    uint8_t hash[20];
    SHA256_CTX ctx;
    if (script_len != 23 || script[0] != 0xA9 || script[1] != 0x14 || script[22] != 0x87) { return false; }
    redeem[0] = 0x00;
    redeem[1] = 0x20;
    sha256_init(&ctx);
    sha256_update(&ctx, ws, ws_len);
    sha256_final(&ctx, &redeem[2]);
    hash160_of(redeem, sizeof(redeem), hash);
    return memcmp(hash, &script[2], 20) == 0;
}

static void single_script_hash(const uint8_t pub[33], bool nested, uint8_t out[20]) {
    uint8_t redeem[22];
    hash160_of(pub, 33, &redeem[2]);
    if (!nested) {
        (void)memcpy(out, &redeem[2], 20);
        return;
    }
    redeem[0] = 0x00;
    redeem[1] = 0x14;
    hash160_of(redeem, sizeof(redeem), out);
}
static bool ms_account_cached = false;
static HDNode ms_account_node;          // m/48'/0'/0'/2'
static HDNode ms_receive_node_cache;    // .../0
static HDNode ms_change_node_cache;     // .../1
static uint32_t ms_account_parent_fingerprint = 0;

// Account index of m/84'/0'/account' and m/48'/0'/account'/2'. The coin
// level nodes stay cached so changing the account skips the PBKDF2.
#define BIP84_ACCOUNT_MAX 255   // Keeps the crypto-account QR in one version 8 code (9 on testnet)
#define ACCOUNT_OVER_TEXT "ACCOUNT OVER 255"     // A PSBT or descriptor key past BIP84_ACCOUNT_MAX
static uint32_t bip84_account_index = 0;
static HDNode bip84_coin_node;          // m/84'/0', or m/49'/0' for nested (1' on testnet)
static uint32_t bip84_coin_purpose;     // 84 or 49: the purpose bip84_coin_node is for
static bool bip84_coin_testnet;         // The network bip84_coin_node is for
static HDNode ms_coin_node;             // m/48'/0' (m/48'/1' on testnet)
static uint32_t ms_coin_script;         // 1 or 2: the BIP48 script type ms_account_node is for

// Multisig wallet (cosigner xpubs) from IMPORT DESCRIPTOR, for this session
// only: it applies only to the seed and account it was checked against
// (ms_wallet_active) and is wiped when the seed is unloaded
static desc_wallet_t ms_wallet;
static bool ms_wallet_loaded = false;
static uint8_t ms_wallet_seed_tag[8];
static uint32_t ms_wallet_account;
static uint8_t ms_wallet_loads;         // Goes up with every wallet loaded (FROM VAULT leaves its list)
static bool ms_wallet_active(void);
static uint32_t desc_key_fingerprint(const desc_key_t *k);
static bool ms_wallet_address(const desc_wallet_t *w, uint32_t change, uint32_t index, char *addr, size_t cap);

// Menu position -> cBIP84_* option (the same entries in both modes)
static const uint8_t bip84_options[cBIP84_n_opt] = {
    cBIP84_SIGN, cBIP84_PASSPHRASE, cBIP84_DERIVE, cBIP84_VAULT, cBIP84_XPUB,
    cBIP84_ADDRESSES, cBIP84_CONFIG, cBIP84_UNLOAD
};

static int bip84_option(void) {
    return bip84_options[bip84_menu_pointer];
}

static int bip84_option_count(void) {
    return cBIP84_n_opt;
}

// ADDRESSES menu: the position is the option; multisig adds EXPORT and
// IMPORT DESCRIPTOR (cADDRESS_EXPORT, cADDRESS_IMPORT) after SCAN ADDRESS
static int address_option(void) {
    return address_menu_pointer;
}

static int address_count(void) {
    return bip84_multisig_mode ? cADDRESS_IMPORT + 1 : cADDRESS_n_opt;
}

// XOR Globals moved from main()
int xor_pointer = 0;
static bool xor_from_create = false;   // The XOR flow was opened as CREATE > MIX ENTROPY
static SHA256_CTX stopwatch_ctx;       // STOPWATCH seed: every timer sample, hashed at the end
BYTE xor_merge_word1[32] = {0};
BYTE xor_merge_word2[32] = {0};
BYTE xor_merge_word3[32] = {0};
int xor_merge_words_available = 0;
int multi_input_size = 0;       // XOR / Shamir merge: seed size of the first input, the rest must match
uint8_t multi_sources[8];       // XOR / Shamir merge: source of each loaded input (cKEYBOARD, cFROMSD, cQRSCAN)

int extract_word_offset = 0;
int triple_view_state = 0;
BYTE triple_backup_256b[36] = {0};

int dice_x_pointer = 0;
int dice_y_pointer = 25;

int dice_mode_pointer = 0;
int hash_mode_pointer = 0;

char dice_string_buf[char_hash_limit] = {0};
int dice_input_idx = 0; // 0-5 for '1'-'6', 6 for DONE

BYTE data_array_256b[36] = {0}; // Increased buffer size to handle excess bits tracking
int size_pointer = 0;
int bit_count_dice = 0;
int entropy_bits = 0;
int last_input_len = 0; // Tracks the length of the most recent entropy input

bool capturing_xor_word = false; // Flag to hijack WRITE_WORD behavior
int obfus_xor_word_idx = 0;

int seed_pointer = 0;
int card_rank_pointer = 0;
int card_suit_pointer = 0;
int card_field_pointer = 0;
int card_history_count = 0;
uint16_t card_history_start_bits[cCARD_MAX_HISTORY] = {0};
uint8_t card_history_bit_len[cCARD_MAX_HISTORY] = {0};


const char card_rank_chars[13] = { 'a', '2', '3', '4', '5', '6', '7', '8', '9', 't', 'j', 'q', 'k' };
const char card_suit_chars[4] = { 'c', 'd', 'h', 's' };
const char * const card_entropy_map[52] = {
    "00000", "00001", "00010", "00011", "00100", "00101", "00110", "00111", "01000", "01001", "01010", "01011", "01100",
    "01101", "01110", "01111", "10000", "10001", "10010", "10011", "10100", "10101", "10110", "10111", "11000", "11001",
    "11010", "11011", "11100", "11101", "11110", "11111", "0000",  "0001",  "0010",  "0011",  "0100",  "0101",  "0110",
    "0111",  "1000",  "1001",  "1010",  "1011",  "1100",  "1101",  "1110",  "1111",  "00",    "01",    "10",    "11"
};

#define NCOEFF 5
#define BYTES_PER_COEFF 32 // Same as LEN
#define TOTAL_BYTES (NCOEFF * BYTES_PER_COEFF)

uint8_t c0[BYTES_PER_COEFF] = { 0 };  // len = 1
uint8_t c1[BYTES_PER_COEFF] = { 0 };
uint8_t c2[BYTES_PER_COEFF] = { 0 };
uint8_t c3[BYTES_PER_COEFF] = { 0 };
uint8_t c4[BYTES_PER_COEFF] = { 0 };

// Circular buffer to accumulate entropy from button presses
static uint8_t sss_entropy_pool[32] = {0};
static uint8_t sss_pool_idx = 0;

// Pointer table to avoid a switch
uint8_t * const coefficient_buffers[5] = { c0, c1, c2, c3, c4 };
static void clear_string(char *text);
static void remove_last_char(char *text);
static char *add_char(char *text, int letter_index, size_t capacity);
static char *add_char_dice(char *text, int num, size_t capacity);
static const char *search_unique_prefix(const char *prefix, char *result, size_t result_size);
static BYTE *append_checksum(BYTE *data_array, int N);
static void write_11bit_value(BYTE *buffer, int index, int value);
static bool matches_last_word_checksum(BYTE *data_array, char *word_user, int sel_size);

static void shift_left(BYTE *data, int N);
static void shift_right(BYTE *data, int N);
static void not_operator(BYTE *data, int N);
static void byte_swap_pairs(BYTE *data, int N);
void set_bit(BYTE data_array[36], int bit_index, int value);
const char* get_confirmed_word_from_entropy(const BYTE data_array[36], int index);
int read_11bit_value(const BYTE data_array[36], int index);
void print_checksum_screen(void);
void print_triple_checksum(int word_target);
const char* get_word(int index);
int get_next_valid_key(int current_idx, int step, const char *current_word, bool ok_is_valid);
int get_nearest_valid_key(int current_idx, const char *current_word, bool ok_is_valid);

// Advanced screen redraw logic to seal memory leak and handle navigation states natively
void redraw_show_seed_with_offset(void);
void refresh_triple_view(void);
void extract_11bit_groups(BYTE *data, size_t size);

// Prototypes for smart keyboard prediction
static void get_valid_next_letters(const char *prefix, bool *valid_letters);
void print_keyboard_with_validation(int index, bool word_found, const char *current_word);
static int word_number = 1;     // Tracks the word being entered

int find_word_index(const char *word);


// Mnemonic to Cards Globals
uint8_t card_sequence[132];
int card_sequence_len = 0;
int card_decks_needed = 0;
int card_view_page = 0;

// --- UR ANIMATED QR (SPARROW PSBT) GLOBALS ---
//#define MAX_UR_TOTAL_PARTS   30
#define MAX_UR_PAYLOAD_LEN   400


// ============================================================================
// BIP85 Derivation Engine
// ============================================================================
// Long operations blink the activity LED besides the bar on screen (Rule 4), so
// the device is seen working even when the screen is not looked at. Called from
// the progress callbacks; led_done() at the end. Keys turn it off too.
#define LED_BUSY_MS 150u
static void led_busy(void) {
    static uint32_t last;
    stack_check();                  // Long operations are checked while they run
    idle_touch();                   // Working: this is not idle time
    if ((uint32_t)(_CP0_GET_COUNT() - last) >= LED_BUSY_MS * (CPU_CLOCK_FREQUENCY / 2000u)) {
        last = _CP0_GET_COUNT();
        LED = !LED;
    }
}

static void led_done(void) {
    LED = 0;
}

// Called after each curve multiplication of an address on screen, to move
// its progress bar (NULL otherwise, as during SCAN ADDRESS, which has its own)
static void (*address_step)(void);

// ============================================================================
// HMAC-SHA512 and PBKDF2 live in kdf.c. This callback keeps the MCU tasks
// running during the 2048 BIP39 iterations and fills the green progress bar
// (x = 10..150, y = 93..96) drawn by key_progress_phase().
static bool pbkdf2_progress_bar(uint32_t done, uint32_t total) {
    static uint32_t drawn = 0;          // Bar end already painted (x offset)
    uint32_t fill = (140u * done) / total;

    SYS_Tasks();
    if (done >= total) { led_done(); } else { led_busy(); }
    if (fill < drawn) { drawn = 0; }        // A new run started
    if (fill >= drawn + 7) {            // Repaint in 7 px steps, as before
        rectan(10 + drawn, 93, 10 + fill, 96, ST7735_GREEN);
        drawn = fill;
    }
    return true;
}

// Same bar, but BACK cancels the computation
static bool pbkdf2_progress_cancellable(uint32_t done, uint32_t total) {
    pbkdf2_progress_bar(done, total);
    return BT1 != 0;
}


static void get_mnemonic_string(char *out_str) {
    int target_words = (size_pointer == cSIZE_12) ? 12 : 24;
    int entropy_bytes = (size_pointer == cSIZE_12) ? 16 : 32;
    
    // Generate full seed data including the 4/8-bit SHA256 checksum
    BYTE *c_buf = append_checksum(data_array_256b, entropy_bytes);
    
    int pos = 0;
    out_str[0] = '\0';
    if (c_buf == NULL) { return; }
    

    unsigned int group = 0;
    int bit_index = 0;
    int words_extracted = 0;
    
    for (size_t i = 0; i < (entropy_bytes + 1) * 8; i++) {
        int byte_idx = i / 8;
        int bit_pos = 7 - (i % 8);
        int bit = (c_buf[byte_idx] >> bit_pos) & 1;

        group = (group << 1) | bit;
        bit_index++;

        // Once 11 bits are collected, append the word
        if (bit_index == 11) {
            const char *w = get_word(group);
        if (words_extracted > 0) {
            out_str[pos++] = ' ';
        }
        if (w != NULL) {
            while (*w != '\0') {
                out_str[pos++] = *w++;
            }
        }
        out_str[pos] = '\0';
            words_extracted++;
            group = 0;
            bit_index = 0;
            
            // Break early to ignore trailing bits in the checksum byte
            if (words_extracted == target_words) { break; }
        }
    }
}

// Footer progress for key computations, defined with the BIP84 code below
static void key_progress_phase(const char *label, uint8_t total_steps);
static void key_progress_step(void);
static uint32_t hdnode_fingerprint(HDNode *node);

// BIP85 application 39 (BIP39 mnemonic), m/83696968'/39'/0'/words'/index',
// from a BIP32 master key and chain code (bip85_size, bip85_index). The
// entropy (16 or 32 bytes) goes to out. Five hardened steps, each advancing
// the bar that key_progress_phase() started.
static void bip85_derive_entropy(const uint8_t *master_k, const uint8_t *master_c, uint8_t *out) {
    const uint32_t path[5] = {
        BIP85_HARDENED | 83696968u,
        BIP85_HARDENED | 39u,
        BIP85_HARDENED | 0u,
        BIP85_HARDENED | ((bip85_size == cSIZE_12) ? 12u : 24u),
        BIP85_HARDENED | bip85_index
    };
    uint8_t entropy[64];

    bip85_entropy(master_k, master_c, path, 5, entropy, key_progress_step);
    (void)memcpy(out, entropy, (bip85_size == cSIZE_12) ? 16 : 32);
    memzero(entropy, sizeof(entropy));
}

// BIP85 child seed of the mnemonic on screen, without passphrase (BIP85 CHILD
// SEED in the main menu). The child replaces the entropy on screen. Returns
// the master fingerprint of the seed it comes from.
static uint32_t process_bip85_derivation(void) {
    char mnemonic_str[250];
    get_mnemonic_string(mnemonic_str);

    uint8_t seed[64];
    key_progress_phase("1/2 SEED (PBKDF2)", 0);
    PBKDF2_HMAC_SHA512(mnemonic_str, "mnemonic", 2048, seed, 64, pbkdf2_progress_bar);
    memzero(mnemonic_str, sizeof(mnemonic_str));
    key_progress_phase("2/2 BIP85 CHILD KEY", 5);

    HDNode root;
    (void)hdnode_from_seed(seed, 64, "secp256k1", &root);
    memzero(seed, sizeof(seed));

    (void)memset(data_array_256b, 0, 36);
    bip85_derive_entropy(root.private_key, root.chain_code, data_array_256b);
    size_pointer = bip85_size;

    uint32_t fp = hdnode_fingerprint(&root);
    memzero(&root, sizeof(root));
    return fp;
}
// ============================================================================


// Writes byte 'val' at linear position 'i' (0..159)
 inline void write_coefficient_byte(unsigned i, uint8_t val){
    unsigned coef = i / BYTES_PER_COEFF;  // 0..4
    unsigned off  = i % BYTES_PER_COEFF;  // 0..31
    coefficient_buffers[coef][off] = val;
}


void update_entropy_coefficients(void) {
    uint16_t t = TMR1; // Read timer jitter
    
    // Circularly overwrite the pool by XORing with the jitter
    sss_entropy_pool[sss_pool_idx] ^= (uint8_t)t;
    sss_pool_idx = (sss_pool_idx + 1) % 32;
    sss_entropy_pool[sss_pool_idx] ^= (uint8_t)(t >> 8);
    sss_pool_idx = (sss_pool_idx + 1) % 32;
}


#if SSS_DEBUG
void debug_print_sss_state(void) {
    int page = 0;
    bool redraw = true;
    
    while(1) {
        app_tasks(); // Keep hardware watchdog and background tasks happy
        
        if (redraw) {
            black_screen();
            
            // Draw title with pagination info (e.g., "DEBUG SSS - PAGE 1/4")
            char title[25];
            strcpy(title, "DEBUG SSS - PAGE ");
            char page_str[2] = {'1' + page, '\0'};
            strcat(title, page_str);
            strcat(title, "/4");
            draw_title(title, ST7735_LIGHTGREY);
            
            char line[30];
            int y = 25;
            int offset = page * 8; // Each page shows 8 bytes (16 hex chars)
            
            // 1. Print 8 bytes of the Entropy Pool
            strcpy(line, "POOL: ");
            for (int j = 0; j < 4; j++) {
                // Combine 2 bytes into a 16-bit word and format to hex
                u16_to_hex4(((uint16_t)sss_entropy_pool[offset + j*2] << 8) | sss_entropy_pool[offset + j*2 + 1], &line[6 + j*4]);
            }
            text_at(5, y, line, ST7735_WHITE);
            y += 14;

            // 2. Print 8 bytes of C0 through C4
            for (int i = 0; i < 5; i++) {
                line[0] = 'C';
                line[1] = '0' + i;
                line[2] = ':';
                line[3] = ' ';
                line[4] = ' ';
                line[5] = '\0';
                
                for (int j = 0; j < 4; j++) {
                    u16_to_hex4(((uint16_t)coefficient_buffers[i][offset + j*2] << 8) | coefficient_buffers[i][offset + j*2 + 1], &line[5 + j*4]);
                }
                
                text_at(5, y, line, ST7735_CYAN);
                y += 12;
            }
            
            grid_labels(NULL, NULL, "OK", "<", NULL, ">");     // Pages, continue
            
            redraw = false;
            delay_ms(150); // Small delay to avoid visual flickering
        }
        
        // Button handling (Active LOW: 0 = pressed)
        if (BT6 == 0) { // Right button
            page = (page + 1) % 4;
            redraw = true;
            while(BT6 == 0) { SYS_Tasks(); } // Wait for release
        }
        
        if (BT2 == 0) { // Left button
            page = (page + 3) % 4; // Equivalent to (page - 1) wrapping around
            redraw = true;
            while(BT2 == 0) { SYS_Tasks(); } // Wait for release
        }
        
        if (BT_OK == 0) { // OK button
            while(BT_OK == 0) { SYS_Tasks(); } // Wait for release
            break; // Exit debug screen and continue execution
        }
    }
    
    black_screen(); // Clear the debug info before returning to standard flow
}
#endif

// The coefficients of the split: SHA-256 of the key press pool, the secret
// being split (data_array_256b, already loaded by every caller), the core
// timer and the index. With the secret in it, nobody without the secret can
// predict a coefficient, whatever the pool holds (audit IND-C3)
void expand_sss_coefficients(void) {
    SHA256_CTX ctx;
    uint32_t now = _CP0_GET_COUNT();
    for (uint8_t i = 0; i < 5; i++) {
        uint8_t index_byte = i + 1; // Indices 1, 2, 3, 4, 5
        sha256_init(&ctx);
        // Feed with the pool collected during button presses
        sha256_update(&ctx, sss_entropy_pool, 32);
        sha256_update(&ctx, data_array_256b, 16 + size_pointer * 16);
        sha256_update(&ctx, (const BYTE *)&now, sizeof(now));
        // Add the index (1..5) to derive a different coefficient each time
        sha256_update(&ctx, &index_byte, 1);
        sha256_final(&ctx, coefficient_buffers[i]);
    }

    // --- DEBUG INJECTION POINT ---
    // Print the state before wiping the buffers
    #if SSS_DEBUG
        debug_print_sss_state();
    #endif

    // The context held the secret; the pool is cleared so a later split does
    // not reuse the same entropy
    memzero(&ctx, sizeof(ctx));
    memzero(sss_entropy_pool, sizeof(sss_entropy_pool));
}

// State definitions
typedef enum
{
    INIT,
    MAIN,
    CHILD_CONFIG,
    CREATE_SEED,
    SEL_SIZE,
    SEL_XOR,
    SEL_OBFUS,
    OBFUS_CONFIG,
    ROLL_DICE1,
    SHOW_CHECKSUM_DETAILS,
    PRECOMPUTE_BIP84,
    SHOW_SEED,
    SHOW_QRSEED,
    WRITE_WORD,
    CHECK_RESULT,
    SEL_SD_BLOCK,
    SEL_SD_BLOCK_WR,
    SEL_SD_BLOCK_XOR,
    SEL_SD_BLOCK_MERGE,
    SEL_SSS,
    SEL_KN,
    SEL_K,
    SEL_INPUT,
    RESOURCE_MENU,
    RESOURCE_QR_VIEW,
    WORD_LIST_ERROR,
    SEL_SHARE,
    TMR_INPUT,
    CARD_INPUT,
    PROCESS_TRIPLE,
    SHOW_TRIPLE_CHKSUM_12,
    SHOW_TRIPLE_CHKSUM_24,
    PROCESS_BIP85,
    BIP85_RESULT,                   // Main menu: where the child comes from, before its words
    SEL_DICE_MODE,
    SEL_HASH_MODE,
    DICE_STRING_INPUT,
    OBFUS_QR_VIEW,
    SEL_SETTINGS,
    MAIN_RUN,
    OPSEC_MENU,
    TOOLS_MENU,
    WARNING_SEEDQR,
    WARNING_SEEDQR_VIEW,
    CONFIRM_SETTING,
    SETTING_FAILED,
    BACKUP_MENU,
    BACKUP_BLOCKED,
    KEF_OUTPUT,
    WARNING_SD,
    WARNING_FORMAT,                 // Shamir / obfuscation: a Seedmate format
    WARNING_SD_SETTING,
    CONFIRM_SD_OVERWRITE,
    VIEW_QR,
    QR_READER,
    EFF_CONFIG,
    EFF_ROLL,
    EFF_RESULT,
    PASSPHRASE_MENU,
    WARNING_TEXTQR,
    DERIVE_RESULT,
    DERIVE_WORDS,
    SHOW_CARD_ENCODING,
        QR_SCANNING,
        SHOW_MCU_SERIAL,
        WARNING_UPDATE_FW,
        SHOW_SEED_MENU,
        SHOW_BIP84_INFO,
        SIGN_MENU,
        ADDRESS_MENU,
        ADDRESS_SCAN,
    SEL_ERASE_MODE,
    CONFIRM_WIPE_SD,
    PROCESS_WIPE_SD,
    CONFIRM_INIT_SD,
    CONFIRM_UNLOAD,
    PROCESS_INIT_SD,
    END_MODE // Final
} state_t;

state_t estado = INIT;

// ============================================================================
// AUTO UNLOAD: no key for the chosen time wipes the session (SETTINGS)
// ============================================================================

uint8_t idle_option = 0;                    // Index in menu_idle[]; 0 = never
uint8_t kef_steps = KEF_DEFAULT_STEPS;      // KEF ITERATIONS setting, in steps of cKEF_ITER_STEP
static const uint8_t idle_minutes[cIDLE_n_opt] = {0, 5, 10, 20, 30};
#define IDLE_TICKS_PER_S (CPU_CLOCK_FREQUENCY / 2u)
static jmp_buf idle_jump;                   // The state machine loop of main()
static bool idle_jump_set = false;
static bool idle_hold = false;              // The scanner interrupt is on: leave only through BACK
static uint32_t idle_mark;
static uint16_t idle_elapsed;               // Seconds without a key

// The shares of a Shamir split are on the device (audit OP-02). Copying them on
// paper takes long, and shares of a split left half way are worse than none, so
// AUTO UNLOAD waits at least 30 minutes then, unless it is NEVER, and says so
#define SPLIT_NONE      0u
#define SPLIT_OPEN      1u                  // The last share was not shown yet
#define SPLIT_ALL_SHOWN 2u
#define IDLE_SPLIT_OPTION 4u                // menu_idle[4], 30 MINUTES
static uint8_t split_state;                 // Cleared by session_wipe()

static uint8_t split_now(void) {
    return (main_pointer == cMAIN_SSS) ? split_state : SPLIT_NONE;
}

static uint8_t idle_option_now(void) {
    return (split_now() != SPLIT_NONE && idle_option != 0u && idle_option < IDLE_SPLIT_OPTION) ? IDLE_SPLIT_OPTION :
           idle_option;
}

static void idle_touch(void) {
    idle_mark = _CP0_GET_COUNT();
    idle_elapsed = 0;
}

// The six keys pressed now, one bit each: OK, BACK, LEFT, DOWN, UP, RIGHT
// (flash audit A13, the low risk part: one reading of the keys for every wait)
#define KEY_BIT_OK    0x01u
#define KEY_BIT_BACK  0x02u
#define KEY_BIT_DOWN  0x08u
#define KEY_BIT_UP    0x10u
#define KEY_BIT_LEFT  0x04u
#define KEY_BIT_RIGHT 0x20u
static uint8_t keys_down(void) {
    return (uint8_t)((BT_OK == 0) | (BT1 == 0) << 1 | (BT2 == 0) << 2 | (BT4 == 0) << 3 |
                     (BT5 == 0) << 4 | (BT6 == 0) << 5);
}

// A press of one key (keys_down() bit) still there after the 30 ms debounce;
// it feeds the key press pool, as every press does
static bool key_tap(uint8_t bit) {
    if (!(keys_down() & bit)) { return false; }
    delay_ms(30);
    if (!(keys_down() & bit)) { return false; }
    update_entropy_coefficients();
    return true;
}

// Waits until that key is released, then the debounce
static void key_release(uint8_t bit) {
    while (keys_down() & bit) { SYS_Tasks(); }
    delay_ms(30);
}

// BACK closed a screen: wait until it is released, so it does not reach the
// state machine or the next screen as a new press
static void wait_back_released(void) {
    while (BT1 == 0) { SYS_Tasks(); }
}

static bool idle_expired(void) {
    if (idle_option == 0) { return false; }
    if (estado == MAIN || estado == INIT || keys_down() != 0) {    // Nothing loaded there, or a key held
        idle_touch();
        return false;
    }
    while ((uint32_t)(_CP0_GET_COUNT() - idle_mark) >= IDLE_TICKS_PER_S) {
        idle_mark += IDLE_TICKS_PER_S;
        idle_elapsed++;
    }
    return idle_elapsed >= idle_minutes[idle_option_now()] * 60u;
}

static void app_tasks(void) {
    stack_check();                  // Every wait for a key
    if (idle_jump_set && !idle_hold && idle_expired()) { longjmp(idle_jump, 1); }
}

// ============================================================================
// Battery voltage (HR-PWR-006, SR-REL-003)
// ============================================================================
// The cells reach the MCU only through the regulator: while they are good VDD
// is 3.3 V, and once the regulator drops out VDD follows them down. The MCU
// keeps running to about 2 V but an SD card needs 2.7 V, so under
// BATTERY_STOP_MV nothing is written to the card. VDD is measured by
// converting the internal band gap (about 1.2 V) with VDD as the reference.
static uint32_t battery_mark;       // Core timer of the last measurement
static uint16_t battery_last_mv;    // 0: not measured yet
static bool battery_low_seen;       // Latched: low cells do not recover
static bool battery_write_refused;  // sd_write_block() refused a write

static void battery_init(void) {
    // The generated clock setup disables the ADC (PMD1 ADCMD): enable it.
    // Its registers start at their reset values once it is enabled.
    SYSKEY = 0x00000000;
    SYSKEY = 0xAA996655U;
    SYSKEY = 0x556699AA;
    PMD1CLR = _PMD1_ADCMD_MASK;
    SYSKEY = 0x33333333;
    ANCFGbits.VBGADC = 1;           // Band gap buffer for the ADC, left on
    uint32_t t0 = _CP0_GET_COUNT();
    while ((uint32_t)(_CP0_GET_COUNT() - t0) < 12000u) { }  // 1 ms for the band gap to settle
    AD1CON1 = 0;
    AD1CON1bits.MODE12 = 1;         // 12 bits, integer result
    AD1CON1bits.SSRC = 7;           // The internal counter ends the sampling
    AD1CON2 = 0;                    // VREFH = AVDD, VREFL = AVSS, one result
    AD1CON3 = 0;
    AD1CON3bits.ADCS = 8;           // TAD = 16 TPB, 667 ns at 24 MHz
    AD1CON3bits.SAMC = 31;          // Long sampling: the band gap is weak
    AD1CHS = 0x1C;                  // Positive input: band gap (VBG)
}

// VDD in mV, measured now (four conversions averaged); 0 if the ADC did not
// answer, which never blocks anything (a failed measurement is not low cells)
static uint16_t battery_measure(void) {
    uint32_t sum = 0;
    uint32_t t0;
    AD1CON1bits.ON = 1;
    t0 = _CP0_GET_COUNT();
    while ((uint32_t)(_CP0_GET_COUNT() - t0) < 240u) { }    // 20 us for the ADC to start
    for (int i = 0; i < 4; i++) {
        AD1CON1bits.DONE = 0;
        AD1CON1bits.SAMP = 1;
        t0 = _CP0_GET_COUNT();
        while (!AD1CON1bits.DONE && (uint32_t)(_CP0_GET_COUNT() - t0) < 12000u) { }
        if (!AD1CON1bits.DONE) {    // No conversion: report "not measured"
            sum = 0;
            break;
        }
        sum += ADC1BUF0 & 0x0FFFu;
    }
    AD1CON1bits.ON = 0;             // Off between measurements
    battery_mark = _CP0_GET_COUNT();
    // VDD = VBG * 4095 / code
    battery_last_mv = (sum == 0) ? 0 : (uint16_t)((BATTERY_VBG_MV * 4095u * 4u) / sum);
    if (battery_last_mv != 0 && battery_last_mv < BATTERY_LOW_MV) { battery_low_seen = true; }
    return battery_last_mv;
}

// VDD in mV, measured again when the last value is over 100 ms old
static uint16_t battery_mv(void) {
    if (battery_last_mv == 0 || (uint32_t)(_CP0_GET_COUNT() - battery_mark) > 1200000u) { return battery_measure(); }
    return battery_last_mv;
}

// Measured and under 'mv' (a failed measurement, 0, is never "under")
static bool battery_under(uint16_t value, uint16_t mv) {
    return value != 0 && value < mv;
}

// The cells are getting low: shown on the main menu
bool battery_is_low(void) {
    (void)battery_mv();
    return battery_low_seen;
}

// Too low to write the SD card safely: the reason, before anything is written
static bool battery_blocked(void) {
    battery_write_refused = false;  // A new write starts
    if (!battery_under(battery_measure(), BATTERY_STOP_MV)) { return false; }
    print_blocked("BATTERY TOO LOW", "REPLACE THE CELLS", "NOTHING WAS WRITTEN");
    return true;
}

// sd_write_block() refused a write since the last call (the card is fine)
static bool battery_refused_write(void) {
    bool r = battery_write_refused;
    battery_write_refused = false;
    return r;
}

// What a slot row says after a failed write (13 characters)
// The result beside an SD slot row (list rows at y 20 + 10 * row): the rest of
// the row is cleared first, so a shorter text never leaves part of a longer
// one (flash audit A12 of 2026-12-06: one call instead of padded strings)
static void slot_row_text(int row, const char *text, uint16_t color) {
    rectan(70, 20 + 10 * row, 159, 27 + 10 * row, BLACK);
    text_at(70, 20 + 10 * row, text, color);
}

static const char *sd_row_error(const char *other) {
    return battery_refused_write() ? "LOW BATTERY" : other;
}

// "BATTERY 3.28 V" (SETTINGS > MCU SERIAL NUMBER); false if not measured
bool battery_text(char *line) {
    uint16_t mv = battery_measure();
    if (mv == 0) {
        (void)strcpy(line, "BATTERY NOT MEASURED");
        return false;
    }
    (void)strcpy(line, "BATTERY ");
    size_t n = 8 + u16_to_str(mv / 1000u, &line[8]);
    line[n++] = '.';
    line[n++] = (char)('0' + (mv / 100u) % 10u);
    line[n++] = (char)('0' + (mv / 10u) % 10u);
    (void)strcpy(&line[n], " V");
    return true;
}

// Button enum
typedef enum
{
    NONE,
    OK_BT,
    BACK_BT,
    UP_BT,
    DOWN_BT,
    LEFT_BT,
    RIGHT_BT,
} PULSED_BT_t;

// ============================================================================
// QR Parsing & Validation Logic
// ============================================================================
// Length of the Compact SeedQR in a code read, 16 or 32, or 0 if it is not
// one: exactly 16 / 32 bytes, or followed only by what the scanner adds (CR,
// LF, NUL). Any other code of 17-20 or 33-36 bytes is not a seed (audit A5).
static int compact_seedqr_len(const uint8_t *b, int len) {
    int n = (len >= 16 && len <= 20) ? 16 : (len >= 32 && len <= 36) ? 32 : 0;
    for (int i = n; i < len; i++) {
        if (b[i] != '\r' && b[i] != '\n' && b[i] != 0) { return 0; }
    }
    return n;
}

// All printable ASCII: a text, not entropy (random bytes are all printable
// with odds of 1 in 7.7 million for 16 bytes, 1 in 10^13 for 32; audit A5)
static bool compact_is_text(const uint8_t *b, int n) {
    for (int i = 0; i < n; i++) {
        if (b[i] < 0x20 || b[i] > 0x7E) { return false; }
    }
    return true;
}

// Why validate_and_load_qr() refused a code, when it is not the usual "no seed"
static const char *qr_refusal;

static bool qr_load_seed(uint8_t *buffer, int length) {
    qr_refusal = NULL;

    // A Compact SeedQR first: binary, 16 or 32 bytes, maybe with the scanner's
    // line end (the shortest text SeedQR has 47 characters, the numeric 48)
    int compact_len = compact_seedqr_len(buffer, length);
    if (compact_len > 0 && compact_is_text(buffer, compact_len)) {
        qr_refusal = "TEXT, NOT COMPACT SEEDQR";
        return false;
    }
    if (compact_len > 0) {
        size_pointer = (compact_len == 16) ? cSIZE_12 : cSIZE_24;
        
        // Clear target array
        for (int i = 0; i < 36; i++) {
            data_array_256b[i] = 0;
        }
        
        // Blindly copy exactly 16 or 32 bytes of raw entropy. 
        // We completely ignore scanner suffixes (bytes at index 16+ or 32+)
        for (int i = 0; i < compact_len; i++) {
            data_array_256b[i] = buffer[i];
        }
        
        return true;
    }
    
    // --- Now it is safe to trim string artifacts for Text and Numeric QR ---
    // At this point we know the buffer is text, so if a byte matches '\r' or ' ', 
    // it is genuinely a scanner artifact, not valid binary entropy.
    while (length > 0 && (buffer[length - 1] == '\r' || 
                          buffer[length - 1] == '\n' || 
                          buffer[length - 1] == ' '  || 
                          buffer[length - 1] == '\0')) {
        length--;
    }
    
    buffer[length] = '\0'; // Properly terminate the string for string processing
    
    // 2. Check if standard SeedQR (48 or 96 numeric digits)
    bool is_numeric = true;
    for (int i = 0; i < length; i++) {
        if (buffer[i] < '0' || buffer[i] > '9') { 
            is_numeric = false; 
            break; 
        }
    }
    
    if (is_numeric && (length == 48 || length == 96)) {
        int words = length / 4;
        size_pointer = (words == 12) ? cSIZE_12 : cSIZE_24;
        for (int i = 0; i < 36; i++) { data_array_256b[i] = 0; }
        
        int last_val = 0; 
        
        for (int w = 0; w < words; w++) {
            int val = (buffer[w*4]-'0')*1000 + (buffer[w*4+1]-'0')*100 + (buffer[w*4+2]-'0')*10 + (buffer[w*4+3]-'0');
            if (val > 2047) { return false; }
            
            write_11bit_value(data_array_256b, w+1, val);
            
            if (w == words - 1) {
                last_val = val;
            }
        }
        
        const char *last_word = get_word(last_val); 
        return matches_last_word_checksum(data_array_256b, (char *)last_word, size_pointer);
    }
    
    // 3. Check pure text sequence (Space/Newline separated)
    int word_count = 0;
    int last_val = 0; 
    for (int i = 0; i < 36; i++) { data_array_256b[i] = 0; }
    
    char tmp_word[16];
    int char_idx = 0;
    for (int i = 0; i <= length; i++) {
        if (buffer[i] == ' ' || buffer[i] == '\r' || buffer[i] == '\n' || buffer[i] == '\0') {
            if (char_idx > 0) {
                tmp_word[char_idx] = '\0';
                int idx = find_word_index(tmp_word);
                if (idx == -1) { return false; } // Not in BIP39 dictionary
                word_count++;
                if (word_count > 24) { return false; }
                
                write_11bit_value(data_array_256b, word_count, idx);
                last_val = idx; 
                
                char_idx = 0;
            }
        } else {
            if (char_idx < 15) {
                char c = buffer[i];
                // FIX: Convert uppercase letters to lowercase to match the UI dictionary
                if (c >= 'A' && c <= 'Z') { c = (char)(c + ('a' - 'A')); }     // Was a subtraction: 'A' became '!' (audit IND-L1)
                tmp_word[char_idx++] = c;
            } else {
                return false; // Word is suspiciously long
            }
        }
    }
    
    if (word_count == 12 || word_count == 24) {
        size_pointer = (word_count == 12) ? cSIZE_12 : cSIZE_24;
        
        const char *last_word = get_word(last_val); 
        return matches_last_word_checksum(data_array_256b, (char *)last_word, size_pointer);
    }
    
    return false;
}

// A seed QR loaded into data_array_256b; any refusal leaves no part of one
// there (the words read before a bad word or a wrong checksum; audit IND-L1)
bool validate_and_load_qr(uint8_t *buffer, int length) {
    bool ok = qr_load_seed(buffer, length);
    if (!ok) { memzero(data_array_256b, sizeof(data_array_256b)); }
    return ok;
}


void spi_send(uint8_t data) {
    // --- V2: Hardware SPI3 ---
    SPI3BUF = data;                  // 1. Write output buffer
    while (!SPI3STATbits.SPIRBF) {; }    // 2. Wait TX ends
    (void)SPI3BUF;                   // 3. Fake read to avoid overflow of the RX buffer

}



bool SD_ready = false;

int SD_page = 0;


// --- Helper: Draw Single Character in Text Box (For Delta Rendering) ---
static void draw_single_text_char(const char* text, int len, int target_idx, int text_cursor, int scroll_y) {
    int pos_x = 5, pos_y = EDITOR_TEXT_TOP;
    
    // Calculate coordinates for the target index
    for(int i = 0; i < target_idx; i++) {
         if (text[i] == '\n') { 
             pos_x = 5; pos_y += 10; 
         } else { 
             pos_x += 6; 
             if (pos_x > 150) { pos_x = 5; pos_y += 10; } 
         }
    }
    
    // Only draw if within visible vertical scrolling window
    if (pos_y >= scroll_y && pos_y < scroll_y + EDITOR_TEXT_HEIGHT) {
        int draw_y = EDITOR_TEXT_TOP + (pos_y - scroll_y);
        char c = (target_idx < len) ? text[target_idx] : ' ';
        if (c == '\n') { c = ' '; } // Newlines are rendered as blank spaces visually
        
        char s[2] = {c, '\0'};
        
        if (target_idx == text_cursor) {
            // Block Cursor: Orange Background, Black Text
            drawtext(pos_x, draw_y, s, ST7735_BLACK, ST7735_ORANGE, 1);
        } else {
            // Standard Text: White Text, Black Background
            text_at(pos_x, draw_y, s, ST7735_WHITE);
        }
    }
}

// --- Helper: Draw Full Editor Text Box (Delta Optimized - No Flicker) ---
static void draw_editor_textbox_full(const char* text, int len, int text_cursor, int scroll_y) {
    int pos_x = 5, pos_y = EDITOR_TEXT_TOP;
    
    for(int i = 0; i <= len; i++) {
        int draw_y = EDITOR_TEXT_TOP + (pos_y - scroll_y);
        bool in_viewport = (pos_y >= scroll_y && pos_y < scroll_y + EDITOR_TEXT_HEIGHT);
        
        char c = (i < len) ? text[i] : ' ';
        bool is_newline = (c == '\n');
        
        // 1. Draw the character
        if (in_viewport) {
            char s[2] = {is_newline ? ' ' : c, '\0'};
            
            if (i == text_cursor) {
                drawtext(pos_x, draw_y, s, ST7735_BLACK, ST7735_ORANGE, 1);
            } else if (i < len && !is_newline) {
                text_at(pos_x, draw_y, s, ST7735_WHITE);
            }
        }
        
        // 2. Advance the cursor and clear remaining pixels on the line if wrapping or newline
        if (i < len) {
            if (is_newline) {
                if (in_viewport && pos_x <= 150) {
                    int erase_x = pos_x + (i == text_cursor ? 6 : 0);
                    // Clear only the remainder of the empty line
                    rectan(erase_x, draw_y, 157, draw_y + 9, ST7735_BLACK);
                }
                pos_x = 5; 
                pos_y += 10; 
            } else { 
                pos_x += 6; 
                if (pos_x > 150) { 
                    if (in_viewport) {
                        // Clear the right margin
                        rectan(pos_x, draw_y, 157, draw_y + 9, ST7735_BLACK);
                    }
                    pos_x = 5; 
                    pos_y += 10; 
                } 
            }
        }
    } // <-- End of the for loop
    
    // 3. Final cleanup (Erase trailing artifacts at the end of the text)
    if (pos_y >= scroll_y && pos_y < scroll_y + EDITOR_TEXT_HEIGHT) {
        int draw_y = EDITOR_TEXT_TOP + (pos_y - scroll_y);
        
        // Offset the cleanup if the block cursor is sitting at the very end of the text
        int erase_x = pos_x;
        if (text_cursor == len) {
            erase_x += 6; // Protect the 6 pixels of the cursor we just drew
        }
        
        if (erase_x <= 150) {
            // Clear the remainder of the last line
            rectan(erase_x, draw_y, 157, draw_y + 9, ST7735_BLACK);
        }
        // Clear any lower lines that have been left empty
        if (draw_y + 10 < EDITOR_TEXT_CLEAR_Y) {
            rectan(2, draw_y + 10, 157, EDITOR_TEXT_CLEAR_Y, ST7735_BLACK);
        }
    }
}

// --- Helper: Find Closest Text Index (Used for UP/DOWN text navigation) ---
static int get_closest_text_idx(const char* text, int len, int target_x, int target_y) {
    int pos_x = 5, pos_y = EDITOR_TEXT_TOP;
    int best_idx = -1;
    int min_dist = 9999;
    
    for (int i = 0; i <= len; i++) {
        if (pos_y == target_y) {
            int dist = (pos_x > target_x) ? (pos_x - target_x) : (target_x - pos_x);
            if (dist < min_dist) { min_dist = dist; best_idx = i; }
        }
        if (i < len) {
            if (text[i] == '\n') { pos_x = 5; pos_y += 10; }
            else { pos_x += 6; if (pos_x > 150) { pos_x = 5; pos_y += 10; } }
        }
    }
    return best_idx;
}

// --- Helper: Character of key 'idx' (0..26) in a layer; 0 for an empty slot ---
static char kbd_key_char(int idx, int layer) {
    if (idx == KBD_SPACE) { return ' '; }
    const char* charset = (layer == LAYER_ABC) ? kbd_abc :
                          (layer == LAYER_ABC_UPPER) ? kbd_ABC :
                          (layer == LAYER_NUM) ? kbd_num : kbd_sym;
    return charset[idx];
}

// --- Keyboard focus as (row, column): column KBD_COLS is the side column;
// the last row has two more columns, QR and die ---
static bool kbd_in_keys(int idx) { return idx <= KBD_RETURN || idx == KBD_QR || idx == KBD_DIE; }
static int kbd_key_row(int idx) {
    return (idx == KBD_QR || idx == KBD_DIE) ? KBD_ROWS - 1 : (idx >= KBD_CANCEL) ? idx - KBD_CANCEL : idx / KBD_COLS;
}
static int kbd_key_col(int idx) {
    return (idx == KBD_QR) ? KBD_COLS + 1 : (idx == KBD_DIE) ? KBD_COLS + 2 :
           (idx >= KBD_CANCEL) ? KBD_COLS : idx % KBD_COLS;
}
static int kbd_row_cols(int row) { return (row == KBD_ROWS - 1) ? KBD_COLS + 3 : KBD_COLS + 1; }
static int kbd_key_at(int row, int col) {
    if (col > KBD_COLS) { return (row == KBD_ROWS - 1) ? ((col == KBD_COLS + 1) ? KBD_QR : KBD_DIE) : KBD_CANCEL + row; }
    return (col == KBD_COLS) ? KBD_CANCEL + row : row * KBD_COLS + col;
}
// Control key of the upper row (30 aA, 31 up, 32 #@) under a keyboard column
static int kbd_control_below(int col) { return (col <= 1) ? 30 : (col == 2) ? 31 : 32; }

// --- Helper: Key outlines, drawn once per full redraw (never highlighted) ---
static void draw_keyboard_boxes(void) {
    int height = KBD_ROWS * KBD_CELL_H + 1;
    for (int r = 0; r <= KBD_ROWS; r++) {
        int y = KBD_TOP + r * KBD_CELL_H;
        drawFastHLine(KBD_LEFT, y, KBD_COLS * KBD_CELL_W + 1, KBD_BOX_COLOR);
        drawFastHLine(KBD_SIDE_LEFT, y, KBD_SIDE_RIGHT - KBD_SIDE_LEFT + 1, KBD_BOX_COLOR);
    }
    for (int c = 0; c <= KBD_COLS; c++) {
        drawFastVLine(KBD_LEFT + c * KBD_CELL_W, KBD_TOP, height, KBD_BOX_COLOR);
    }
    drawFastVLine(KBD_SIDE_LEFT, KBD_TOP, height, KBD_BOX_COLOR);
    drawFastVLine(KBD_SIDE_RIGHT, KBD_TOP, height, KBD_BOX_COLOR);
    drawFastVLine(KBD_SPLIT_1, KBD_TOP + 2 * KBD_CELL_H, KBD_CELL_H + 1, KBD_BOX_COLOR);
    drawFastVLine(KBD_SPLIT_2, KBD_TOP + 2 * KBD_CELL_H, KBD_CELL_H + 1, KBD_BOX_COLOR);

    // Control keys: columns at x 1, 20, 39, 58, apart from the button grid
    for (int r = 0; r <= 2; r++) {
        drawFastHLine(KBD_LEFT, KBD_CTRL_TOP + r * KBD_CTRL_ROW_H, 58, KBD_BOX_COLOR);
    }
    drawFastVLine(1, KBD_CTRL_TOP, 2 * KBD_CTRL_ROW_H + 1, KBD_BOX_COLOR);
    drawFastVLine(20, KBD_CTRL_TOP, 2 * KBD_CTRL_ROW_H + 1, KBD_BOX_COLOR);
    drawFastVLine(39, KBD_CTRL_TOP, 2 * KBD_CTRL_ROW_H + 1, KBD_BOX_COLOR);
    drawFastVLine(58, KBD_CTRL_TOP, 2 * KBD_CTRL_ROW_H + 1, KBD_BOX_COLOR);
}

// --- Helper: Delta Renderer for a Single Key ---
// The next editor is QR FROM TEXT: the title only names the screen, it cannot be
// edited, and the save key generates the QR
static bool editor_title_fixed;

static void draw_keyboard_key(int idx, int active_layer, bool is_selected, bool allow_newlines) {
    uint16_t color = is_selected ? ST7735_ORANGE : ST7735_WHITE;
    uint16_t bg = ST7735_BLACK;
    
    if (idx >= 0 && idx < KBD_SPACE) {
        char c = kbd_key_char(idx, active_layer);
        char single_char[2] = { c ? c : ' ', '\0' };
        int kx = KBD_LEFT + (idx % KBD_COLS) * KBD_CELL_W + 4;
        int ky = KBD_TOP + (idx / KBD_COLS) * KBD_CELL_H + 2;
        
        drawtext(kx, ky, single_char, color, bg, 1);
        if (!c && is_selected) {
            rectan(kx + 2, ky + 3, kx + 3, ky + 4, ST7735_ORANGE); // Focus on an empty slot
        }
        
    } else if (idx == KBD_SPACE) {
        int sx = KBD_LEFT + (KBD_SPACE % KBD_COLS) * KBD_CELL_W + 3;
        int sy = KBD_TOP + (KBD_SPACE / KBD_COLS) * KBD_CELL_H + 2;
        
        rectan(sx, sy, sx + 6, sy + 7, ST7735_BLACK);
        drawFastHLine(sx, sy + 6, 6, color);
        drawFastVLine(sx, sy + 4, 3, color);
        drawFastVLine(sx + 5, sy + 4, 3, color);
        
    } else if (idx == KBD_CANCEL) {
        drawtext(KBD_SIDE_LEFT + 6, KBD_TOP + 2, "CANCEL", color, bg, 1);
    } else if (idx == KBD_SAVE) {
        drawtext(KBD_SIDE_LEFT + 6, KBD_TOP + KBD_CELL_H + 2, editor_title_fixed ? "GEN QR" : " SAVE ", color, bg, 1);

    } else if (idx == KBD_QR) {
        drawtext(KBD_SPLIT_1 + 2, KBD_TOP + 2 * KBD_CELL_H + 2, "QR", color, bg, 1);
    } else if (idx == KBD_DIE) {
        // A die showing three: outline and a diagonal of pips
        int dx = KBD_SPLIT_2 + 3;
        int dy = KBD_TOP + 2 * KBD_CELL_H + 1;
        drawFastHLine(dx, dy, 9, color);
        drawFastHLine(dx, dy + 8, 9, color);
        drawFastVLine(dx, dy, 9, color);
        drawFastVLine(dx + 8, dy, 9, color);
        for (int k = 2; k <= 6; k += 2) { rectan(dx + k, dy + k, dx + k, dy + k, color); }
    } else if (idx == KBD_RETURN) {
        int sx = KBD_SIDE_LEFT + 4;
        int sy = KBD_TOP + 2 * KBD_CELL_H + 2;
        uint16_t c = is_selected ? ST7735_ORANGE : (allow_newlines ? ST7735_WHITE : 0x8410); // 0x8410 is Dark Gray
        
        // Clear the background
        rectan(sx, sy, sx + 6, sy + 7, ST7735_BLACK);
        // Vertical drop line on the right, then the arrow pointing left from the elbow
        drawFastVLine(sx + 5, sy, 5, c); 
        print_left_arrow(sx, sy + 8, c);
        
    } else if (idx >= 30 && idx <= 35) { // 2x3 Control Grid (Bottom Left)
        if (idx == 30) {
            uint16_t c = is_selected ? ST7735_ORANGE : ((active_layer == LAYER_ABC || active_layer == LAYER_ABC_UPPER) ? ST7735_CYAN : ST7735_WHITE);
            drawtext(5, 106, "aA", c, bg, 1);
        } else if (idx == 31) {            
            print_up_arrow(27,113,color);
        } else if (idx == 32) {
            uint16_t c = is_selected ? ST7735_ORANGE : ((active_layer == LAYER_NUM || active_layer == LAYER_SYM) ? ST7735_CYAN : ST7735_WHITE);
            drawtext(43, 106, "0#", c, bg, 1);
        } else if (idx == 33) {            
            print_left_arrow(8,123,color);
        } else if (idx == 34) {            
            print_down_arrow(27,123,color);
        } else if (idx == 35) {            
            print_rigth_arrow(46,123,color);
        }
    }
}


// --- Helper: Draw Title Line (Delta Optimized - No Flicker) ---
static void draw_editor_title_full(char* title, int len, int t_cursor, bool is_editing, bool allow_newlines) {
    if (editor_title_fixed) {
        draw_title(title, ST7735_LIGHTGREY);
        drawFastHLine(0, 12, 160, 0x8410);
        return;
    }
    int pos_x = 2; 
    // Note mode keeps the right end for the UP hint, passphrase mode for the counter
    int right = allow_newlines ? 135 : 112;
    
    for (int i = 0; i <= len; i++) {
        char c = (i < len) ? title[i] : ' ';
        char s[2] = {c, '\0'};
        
        if (is_editing && i == t_cursor) {
            // Block Cursor: Orange Background, Black Text
            drawtext(pos_x, 2, s, ST7735_BLACK, ST7735_ORANGE, 1);
        } else if (i < len) {
            // Standard Text
            text_at(pos_x, 2, s, ST7735_WHITE);
        } else {
            // Overwrite trailing characters with empty black spaces
            text_at(pos_x, 2, " ", ST7735_WHITE);
        }
        
        pos_x += 6;
        // Prevent text from overwriting the right side
        if (pos_x > right - 5) { break; }
    }
    
    // Clear remaining pixels up to the right side
    if (pos_x <= right) {
        rectan(pos_x, 2, right, 10, ST7735_BLACK);
    }
    
    // Draw the UI hints ONLY if we are in Note Mode (newlines allowed)
    if (allow_newlines) {
        if (is_editing) {
            // Active state: Orange hint
            print_up_arrow(138,8,ST7735_ORANGE);
        } else {
            // Inactive state: Cyan hint to attract attention
            print_up_arrow(138,8,ST7735_CYAN);
        }
        
        // Draw a subtle bottom border to make it look like an input box
        // 0x8410 is Dark Gray in RGB565
        drawFastHLine(0, 12, 160, 0x8410); 
    }
}

// --- Helper: Character counter "len/max" at the right of the title line,
// right aligned in a fixed field (no flicker); yellow when full ---
static void draw_editor_counter(int len, int max_chars) {
    char num[12];
    size_t n = u16_to_str((unsigned int)len, num);
    num[n++] = '/';
    n += u16_to_str((unsigned int)max_chars, &num[n]);
    char field[8] = "       ";
    if (n > 7) { n = 7; }
    (void)memcpy(&field[7 - n], num, n);
    text_at(117, 2, field, (len >= max_chars) ? ST7735_YELLOW : ST7735_WHITE);
}

// --- Passphrase check after SAVE: the whole passphrase and its length, so a
// typo is seen before any key is derived. OK accepts, BACK edits again. ---
static const char *editor_review_title = NULL;  // Set when the text is not a passphrase

static int wait_any_key(void);

// Spaces cannot be seen on screen and change every key: the first of these
// that applies is named under the text, at most 8 lines of it (audit OP-06)
static void draw_space_note(const char *text, int len) {
    const char *note = NULL;
    if (len <= 0) { return; }
    bool first = text[0] == ' ', last = text[len - 1] == ' ';
    if (first && last) {
        note = "SPACE AT START AND END";
    } else if (first) {
        note = "STARTS WITH A SPACE";
    } else if (last) {
        note = "ENDS WITH A SPACE";
    } else {
        for (int i = 1; i < len; i++) {
            if (text[i] == ' ' && text[i - 1] == ' ') { note = "2 SPACES TOGETHER"; }
        }
    }
    if (note != NULL) { text_at(5, 96, note, ST7735_YELLOW); }
}

static bool editor_review_passphrase(const char* text, int len) {
    black_screen();
    draw_title(editor_review_title ? (char *)editor_review_title : "CHECK PASSPHRASE", ST7735_LIGHTGREY);
    if (len == 0) {
        text_at(5, 20, editor_review_title ? "EMPTY" : "NO PASSPHRASE", ST7735_WHITE);
    }
    // Same 25 characters per line as the editor (drawn one by one: no copy)
    for (int i = 0; i < len; i++) {
        char s[2] = { text[i], '\0' };
        text_at(5 + (i % 25) * 6, 14 + (i / 25) * 10, s, ST7735_WHITE);
    }
    draw_space_note(text, len);
    char num[12];
    (void)u16_to_str((unsigned int)len, num);
    text_at(2, 107, num, ST7735_CYAN);
    text_at(2, 117, "CHARS", ST7735_CYAN);
    grid_labels("EDIT", NULL, "SAVE", NULL, NULL, NULL);

    int key;
    while ((key = wait_any_key()) != OK_BT && key != BACK_BT) { }
    key_release((key == OK_BT) ? KEY_BIT_OK : KEY_BIT_BACK);    // Do not let EDIT delete a char or SAVE leak
    return key == OK_BT;
}


// The next editor opens with the cursor on the title (vault templates)
static bool editor_title_first;

// Editor insert keys, defined with the EFF and QR READER code
static int wait_any_key(void);
static void fast_itoa(uint32_t val, char* buf);
static void strcat_num(char *s, uint32_t val);
static int eff_generate(char *out);
static int editor_qr_read(char *out, int room, bool newlines);
#define cEFF_TEXT_MAX   (cEFF_MAX_WORDS * 8 - 1)    // EFF password: words of up to 6 letters, digit, space

// --- The text generated does not fit in what is left of the field: nothing
// is inserted, and the screen says why ---
static void editor_no_room(int need, int room) {
    char text[26];
    black_screen();
    draw_title("NOT INSERTED", ST7735_RED);
    (void)fmt(text, "THE PASSWORD HAS %u", (uint32_t)need);
    text_at(5, 25, text, ST7735_WHITE);
    (void)fmt(text, "CHARS, ONLY %u LEFT", (uint32_t)room);
    text_at(5, 35, text, ST7735_RED);
    grid_OK_only();
    while (wait_any_key() != OK_BT) { }
}

// CANCEL with something typed since the editor was opened: a long note is not
// lost by the key next to SAVE (audit OP-23). True to leave without it
static bool editor_drop_changes(void) {
    black_screen();
    draw_title("DISCARD THE CHANGES?", ST7735_YELLOW);
    text_lines(5, 25, 10, "WHAT YOU TYPED IS NOT\nSAVED AND WILL BE LOST", ST7735_WHITE);
    grid_labels("EDIT", NULL, "DROP", NULL, NULL, NULL);

    int key;
    while ((key = wait_any_key()) != OK_BT && key != BACK_BT) { }
    key_release((key == OK_BT) ? KEY_BIT_OK : KEY_BIT_BACK);    // Do not let EDIT delete a char
    return key == OK_BT;
}

// --- Main Modal Function ---
bool full_text_editor(char* title, int max_title_len, char* buffer, int max_len, bool allow_newlines) {
    int cursor_idx = 0; // Keyboard focus
    int prev_cursor = -1;
    int active_layer = LAYER_ABC;

    int text_len = strlen(buffer);
    int text_cursor = text_len;
    int prev_text_cursor = text_cursor;

    // Title State Variables
    int title_len = strlen(title);
    int title_cursor = title_len;
    int prev_title_cursor = title_cursor;
    bool editing_title = editor_title_first && allow_newlines;
    bool prev_editing_title = !editing_title;
    editor_title_first = false;
    bool title_changed = true;

    int scroll_y = EDITOR_TEXT_TOP;
    int prev_scroll_y = EDITOR_TEXT_TOP;

    bool full_redraw = true;
    bool text_changed = true;
    bool edited = false;            // Something was typed, inserted or deleted

    // DEL held down deletes again, at the pace of the UP / DOWN repeat
    bool del_held = false;
    uint32_t del_t = 0, del_wait = 0;

    while(BT_OK == 0 || BT1 == 0) { SYS_Tasks(); }

    black_screen();

    while (1) {
        app_tasks();

        if (full_redraw) {
            drawFastHLine(0, KBD_SEPARATOR_Y, 160, ST7735_WHITE);
            draw_keyboard_boxes();
            grid_keyboard();

            for (int i = 0; i <= KBD_LAST; i++) {
                draw_keyboard_key(i, active_layer, (i == cursor_idx), allow_newlines);
            }

            full_redraw = false;
            title_changed = true;
            text_changed = true;
            prev_cursor = cursor_idx;
        } else if (prev_cursor != cursor_idx) {
            draw_keyboard_key(prev_cursor, active_layer, false, allow_newlines);
            draw_keyboard_key(cursor_idx, active_layer, true, allow_newlines);
            prev_cursor = cursor_idx;
        }

        // --- Calculate Text Viewport Scrolling ---
        int cursor_x = 5, cursor_y = EDITOR_TEXT_TOP;
        for(int i = 0; i < text_cursor; i++) {
             if (buffer[i] == '\n') { cursor_x = 5; cursor_y += 10; }
             else { cursor_x += 6; if (cursor_x > 150) { cursor_x = 5; cursor_y += 10; } }
        }

        bool scrolled = false;
        if (cursor_y < scroll_y) {
            scroll_y = cursor_y;
            scrolled = true;
        } else if (cursor_y >= scroll_y + EDITOR_TEXT_HEIGHT) {
            scroll_y = cursor_y - (EDITOR_TEXT_HEIGHT - 10);
            scrolled = true;
        }

        // --- Render Title (and the passphrase counter next to it) ---
        bool counter_due = text_changed;
        if (title_changed || (editing_title != prev_editing_title) || (editing_title && prev_title_cursor != title_cursor)) {
            draw_editor_title_full(title, title_len, title_cursor, editing_title, allow_newlines);
            title_changed = false;
            prev_title_cursor = title_cursor;
            prev_editing_title = editing_title; // <-- Update previous state tracker
            counter_due = true;
        }
        if (counter_due && !allow_newlines) {
            draw_editor_counter(text_len, max_len - 1);
        }

        // --- Render Text Body ---
        if (text_changed || scrolled || scroll_y != prev_scroll_y) {
            // Pass -1 to hide the body cursor if we are currently editing the title
            draw_editor_textbox_full(buffer, text_len, editing_title ? -1 : text_cursor, scroll_y);
            text_changed = false;
            prev_text_cursor = text_cursor;
            prev_scroll_y = scroll_y;
        } else if (!editing_title && prev_text_cursor != text_cursor) {
            draw_single_text_char(buffer, text_len, prev_text_cursor, text_cursor, scroll_y);
            draw_single_text_char(buffer, text_len, text_cursor, text_cursor, scroll_y);
            prev_text_cursor = text_cursor;
        }

        if (key_tap(KEY_BIT_OK)) {
            {
                LED = 1;

                char char_to_insert = '\0';

                if (cursor_idx >= 0 && cursor_idx <= KBD_SPACE) {
                    char_to_insert = kbd_key_char(cursor_idx, active_layer); // 0 on an empty slot
                } else if (cursor_idx == KBD_RETURN && allow_newlines) { char_to_insert = '\n'; }

                // Insertion Mode
                if (char_to_insert != '\0') {
                    edited = true;
                    if (editing_title) {
                        // Title insertion (Do not allow newlines in title)
                        if (char_to_insert != '\n' && title_len < max_title_len - 1) {
                            (void)memmove(&title[title_cursor + 1], &title[title_cursor], title_len - title_cursor + 1);
                            title[title_cursor] = char_to_insert;
                            title_len++;
                            title_cursor++;
                            title_changed = true;
                        }
                    } else {
                        // Body insertion
                        if (text_len < max_len - 1) {
                            (void)memmove(&buffer[text_cursor + 1], &buffer[text_cursor], text_len - text_cursor + 1);
                            buffer[text_cursor] = char_to_insert;
                            text_len++;
                            text_cursor++;
                            text_changed = true;
                        }
                    }
                }
                else if (cursor_idx == KBD_CANCEL) {
                    key_release(KEY_BIT_OK);
                    LED = 0;
                    bool own_title = allow_newlines && !editor_title_fixed && title_len > 0;
                    bool leave = !edited || (text_len == 0 && !own_title) || editor_drop_changes();
                    black_screen();
                    if (leave) { return false; }
                    full_redraw = true;
                }
                else if (cursor_idx == KBD_SAVE) {
                    key_release(KEY_BIT_OK);
                    LED = 0;
                    // A passphrase is shown whole for a check first; BACK edits again
                    if (allow_newlines || editor_review_passphrase(buffer, text_len)) {
                        black_screen();
                        return true;
                    }
                    black_screen();
                    full_redraw = true;
                }
                else if (cursor_idx == KBD_QR || cursor_idx == KBD_DIE) {
                    // Text from a QR code or an EFF dice password, at the cursor
                    char *field = editing_title ? title : buffer;
                    int *len = editing_title ? &title_len : &text_len;
                    int *cur = editing_title ? &title_cursor : &text_cursor;
                    int room = (editing_title ? max_title_len : max_len) - 1 - *len;
                    char add[cEFF_TEXT_MAX + 1];
                    char *src = add;
                    int n;

                    LED = 0;
                    if (cursor_idx == KBD_QR) {
                        // Copied straight behind the cursor: the field has 'room' free bytes
                        (void)memmove(&field[*cur + room], &field[*cur], *len - *cur + 1);
                        n = editor_qr_read(&field[*cur], room, allow_newlines && !editing_title);
                        (void)memmove(&field[*cur + n], &field[*cur + room], *len - *cur + 1);
                        src = NULL;
                    } else {
                        n = eff_generate(add);
                        if (n > room) {
                            editor_no_room(n, room);
                            n = 0;
                        }
                    }
                    if (src != NULL && n > 0) {
                        (void)memmove(&field[*cur + n], &field[*cur], *len - *cur + 1);
                        (void)memcpy(&field[*cur], src, (size_t)n);
                    }
                    memzero(add, sizeof(add));
                    *len += n;
                    *cur += n;
                    if (n > 0) { edited = true; }
                    black_screen();
                    full_redraw = true;
                }
                else if (cursor_idx == 30) { // Toggle aA
                    if (active_layer == LAYER_ABC) { active_layer = LAYER_ABC_UPPER; }
                    else if (active_layer == LAYER_ABC_UPPER) { active_layer = LAYER_ABC; }
                    else { active_layer = LAYER_ABC; }
                    full_redraw = true;
                }
                else if (cursor_idx == 32) { // Toggle #@
                    if (active_layer == LAYER_NUM) { active_layer = LAYER_SYM; }
                    else if (active_layer == LAYER_SYM) { active_layer = LAYER_NUM; }
                    else { active_layer = LAYER_NUM; }
                    full_redraw = true;
                }
                else if (cursor_idx == 33) { // LEFT (Text Navigation)
                    if (editing_title) {
                        if (title_cursor > 0) { title_cursor--; }
                    } else {
                        if (text_cursor > 0) { text_cursor--; }
                    }
                }
                else if (cursor_idx == 35) { // RIGHT (Text Navigation)
                    if (editing_title) {
                        if (title_cursor < title_len) { title_cursor++; }
                    } else {
                        if (text_cursor < text_len) { text_cursor++; }
                    }
                }
                else if (cursor_idx == 31) { // UP (Text Navigation)
                    if (!editing_title) {
                        // Jump to title if we are on the top line and in NOTE_MODE
                        if (allow_newlines && !editor_title_fixed && cursor_y == EDITOR_TEXT_TOP && scroll_y == EDITOR_TEXT_TOP) {
                            editing_title = true;
                            title_changed = true; // Force title redraw
                            text_changed = true;  // Force redraw to hide body cursor
                        } else {
                            int target_idx = get_closest_text_idx(buffer, text_len, cursor_x, cursor_y - 10);
                            text_cursor = (target_idx != -1) ? target_idx : 0;
                        }
                    }
                }
                else if (cursor_idx == 34) { // DOWN (Text Navigation)
                    if (editing_title) {
                        // Jump back down to body text
                        editing_title = false;
                        title_changed = true; // Force title redraw to clear cursor block
                        text_changed = true;
                    } else {
                        int target_idx = get_closest_text_idx(buffer, text_len, cursor_x, cursor_y + 10);
                        text_cursor = (target_idx != -1) ? target_idx : text_len;
                    }
                }

                key_release(KEY_BIT_OK);
                LED = 0;
            }
        }

        if (BT1 == 0) { // BACK / DELETE: one character, then more while held
            bool fire = false;
            if (!del_held) {
                delay_ms(30);
                if (BT1 == 0) {
                    update_entropy_coefficients();
                    LED = 1;
                    del_held = true;
                    del_wait = KEY_REPEAT_FIRST_MS;
                    fire = true;
                }
            } else if ((uint32_t)(_CP0_GET_COUNT() - del_t) >= del_wait * (CPU_CLOCK_FREQUENCY / 2000u)) {
                del_wait = KEY_REPEAT_NEXT_MS;
                fire = true;
            }
            if (fire) {
                del_t = _CP0_GET_COUNT();
                edited = true;
                if (editing_title) {
                    if (title_cursor > 0) {
                        (void)memmove(&title[title_cursor - 1], &title[title_cursor], title_len - title_cursor + 1);
                        title_len--;
                        title_cursor--;
                        title_changed = true;
                    }
                } else {
                    if (text_cursor > 0) {
                        (void)memmove(&buffer[text_cursor - 1], &buffer[text_cursor], text_len - text_cursor + 1);
                        text_len--;
                        text_cursor--;
                        text_changed = true;
                    }
                }
            }
        } else if (del_held) {          // Released: debounce, then a new press can delete
            del_held = false;
            delay_ms(30);
            LED = 0;
        }

        // D-pad on the keyboard: rows and columns wrap around, the side column
        // (CANCEL / SAVE / RETURN) is the last column, and the bottom row leads
        // to the control keys under it
        if (key_tap(KEY_BIT_RIGHT)) { // RIGHT D-Pad
            {
                if (kbd_in_keys(cursor_idx)) {
                    int row = kbd_key_row(cursor_idx);
                    cursor_idx = kbd_key_at(row, (kbd_key_col(cursor_idx) + 1) % kbd_row_cols(row));
                }
                else if (cursor_idx == 30) { cursor_idx = 31; }
                else if (cursor_idx == 31) { cursor_idx = 32; }
                else if (cursor_idx == 32) { cursor_idx = 30; }
                else if (cursor_idx == 33) { cursor_idx = 34; }
                else if (cursor_idx == 34) { cursor_idx = 35; }
                else if (cursor_idx == 35) { cursor_idx = 33; }

                key_release(KEY_BIT_RIGHT);
            }
        }

        if (key_tap(KEY_BIT_LEFT)) { // LEFT D-Pad
            {
                if (kbd_in_keys(cursor_idx)) {
                    int row = kbd_key_row(cursor_idx);
                    int cols = kbd_row_cols(row);
                    cursor_idx = kbd_key_at(row, (kbd_key_col(cursor_idx) + cols - 1) % cols);
                }
                else if (cursor_idx == 30) { cursor_idx = 32; }
                else if (cursor_idx == 31) { cursor_idx = 30; }
                else if (cursor_idx == 32) { cursor_idx = 31; }
                else if (cursor_idx == 33) { cursor_idx = 35; }
                else if (cursor_idx == 34) { cursor_idx = 33; }
                else if (cursor_idx == 35) { cursor_idx = 34; }

                key_release(KEY_BIT_LEFT);
            }
        }

        if (key_tap(KEY_BIT_DOWN)) { // DOWN D-Pad
            {
                if (kbd_in_keys(cursor_idx)) {
                    int row = kbd_key_row(cursor_idx);
                    int col = kbd_key_col(cursor_idx);
                    cursor_idx = (row < KBD_ROWS - 1) ? kbd_key_at(row + 1, col) : kbd_control_below(col);
                }
                else if (cursor_idx >= 30 && cursor_idx <= 32) { cursor_idx += 3; }
                else if (cursor_idx == 33) { cursor_idx = kbd_key_at(0, 0); }
                else if (cursor_idx == 34) { cursor_idx = kbd_key_at(0, 2); }
                else if (cursor_idx == 35) { cursor_idx = kbd_key_at(0, 3); }

                key_release(KEY_BIT_DOWN);
            }
        }

        if (key_tap(KEY_BIT_UP)) { // UP D-Pad
            {
                if (kbd_in_keys(cursor_idx)) {
                    int row = kbd_key_row(cursor_idx);
                    int col = kbd_key_col(cursor_idx);
                    cursor_idx = (row > 0) ? kbd_key_at(row - 1, col) : kbd_control_below(col) + 3;
                }
                else if (cursor_idx == 30) { cursor_idx = kbd_key_at(KBD_ROWS - 1, 0); }
                else if (cursor_idx == 31) { cursor_idx = kbd_key_at(KBD_ROWS - 1, 2); }
                else if (cursor_idx == 32) { cursor_idx = kbd_key_at(KBD_ROWS - 1, 3); }
                else if (cursor_idx >= 33 && cursor_idx <= 35) { cursor_idx -= 3; }

                key_release(KEY_BIT_UP);
            }
        }
    }
}


// ============================================================================
// Base58Check Functions (No external dependencies, using custom memzero)
// ============================================================================


bool b58enc(char *b58, size_t *b58sz, const void *data, size_t binsz) {
    const uint8_t *bin = (const uint8_t *)data;
    int carry = 0;
    size_t i = 0, j = 0, high = 0, zcount = 0;
    size_t size = 0;

    // 1. Count leading null bytes (zeros)
    while (zcount < binsz && !bin[zcount]) { ++zcount; }

    // 2. The digits, at most (132 * 138 / 100 + 1) for the 128 + 4 bytes
    // base58_encode_check() passes; a fixed array, not one sized by the input
    // (MISRA C:2012 rule 18.8: the stack it takes is known)
    uint8_t buf[(128 + 4) * 138 / 100 + 1];
    size = (binsz - zcount) * 138 / 100 + 1;
    if (size > sizeof(buf)) { return false; }
    memzero(buf, sizeof(buf));

    // 3. Process the binary array and convert it
    for (i = zcount, high = size - 1; i < binsz; ++i, high = j) {
        for (carry = bin[i], j = size - 1; (j > high) || carry; --j) {
            carry += 256 * buf[j];
            buf[j] = carry % 58;
            carry /= 58;
            if (!j) {
                break;
            }
        }
    }

    // 4. Find the first useful digit (non-null)
    for (j = 0; j < size && !buf[j]; ++j) {; }

    // 5. Check if the output buffer size is sufficient
    if (*b58sz <= zcount + size - j) {
        *b58sz = zcount + size - j + 1;
        return false;
    }

    // 6. Write '1's (representing leading zeros in Base58)
    if (zcount) { (void)memset(b58, '1', zcount); }
    
    // 7. Write the remaining encoded characters
    for (i = zcount; j < size; ++i, ++j) { b58[i] = desc_b58_alphabet[buf[j]]; }
    b58[i] = '\0';
    *b58sz = i + 1;

    return true;
}

size_t base58_encode_check(const uint8_t *data, size_t datalen, char *str, size_t strsize) {
    if (datalen > 128) {
        return 0;
    }
    
    // Buffer for original data + 4 bytes of checksum
    uint8_t buf[128 + 4]; 
    memzero(buf, sizeof(buf));
    (void)memcpy(buf, data, datalen);

    // Double SHA-256 hash to get the checksum
    uint8_t hash1[32];
    uint8_t hash2[32];
    SHA256_CTX ctx;
    
    sha256_init(&ctx);
    sha256_update(&ctx, data, datalen);
    sha256_final(&ctx, hash1);
    
    sha256_init(&ctx);
    sha256_update(&ctx, hash1, 32);
    sha256_final(&ctx, hash2);

    // Copy the first 4 bytes of the second hash to the end of the payload (checksum)
    (void)memcpy(buf + datalen, hash2, 4);

    size_t res = strsize;
    bool success = b58enc(str, &res, buf, datalen + 4);
    
    memzero(buf, sizeof(buf));
    return success ? res : 0;
}

// Curve definition for the seed
#ifndef SECP256K1_NAME
#define SECP256K1_NAME "secp256k1"
#endif

// 1. Native Fingerprint calculation using your local sha256 and ripemd160
static uint32_t hdnode_fingerprint(HDNode *node) {
    uint8_t sha256_pub[32];
    uint8_t hash160[20];
    SHA256_CTX ctx; // Fixed: Using your original context name
    
    hdnode_fill_public_key(node);
    
    sha256_init(&ctx);
    sha256_update(&ctx, node->public_key, 33);
    sha256_final(&ctx, sha256_pub);
    
    ripemd160(sha256_pub, 32, hash160);
    
    return ((uint32_t)hash160[0] << 24) | (hash160[1] << 16) | (hash160[2] << 8) | hash160[3];
}

// ============================================================================
// BIP32 Packaging and Base58 Encoding
// ============================================================================

static void hdnode_serialize_public(const HDNode *node, uint32_t fingerprint, uint32_t version, char *str, size_t strsize) {
    uint8_t payload[78];
    
    // 1. Key version (4 bytes, Big-Endian) (e.g., 0x0488B21E for xpub)
    payload[0] = (version >> 24) & 0xFF;
    payload[1] = (version >> 16) & 0xFF;
    payload[2] = (version >> 8) & 0xFF;
    payload[3] = version & 0xFF;

    // 2. Depth of the node in the tree (1 byte)
    payload[4] = node->depth;

    // 3. Parent fingerprint (4 bytes, Big-Endian)
    payload[5] = (fingerprint >> 24) & 0xFF;
    payload[6] = (fingerprint >> 16) & 0xFF;
    payload[7] = (fingerprint >> 8) & 0xFF;
    payload[8] = fingerprint & 0xFF;

    // 4. Child number (4 bytes, Big-Endian)
    payload[9] = (node->child_num >> 24) & 0xFF;
    payload[10] = (node->child_num >> 16) & 0xFF;
    payload[11] = (node->child_num >> 8) & 0xFF;
    payload[12] = node->child_num & 0xFF;

    // 5. Chain code (32 bytes)
    (void)memcpy(payload + 13, node->chain_code, 32);

    // 6. Compressed public key (33 bytes) 
    // The Ledger library already stores this with the 0x02 or 0x03 prefix in node->public_key
    (void)memcpy(payload + 45, node->public_key, 33);

    // 7. Encode the 78 bytes using Base58Check
    base58_encode_check(payload, 78, str, strsize);
}

// BIP39 seed of the loaded mnemonic and passphrase (the slow PBKDF2 draws the
// green progress bar at the bottom) and its BIP32 root. Wipes the seed.
// Progress while keys are computed (Rule 4): the running phase above a bar,
// both above the button grid (BACK may cancel). Phase 1 (PBKDF2) fills the
// bar from inside PBKDF2_HMAC_SHA512; phase 2 advances one step per public
// key (elliptic curve multiplication).
static uint8_t key_steps_done;
static uint8_t key_steps_total;

static void key_progress_phase(const char *label, uint8_t total_steps) {
    char text[24];
    (void)strcpy(text, label);
    rectan(0, 80, 159, 98, BLACK);
    text_at(10, 82, text, ST7735_CYAN);
    rectan(9, 92, 151, 97, WHITE);
    key_steps_done = 0;
    key_steps_total = total_steps;
    led_busy();                     // Lit from the start of the phase, not from its first step
}

static void key_progress_step(void) {
    if (key_steps_total == 0) { return; }
    key_steps_done++;
    if (key_steps_done >= key_steps_total) { led_done(); } else { led_busy(); }
    rectan(10, 93, 10 + (140u * key_steps_done) / key_steps_total, 96, ST7735_GREEN);
}

// The BIP32 root of the seed and passphrase on screen, kept while the wallet
// is loaded so DERIVE and the multisig keys do not run the PBKDF2 again.
// Bound to bip84_seed_tag_now() (entropy, size, passphrase); wiped with the
// keys in transition_to_main().
static HDNode wallet_root;
static uint8_t wallet_root_tag[8];
static bool wallet_root_ok;
static void bip84_seed_tag_now(uint8_t tag[8]);
static bool derive_root_pbkdf2(HDNode *root, bool cancellable, const char *passphrase);

static bool derive_root_with_progress(HDNode *root, bool cancellable) {
    if (wallet_root_ok) {
        uint8_t tag[8];
        bip84_seed_tag_now(tag);
        bool same = memcmp(tag, wallet_root_tag, sizeof(tag)) == 0;
        memzero(tag, sizeof(tag));
        if (same) {
            *root = wallet_root;
            return true;
        }
        memzero(&wallet_root, sizeof(wallet_root));     // Another seed or passphrase
        wallet_root_ok = false;
    }
    bool ok = derive_root_pbkdf2(root, cancellable, bip84_passphrase);
    if (ok) {
        wallet_root = *root;
        bip84_seed_tag_now(wallet_root_tag);
        wallet_root_ok = true;
    }
    return ok;
}

// The BIP32 root of the seed on screen with the BIP39 passphrase given (""
// for the seed alone)
static bool derive_root_pbkdf2(HDNode *root, bool cancellable, const char *passphrase) {
    char mnemonic_str[250];
    char bip39_salt[250] = "mnemonic";
    uint8_t seed[64];

    get_mnemonic_string(mnemonic_str);
    (void)strcat(bip39_salt, passphrase);

    key_progress_phase("1/2 SEED (PBKDF2)", 0);
    bool ok = PBKDF2_HMAC_SHA512(mnemonic_str, bip39_salt, 2048, seed, 64,
                                 cancellable ? pbkdf2_progress_cancellable : pbkdf2_progress_bar) &&
              hdnode_from_seed(seed, 64, SECP256K1_NAME, root) != 0;

    memzero(seed, sizeof(seed));
    memzero(mnemonic_str, sizeof(mnemonic_str));
    memzero(bip39_salt, sizeof(bip39_salt));
    return ok;
}

// m/48'/0'/account'/2' (BIP48 P2WSH multisig), or /1' (P2SH-P2WSH) for
// nested, from the cached m/48'/0', and its receive/change branches. Two
// public keys.
static void derive_multisig_from_coin(void) {
    ms_coin_script = ms_script_index();
    ms_account_node = ms_coin_node;
    hdnode_private_ckd(&ms_account_node, bip84_account_index | 0x80000000U);
    ms_account_parent_fingerprint = hdnode_fingerprint(&ms_account_node);
    key_progress_step();
    hdnode_private_ckd(&ms_account_node, ms_coin_script | 0x80000000U);
    hdnode_fill_public_key(&ms_account_node);
    key_progress_step();

    ms_receive_node_cache = ms_account_node;
    hdnode_private_ckd(&ms_receive_node_cache, 0);
    ms_change_node_cache = ms_account_node;
    hdnode_private_ckd(&ms_change_node_cache, 1);
    hdnode_fill_public_key(&ms_receive_node_cache);     // Once, as the single sig branches
    key_progress_step();
    hdnode_fill_public_key(&ms_change_node_cache);
    key_progress_step();
    ms_account_cached = true;
}

static void derive_multisig_account(const HDNode *root) {
    ms_coin_node = *root;
    hdnode_private_ckd(&ms_coin_node, 48 | 0x80000000U);
    hdnode_private_ckd(&ms_coin_node, coin_type() | 0x80000000U);
    derive_multisig_from_coin();
}

// m/84'/0'/account' (m/49'/0'/account' for nested, m/86' for taproot) from the
// cached coin node, its xpub and zpub (ypub) strings and the receive/change
// branches. One public key.
static void derive_bip84_account(void) {
    bip84_account_node = bip84_coin_node;
    hdnode_private_ckd(&bip84_account_node, bip84_account_index | 0x80000000U);
    hdnode_fill_public_key(&bip84_account_node);
    key_progress_step();

    hdnode_serialize_public(&bip84_account_node, bip84_account_parent_fingerprint, key_version(KEY_XPUB), bip84_cached_xpub, sizeof(bip84_cached_xpub));
    bip84_cached_zpub[0] = '\0';           // Taproot (BIP86) and legacy (BIP44) have only the xpub
    if (bip84_coin_purpose != 86 && bip84_coin_purpose != 44) {
        hdnode_serialize_public(&bip84_account_node, bip84_account_parent_fingerprint,
                                key_version((bip84_coin_purpose == 49) ? KEY_YPUB : KEY_ZPUB), bip84_cached_zpub, sizeof(bip84_cached_zpub));
    }

    // This saves one heavy HMAC-SHA512 derivation per address request
    shown_addr_valid = false;               // The address shown came from the old branches
    bip84_receive_node_cache = bip84_account_node;
    hdnode_private_ckd(&bip84_receive_node_cache, 0);
    bip84_change_node_cache = bip84_account_node;
    hdnode_private_ckd(&bip84_change_node_cache, 1);
    // Their public keys now, once: every address and every input signed derives
    // from them, and without it each would compute the branch key again (a curve
    // multiplication, 1.3 s; found by the simulator check of 2026-12-18)
    hdnode_fill_public_key(&bip84_receive_node_cache);
    key_progress_step();
    hdnode_fill_public_key(&bip84_change_node_cache);
    key_progress_step();
}

// m/purpose'/0' of the single sig script in use, from the root
static void derive_single_coin(const HDNode *root) {
    bip84_coin_purpose = single_purpose();
    bip84_coin_testnet = bip84_testnet;
    bip84_coin_node = *root;
    hdnode_private_ckd(&bip84_coin_node, bip84_coin_purpose | 0x80000000U);
    hdnode_private_ckd(&bip84_coin_node, coin_type() | 0x80000000U);
    bip84_account_parent_fingerprint = hdnode_fingerprint(&bip84_coin_node);
}

// Identifies the seed the cached keys belong to (see bip84_seed_tag_now)
static uint8_t bip84_seed_tag[8];

// Vault key (BIP85 HEX, see vault.h) of the seed and passphrase on screen,
// derived with the wallet keys and valid while bip84_account_cached is set
static uint8_t vault_key[32];

// Short SHA256 tag of what the keys derive from: the entropy, its size and the
// passphrase. Lets the cache notice that the seed on screen changed (another
// Shamir share, a BIP85 child...) without keeping a copy of the secret.
static void bip84_seed_tag_now(uint8_t tag[8]) {
    uint8_t hash[32];
    uint8_t size = (uint8_t)size_pointer;
    SHA256_CTX ctx;

    sha256_init(&ctx);
    sha256_update(&ctx, data_array_256b, 16 + size_pointer * 16);
    sha256_update(&ctx, &size, 1);
    sha256_update(&ctx, (const BYTE *)bip84_passphrase, strlen(bip84_passphrase));
    sha256_final(&ctx, hash);
    (void)memcpy(tag, hash, 8);
    memzero(hash, sizeof(hash));
    memzero(&ctx, sizeof(ctx));
}

// Derives the BIP84 keys (and the BIP48 ones in multisig mode) of the seed
// on screen. With 'cancellable', BACK stops the PBKDF2 and false is returned.
static bool bip84_derive_keys(bool cancellable) {
    if (bip84_account_cached) { return true; }

    HDNode root;
    if (!derive_root_with_progress(&root, cancellable)) {
        memzero(&root, sizeof(root));
        return false;
    }

    // Three public keys and the vault key here, two more for the multisig account
    key_progress_phase("2/2 PUBLIC KEYS", bip84_multisig_mode ? 10 : 6);

    // Store Master Fingerprint
    bip84_master_fingerprint = hdnode_fingerprint(&root);
    key_progress_step();

    // m/84'/0' or m/49'/0' (kept), whose fingerprint is the parent of every account xpub
    derive_single_coin(&root);
    key_progress_step();

    // m/84'/0'/account' (m/49'/0'/account')
    derive_bip84_account();

    // A new passphrase while in multisig mode: refresh that account too
    if (bip84_multisig_mode) { derive_multisig_account(&root); }

    // The vault key comes from the same root (four HMAC steps, no curve math)
    vault_derive_key(root.private_key, root.chain_code, vault_key);
    key_progress_step();
    memzero(&root, sizeof(root));

    // Mark as successfully cached, for this seed and passphrase
    bip84_seed_tag_now(bip84_seed_tag);
    bip84_account_cached = true;
    return true;
}

// Background calculation function
void precompute_bip84_account(void) {
    (void)bip84_derive_keys(false);
}

// Opening the wallet menu: derives the keys of the seed on screen unless they
// are already cached for it, on a loading screen that shows each phase
// (Rule 4). BACK cancels during the seed computation. Returns false if cancelled.
static bool load_wallet_keys(void) {
    uint8_t tag[8];
    bip84_seed_tag_now(tag);
    bool same_seed = bip84_account_cached && memcmp(tag, bip84_seed_tag, sizeof(tag)) == 0;
    memzero(tag, sizeof(tag));
    if (same_seed) { return true; }

    // Keys of another seed (or none yet): derive again, the old root goes now
    bip84_account_cached = false;
    ms_account_cached = false;
    memzero(&wallet_root, sizeof(wallet_root));
    wallet_root_ok = false;
    memzero(vault_key, sizeof(vault_key));      // The old seed's, even if this derivation is cancelled (IND-M11)
    black_screen();
    draw_title("LOADING WALLET", ST7735_LIGHTGREY);
    text_lines(5, 25, 10, "DERIVING THE KEYS\nOF THIS SEED", ST7735_CYAN);
    grid_back_only();

    bool ok = bip84_derive_keys(true);
    wait_back_released();       // Do not let BACK reach the state machine
    return ok;
}

static void fast_itoa(uint32_t val, char* buf);    // Defined with the PSBT viewer

// Derives the multisig account on first use, on a loading screen. From the
// root kept while the wallet is loaded, so no PBKDF2 runs and there is nothing
// to cancel; 'cancellable' (BACK, false returned) only for a root that is not
// kept, which the wallet menu never meets (dry run G2).
static bool precompute_multisig_account(bool cancellable) {
    char text[24];

    if (ms_account_cached) { return true; }
    black_screen();
    draw_title("LOADING MULTISIG", ST7735_LIGHTGREY);
    text_at(5, 25, "DERIVING THE KEY", ST7735_CYAN);
    (void)fmt(text, "%s%u%s", bip84_testnet ? "m/48'/1'/" : "m/48'/0'/", (uint32_t)bip84_account_index, single_nested() ? "'/1'" : "'/2'");
    text_at(5, 35, text, ST7735_CYAN);
    if (cancellable) { grid_back_only(); }

    HDNode root;
    bool ok = derive_root_with_progress(&root, cancellable);
    if (ok) {
        key_progress_phase("2/2 PUBLIC KEYS", 4);
        derive_multisig_account(&root);
    }
    memzero(&root, sizeof(root));
    wait_back_released();       // Do not let BACK reach the state machine
    return ok;
}


// Account key with its origin, as shown on screen: "[fingerprint/84h/0h/nh]"
// plus the xpub/zpub, or "[fingerprint/48h/0h/nh/2h]" plus the multisig
// xpub/Zpub. out must hold 140 chars.
static void account_key_text(bool zpub, char *out) {
    const char *hex = hex_lower;
    out[0] = '[';
    for (int i = 0; i < 8; i++) { out[1 + i] = hex[(bip84_master_fingerprint >> (28 - 4 * i)) & 0x0F]; }
    out[9] = '\0';
    (void)strcat(out, "/");
    strcat_num(out, bip84_multisig_mode ? 48 : single_purpose());
    (void)strcat(out, bip84_testnet ? "h/1h/" : "h/0h/");
    strcat_num(out, bip84_account_index);
    (void)strcat(out, bip84_multisig_mode ? (single_nested() ? "h/1h]" : "h/2h]") : "h]");
    if (bip84_multisig_mode) {
        // Ypub (P2SH-P2WSH) or Zpub (P2WSH), as Coldcard writes them
        hdnode_serialize_public(&ms_account_node, ms_account_parent_fingerprint,
                                key_version(zpub ? (single_nested() ? KEY_YPUB_MS : KEY_ZPUB_MS) : KEY_XPUB),
                                &out[strlen(out)], 115);
    } else {
        (void)strcat(out, zpub ? bip84_cached_zpub : bip84_cached_xpub);
    }
}

// The single sig keys follow the script type chosen in CONFIG: switching
// between NATIVE, NESTED and TAPROOT derives the account of that purpose from
// the root kept while the wallet is loaded: no PBKDF2 runs, so nothing to
// cancel (dry run G2, SR-WAL-011)
static void single_purpose_refresh(void) {
    if (!bip84_account_cached || (bip84_coin_purpose == single_purpose() && bip84_coin_testnet == bip84_testnet)) {
        return;
    }
    char text[24];
    black_screen();
    draw_title("LOADING WALLET", ST7735_LIGHTGREY);
    text_at(5, 25, "DERIVING THE KEYS", ST7735_CYAN);
    (void)fmt(text, "m/%u%s%u'", (uint32_t)(single_purpose()), bip84_testnet ? "'/1'/" : "'/0'/", (uint32_t)bip84_account_index);
    text_at(5, 35, text, ST7735_CYAN);

    HDNode root;
    if (derive_root_with_progress(&root, false)) {
        key_progress_phase("2/2 PUBLIC KEYS", 4);
        derive_single_coin(&root);
        key_progress_step();
        derive_bip84_account();
    }
    memzero(&root, sizeof(root));
}

// The multisig account follows the script type too: from the cached m/48'/0'
static void ms_script_refresh(void) {
    if (!ms_account_cached || ms_coin_script == ms_script_index()) { return; }
    black_screen();
    draw_title("LOADING MULTISIG", ST7735_LIGHTGREY);
    key_progress_phase("PUBLIC KEYS", 4);
    derive_multisig_from_coin();
}

// Applies a new account index: one hardened step from the cached coin nodes
// (no PBKDF2), with its progress on screen (Rule 4)
static void set_account_index(uint32_t index) {
    char text[24];

    bip84_account_index = index;
    bip84_address_index[0] = bip84_address_index[1] = 0;
    black_screen();
    (void)fmt(text, "ACCOUNT %u", (uint32_t)index);
    draw_title(text, ST7735_LIGHTGREY);
    key_progress_phase("PUBLIC KEYS", ms_account_cached ? 7 : 3);
    derive_bip84_account();
    if (ms_account_cached) { derive_multisig_from_coin(); }
}

// Shows the account public key as a static ur:crypto-account QR code
// (BCR-2020-015) for wallets such as Sparrow: master fingerprint, origin
// path, chain code and parent fingerprint, as wpkh() for the BIP84 account
// or wsh(cosigner()) for the BIP48 multisig account
// Format of the XPUB QR: false = text "[fingerprint/path]xpub" (read by
// Sparrow and Nunchuk; the key shown on the XPUB / ZPUB page), true = UR
// crypto-account (Sparrow, Keystone...). LEFT / RIGHT on the QR switch it.
static bool xpub_qr_ur = false;
#define UR_ACCOUNT_V8_CHARS 279

static void show_account_qr(void) {
    uint8_t cbor[140];
    char text[UR_PART_MAX_CHARS(140) + 1];
    uint32_t path[4];
    ur_account_key_t key;
    ur_encoder_t ur;
    const HDNode *node = bip84_multisig_mode ? &ms_account_node : &bip84_account_node;

    path[0] = (bip84_multisig_mode ? 48 : single_purpose()) | 0x80000000U;
    path[1] = coin_type() | 0x80000000U;
    path[2] = bip84_account_index | 0x80000000U;
    path[3] = ms_script_index() | 0x80000000U;
    key.master_fingerprint = bip84_master_fingerprint;
    key.parent_fingerprint = bip84_multisig_mode ? ms_account_parent_fingerprint : bip84_account_parent_fingerprint;
    key.public_key = node->public_key;
    key.chain_code = node->chain_code;
    key.path = path;
    key.path_len = bip84_multisig_mode ? 4 : 3;
    key.multisig = bip84_multisig_mode;
    key.nested = single_nested();
    key.taproot = single_taproot() && !bip84_multisig_mode;
    key.legacy = single_legacy() && !bip84_multisig_mode;
    key.testnet = bip84_testnet;

    white_screen();
    if (!xpub_qr_ur) {
        char origin_key[140];
        account_key_text(bip84_extended_key_page != 0, origin_key);
        if (!draw_qr_frame(origin_key, 8, 2)) {
            drawtext(5, 5, "QR EXPORT ERROR", ST7735_RED, ST7735_WHITE, 1);
        }
        drawtext(132, 60, "TEXT", ST7735_BLACK, ST7735_WHITE, 1);      // Format, right margin
        return;
    }
    uint32_t len = ur_account_cbor(&key, cbor, sizeof(cbor)), chars = 0;
    // Version 8 holds 279 characters (ECC L, alphanumeric); the testnet
    // use-info can take a high account past it: version 9 (53 modules, 106 px)
    if (len == 0 || !ur_encoder_init_type(&ur, "CRYPTO-ACCOUNT", cbor, len, false, sizeof(cbor)) ||
        (chars = ur_encoder_part(&ur, 1, text, sizeof(text))) == 0 ||
        !draw_qr_frame(text, (chars > UR_ACCOUNT_V8_CHARS) ? 9 : 8, 2)) {
        drawtext(5, 5, "QR EXPORT ERROR", ST7735_RED, ST7735_WHITE, 1);
        return;
    }
    drawtext(138, 60, "UR", ST7735_BLACK, ST7735_WHITE, 1);            // Format, right margin
}

static void sd_save_file(const uint8_t *data, uint32_t len, const char *stem, const char *what, const char *title);

// Text of the account key file (SAVE on the XPUB page), ending in a line
// break. Single sig: the wallet descriptor with its BIP380 checksum, which
// Sparrow imports as a watch-only wallet with nothing left to choose,
// e.g. tr([73c5da0a/86h/0h/0h]xpub.../<0;1>/*)#xf07c0qd. Multisig: the key
// with its origin, as the QR text, for the coordinator. stem gets the file
// name without extension, e.g. "73c5da0a-tr-acc0". out must hold 200 chars.
static void account_file_text(char *out, char *stem) {
    static const char *const kind[4] = {"pkh", "sh-wpkh", "wpkh", "tr"};
    char key[140];
    // A descriptor takes only xpub / tpub (BIP380): the zpub or ypub page
    // gives its key to the multisig file only (audit Neon AUD-L3, 2026-12-17)
    account_key_text(bip84_multisig_mode && bip84_extended_key_page != 0, key);
    (void)memcpy(stem, &key[1], 8);                   // The fingerprint
    stem[8] = '\0';
    (void)strcat(stem, bip84_multisig_mode ? (single_nested() ? "-ms-sh-wsh" : "-ms-wsh") : "-");
    if (!bip84_multisig_mode) { (void)strcat(stem, kind[bip84_script]); }
    (void)strcat(stem, "-acc");
    strcat_num(stem, bip84_account_index);
    if (bip84_testnet) { (void)strcat(stem, "-test"); }
    if (bip84_multisig_mode) {
        (void)strcpy(out, key);
    } else {
        (void)fmt(out, "%s%s%s", single_nested() ? "sh(wpkh(" : single_taproot() ? "tr(" : single_legacy() ? "pkh(" : "wpkh(", key, single_nested() ? "/<0;1>/*))" : "/<0;1>/*)");
        size_t n = strlen(out);
        out[n] = '#';
        out[n + 9] = '\0';
        if (!desc_checksum(out, (uint32_t)n, &out[n + 1])) { out[n] = '\0'; }     // Never: plain ASCII
    }
    (void)strcat(out, "\n");
}

static void save_account_file(void) {
    char text[200], stem[32];
    account_file_text(text, stem);
    // Single sig: the wallet descriptor goes out to the PC (multisig
    // imports one instead), so the title says EXPORT
    sd_save_file((const uint8_t *)text, (uint32_t)strlen(text), stem,
                 bip84_multisig_mode ? "ACCOUNT KEY" : "DESCRIPTOR",
                 bip84_multisig_mode ? "SAVE TO SD CARD" : "EXPORT DESCRIPTOR");
}

static bool get_current_bip84_result(uint32_t chain, uint32_t address_index, BitcoinBip84Result *result)
{
    // 1. LAZY EVALUATION FALLBACK
    if (!bip84_account_cached) {
        precompute_bip84_account();
    }

    // 2. FILL RESULT FROM CACHE
    u32_to_hex8(bip84_master_fingerprint, result->fingerprint);

    (void)strcpy(result->xpub, bip84_cached_xpub);
    (void)strcpy(result->zpub, bip84_cached_zpub);

    // --- NEW CODE: Start directly from the precomputed branch cache ---
    HDNode node = (chain == 0) ? bip84_receive_node_cache : bip84_change_node_cache;

    // FAST DERIVATION: Derive only the final specific address index
    if (!hdnode_private_ckd(&node, address_index)) {
        memzero(&node, sizeof(node));
        return false;
    }
    // ------------------------------------------------------------------

    // HEAVY MATH: Secp256k1 Elliptic Curve Scalar Multiplication
    // This is computationally intensive but unavoidable for each new address
    hdnode_fill_public_key(&node);
    memzero(node.private_key, sizeof(node.private_key));   // Only the public key is needed now
    if (address_step != NULL) { address_step(); }

    // 4. HASHING & ENCODING: bc1q... (P2WPKH), 3... (P2SH-P2WPKH), bc1p... (P2TR, BIP86)
    //    or 1... (P2PKH, BIP44)
    if (single_taproot()) {
        uint8_t qx[32];
        bool ok = psbt_taproot_output_key(node.public_key, qx);
        if (address_step != NULL) { address_step(); }          // The tweak is a second multiplication
        return ok && segwit_addr_encode(result->address, net_hrp(bip84_testnet), 1, qx, 32) != 0;
    }
    uint8_t payload[21];
    single_script_hash(node.public_key, single_nested(), &payload[1]);
    if (single_nested() || single_legacy()) {
        payload[0] = single_legacy() ? NET_P2PKH(bip84_testnet) : NET_P2SH(bip84_testnet);
        return base58_encode_check(payload, sizeof(payload), result->address, sizeof(result->address)) > 0;
    }
    return segwit_addr_encode(result->address, net_hrp(bip84_testnet), 0, &payload[1], 20) != 0;
}

// The address on the ADDRESSES screen, kept so that its QR and the way back
// to the text do not derive it again (one or two curve multiplications each).
// Valid only for the same chain, index and script on the same branch nodes:
// derive_bip84_account() and transition_to_main() drop it. Public data.
// In multisig it is the address of the loaded descriptor (one public
// derivation per cosigner and step), kept for the same wallet load.
static bool shown_address_kept(uint32_t chain, uint32_t index) {
    uint8_t script = (uint8_t)(bip84_script | (bip84_multisig_mode ? 0x80 : 0));
    return bip84_account_cached && shown_addr_valid && shown_addr_chain == chain &&
           shown_addr_index == index && shown_addr_script == script &&
           (!bip84_multisig_mode || shown_addr_loads == ms_wallet_loads);
}

static const char *shown_address(uint32_t chain, uint32_t index)
{
    uint8_t script = (uint8_t)(bip84_script | (bip84_multisig_mode ? 0x80 : 0));
    if (!shown_address_kept(chain, index)) {
        shown_addr_valid = false;
        if (bip84_multisig_mode) {
            if (!ms_wallet_active() || !ms_wallet_address(&ms_wallet, chain, index, shown_addr, sizeof(shown_addr))) {
                return NULL;
            }
        } else {
            BitcoinBip84Result result;
            if (!get_current_bip84_result(chain, index, &result) || strlen(result.address) >= sizeof(shown_addr)) {
                return NULL;
            }
            (void)strcpy(shown_addr, result.address);
        }
        shown_addr_chain = chain;
        shown_addr_index = index;
        shown_addr_script = script;
        shown_addr_loads = ms_wallet_loads;
        shown_addr_valid = true;
    }
    return shown_addr;
}


// DERIVE (wallet menu): BIP85 child seed of the key on screen, passphrase
// included (the child changes with it, as in Krux). The parent stays loaded
// until the user chooses LOAD on the child's words.
static bool derive_from_wallet = false;     // CHILD_CONFIG belongs to DERIVE, not to the main menu
static bool unload_from_menu = false;       // CONFIRM_UNLOAD came from the wallet menu (else from the words)
static uint8_t derive_child[36];            // Entropy of the child seed
static uint32_t derive_child_fp;            // Master fingerprint of the key it comes from
static uint8_t transcript_tag[8];           // Seed whose transcript was verified or skipped (see transcript_pending)
static bool warned_seedqr;                  // The SeedQR warning was accepted in this session
static bool warned_sd;                      // The SD seed warning was accepted in this session
// The Seedmate format warning of SHAMIR, OBFUSCATION and MNEMONIC TO CARDS
// (bit 1 << FORMAT_*) was accepted since power-on, in RAM only. Not reset with the secrets: those flows wipe on
// every exit, so it would come back every time; it says nothing secret.
static uint8_t warned_format;

// The format warning of an OPSEC function, FORMAT_*, or -1 for none
static int format_kind(uint8_t id) {
    return (id == cMAIN_SSS) ? FORMAT_SHAMIR : (id == cMAIN_OBFUS) ? FORMAT_OBFUS :
           (id == cMAIN_MNEM2CARD) ? FORMAT_CARDS : -1;
}
static bool warned_nsec;                    // The nsec warning was accepted in this session

// Derives the child (BACK cancels the PBKDF2) and shows where it comes from
static void derive_child_seed(void) {
    HDNode root;

    black_screen();
    draw_title((char*)menu_main[cMAIN_BIP85], ST7735_LIGHTGREY);
    text_lines(5, 25, 10, "DERIVING FROM THE KEY\nON SCREEN", ST7735_CYAN);
    grid_back_only();

    bool ok = derive_root_with_progress(&root, true);
    if (ok) {
        key_progress_phase("2/2 BIP85 CHILD KEY", 5);
        memzero(derive_child, sizeof(derive_child));
        bip85_derive_entropy(root.private_key, root.chain_code, derive_child);
        derive_child_fp = hdnode_fingerprint(&root);
    }
    memzero(&root, sizeof(root));
    wait_back_released();           // Do not let BACK reach the state machine
    if (ok) {
        print_derive_info(derive_child_fp);
        estado = DERIVE_RESULT;
    } else {
        black_screen();
        print_child_config_screen();        // Cancelled: back to size and index
        estado = CHILD_CONFIG;
    }
}

// Words of the derived child, 12 per column 8 px apart so the button grid stays free
static void draw_child_words(void) {
    int target = (bip85_size == cSIZE_12) ? 12 : 24;
    BYTE *c_buf = append_checksum(derive_child, target * 4 / 3);
    unsigned int group = 0;
    int bits = 0;
    int word = 0;

    black_screen();
    for (size_t i = 0; word < target; i++) {
        group = (group << 1) | (((unsigned int)c_buf[i / 8] >> (7 - (i % 8))) & 1u);
        if (++bits == 11) {
            char num[12];
            int x = (word / 12) * 70;
            int y = 1 + (word % 12) * 8;
            (void)u16_to_str((unsigned int)(word + 1), num);
            text_at(x, y, num, ST7735_WHITE);
            text_at(x + 15, y, (char *)get_word((int)group),
                     (word == target - 1) ? ST7735_GREEN : ST7735_WHITE);
            word++;
            group = 0;
            bits = 0;
        }
    }
    print_camera(145, 20, cNOTSAFE);
    // What LOAD does
    text_lines(3, 107, 10, "REPLACES\nTHE SEED", ST7735_YELLOW);
    grid_confirm("LOAD");
}

static void print_bip84_menu(void)
{
    // With a passphrase loaded a new one replaces it: the title and the entry say so
    bool has_passphrase = (bip84_passphrase[0] != '\0');
    const uint8_t *ids = bip84_options;
    const char *options[cBIP84_n_opt];
    char key_entry[10];                 // "XPUB/ZPUB", "TPUB/VPUB", "XPUB"...
    (void)strcpy(key_entry, key_name(false));
    if (bip84_script == SCRIPT_NATIVE || bip84_script == SCRIPT_NESTED) {
        (void)strcat(key_entry, "/");
        (void)strcat(key_entry, key_name(true));
    }
    for (int i = 0; i < bip84_option_count(); i++) {
        options[i] = menu_bip84[i];
        if (has_passphrase && ids[i] == cBIP84_PASSPHRASE) { options[i] = "CHANGE PASSPHRASE"; }
        if (ids[i] == cBIP84_XPUB) { options[i] = key_entry; }     // The extended key formats of the script type
    }
    print_titled_menu(bip84_testnet ? "" : has_passphrase ? "WALLET (PASSPHRASE)" : "WALLET",
                      options, bip84_option_count(), bip84_menu_pointer);
    grid_back_list();                   // BACK returns to the word list
    if (bip84_testnet) {                // "TESTNET WALLET", "TESTNET (PASSPHRASE)": the network first
        draw_title_pair("TESTNET", ST7735_YELLOW, has_passphrase ? "(PASSPHRASE)" : "WALLET", ST7735_LIGHTGREY);
    }
    // The kind of wallet, always in sight: other script types give other addresses
    // Multisig with its descriptor loaded: its policy ("MULTI 2/3, NATIVE SEGWIT")
    char kind[28];
    if (bip84_multisig_mode && ms_wallet_active()) {
        (void)fmt(kind, "MULTI %u/%u, ", (uint32_t)ms_wallet.threshold, (uint32_t)ms_wallet.key_count);
    } else {
        (void)strcpy(kind, bip84_multisig_mode ? "MULTI SIG, " : "SINGLE SIG, ");
    }
    (void)strcat(kind, script_name[bip84_script]);
    while (strlen(kind) < 26) { (void)strcat(kind, " "); }     // Spaces clear a longer text: no clear, no flicker
    text_at(1, 94, kind, ST7735_CYAN);
    // --- ADDED: Display master fingerprint at the bottom left ---
    // Convert the 32-bit fingerprint into an 8-character hex string
    // Fingerprint and, below it, the account at the bottom left: both fit in
    // the 55 px left of the button grid (which starts at x = 60)
    char fgp_str[16];
    u32_to_hex8(bip84_master_fingerprint, fgp_str);
    text_at(5, 107, fgp_str, ST7735_CYAN);
    (void)fmt(fgp_str, "ACC: %u", (uint32_t)bip84_account_index);
    text_at(5, 117, fgp_str, ST7735_CYAN);

    estado = SHOW_SEED_MENU;
    estado = SHOW_SEED_MENU;
}

// IMPORT DESCRIPTOR has a third source, FROM VAULT
static int sign_menu_count(void) {
    return sign_menu_descriptor ? cIMPORT_n_opt : cSIGN_n_opt;
}

static void print_sign_menu(void)
{
    if (sign_menu_pointer >= sign_menu_count()) { sign_menu_pointer = 0; }
    print_titled_menu(sign_menu_descriptor ? "IMPORT DESCRIPTOR FROM" :
                      psbt_inspect_only ? "REVIEW PSBT FROM" : "SIGN PSBT FROM",
                      sign_menu_descriptor ? menu_import : menu_sign, sign_menu_count(), sign_menu_pointer);
    estado = SIGN_MENU;
}

// Multisig: RECEIVE, CHANGE, SCAN and EXPORT need the descriptor (dark gray and
// skipped without it), IMPORT DESCRIPTOR comes last, and the line below says
// which wallet the addresses are of
static void print_address_menu(void)
{
    bool gray = bip84_multisig_mode && !ms_wallet_active();
    draw_net_title(menu_bip84[5], bip84_testnet);
    for (int i = 0; i < address_count(); i++) {
        // Each entry drawn once in its color: no white flash before the gray
        uint16_t color = (i == address_menu_pointer) ? ST7735_ORANGE :
                         (gray && i < cADDRESS_IMPORT) ? 0x8410 : ST7735_WHITE;
        text_at(1, 13 + i * 10, (char *)menu_addresses[i], color);
    }
    grid_menu2();
    if (bip84_multisig_mode) {
        char line[28];
        if (!gray) {
            fast_itoa(ms_wallet.threshold, line);
            (void)strcat(line, " OF ");
            strcat_num(line, ms_wallet.key_count);
            (void)strcat(line, ", ");
            (void)strcat(line, script_name[bip84_script]);
            text_at(1, 94, line, ST7735_CYAN);
        } else {
            text_at(1, 94, "NO DESCRIPTOR LOADED", ST7735_YELLOW);
        }
    }
    estado = ADDRESS_MENU;
}

// Where the ADDRESSES menu starts: in multisig on IMPORT DESCRIPTOR until
// a descriptor is loaded, then on RECEIVE ADDRESS
static int address_menu_first(void) {
    return (bip84_multisig_mode && !ms_wallet_active()) ? cADDRESS_IMPORT : cADDRESS_RECEIVE;
}

static void print_bip84_info_screen(void)
{
    char ms_key[140];
    const char *title;
    char index_text[12];

    black_screen();

    if (bip84_option() == cBIP84_ADDRESSES) {
        
        // Only run the heavy elliptic curve derivation when we actually need an address
        uint32_t chain = (uint32_t)address_menu_pointer;      // 0 receive, 1 change
        title = menu_addresses[chain];
        draw_net_title(title, bip84_testnet);
        // The address is derived (a curve multiplication of about 1.3 s each:
        // one in single sig, two for taproot, two per cosigner in multisig):
        // the step and the LED, and a bar that moves with each when there is
        // more than one; one alone would only flash full (rule 4; found on the
        // device on 2026-12-17: single sig showed nothing, then a still bar)
        bool derive = !shown_address_kept(chain, *address_index());
        if (derive) {
            uint8_t steps = (uint8_t)(bip84_multisig_mode ? 2u * ms_wallet.key_count : single_taproot() ? 2u : 1u);
            if (steps > 1u) {
                key_progress_phase("DERIVING THE ADDRESS", steps);
                address_step = key_progress_step;
            } else {
                rectan(0, 80, 159, 98, BLACK);
                text_at(10, 82, "DERIVING THE ADDRESS", ST7735_CYAN);
            }
            led_busy();
        }
        const char *address = shown_address(chain, *address_index());
        address_step = NULL;
        led_done();
        if (derive) { rectan(0, 80, 159, 98, BLACK); }
        text_at(1, 15, "INDEX:", ST7735_WHITE);
        
        (void)u16_to_str((unsigned int)*address_index(), index_text);
        text_at(45, 15, index_text, ST7735_CYAN);
        text_at(100, 15, "ACC", ST7735_WHITE);
        fast_itoa(bip84_account_index, index_text);
        text_at(124, 15, index_text, ST7735_CYAN);

        if (address) {
            draw_bip84_wrapped_text((char *)address, 1, 30, 25, 6);
        } else {
            text_at(1, 30, "DERIVATION ERROR", ST7735_RED);
        }
        if (bip84_multisig_mode) {
            // The wallet these addresses are of: policy and cosigners, ours in green
            char line[28];
            fast_itoa(ms_wallet.threshold, line);
            (void)strcat(line, " OF ");
            strcat_num(line, ms_wallet.key_count);
            (void)strcat(line, ", ");
            (void)strcat(line, script_name[bip84_script]);
            text_at(1, 62, line, ST7735_CYAN);
            for (int i = 0; i < ms_wallet.key_count; i++) {
                uint32_t fp = desc_key_fingerprint(&ms_wallet.keys[i]);
                psbt_format_fingerprint(fp, line);
                text_at(1 + (i % 3) * 54, 74 + (i / 3) * 10, line,
                        (fp == bip84_master_fingerprint) ? ST7735_GREEN : ST7735_WHITE);
            }
        } else {
            // The wallet this address is of, where the wallet menu shows it (SR-WAL-005)
            u32_to_hex8(bip84_master_fingerprint, index_text);
            text_at(5, 107, index_text, ST7735_CYAN);
        }
        
    } else {
        // Origin + key from the cached account (no derivation here)
        account_key_text(bip84_extended_key_page != 0, ms_key);
        char key_title[16];                 // "XPUB", "MULTISIG ZPUB", "VPUB"...
        (void)fmt(key_title, "%s%s", bip84_multisig_mode ? "MULTISIG " : "", key_name(bip84_extended_key_page != 0));
        draw_net_title(key_title, bip84_testnet);
        draw_bip84_wrapped_text(ms_key, 1, 18, 25, 7);
        draw_help(bip84_multisig_mode ? "FOR THE MULTISIG SETUP" : "WATCH ONLY, CANNOT SPEND", ST7735_CYAN);
    }

    if (bip84_option() == cBIP84_ADDRESSES) {
        grid_pager("QR");                   // UP / DOWN: address index
    } else {                                // XPUB: LEFT / RIGHT the other format
        grid_labels("BACK", NULL, "QR",
                    single_xpub_only() ? NULL :             // Taproot and legacy: the xpub only
                    key_name(bip84_extended_key_page == 0), NULL, "SD");
    }
    estado = SHOW_BIP84_INFO;
}


static void reset_card_entropy_mode(void) {
    for (int i = 0; i < 32; i++) {
        data_array_256b[i] = 0;
    }
    bit_count_dice = 0;
    last_input_len = 0;
    card_rank_pointer = 0;
    card_suit_pointer = 0;
    card_field_pointer = 0;
    card_history_count = 0;
    for (int i = 0; i < cCARD_MAX_HISTORY; i++) {
        card_history_start_bits[i] = 0;
        card_history_bit_len[i] = 0;        
    }
}


// Unified visual helper for building entropy for cards, dice, and coins
int read_entropy_bit(const BYTE data_array[36], int bit_index) {
    if (bit_index < 0 || bit_index >= 288) { // Updated bounds
        return 0;
    }

    int byte_index = bit_index / 8;
    int bit_position = 7 - (bit_index % 8);
    return (data_array[byte_index] >> bit_position) & 1;
}


// Accepts excess bits without truncation to allow proper red-bit display in checksum screen
static void append_entropy_bits(const char *bits, size_t len) {
    last_input_len = len; // Track length for purple highlight
    for (size_t i = 0; i < len; i++) {
        set_bit(data_array_256b, bit_count_dice, (bits[i] == '1') ? 1 : 0);
        bit_count_dice++;
    }
}

static bool append_selected_card_entropy(void) {
    uint8_t card_index = get_selected_card_index();
    const char *bits = card_entropy_map[card_index];
    size_t len = strlen(bits);
    int target_bits = (size_pointer == cSIZE_12) ? 128 : 256;

    if (card_history_count >= cCARD_MAX_HISTORY) {
        return false;
    }

    if (bit_count_dice >= target_bits) {
        return false;
    }

    card_history_start_bits[card_history_count] = (uint16_t)bit_count_dice;
    card_history_bit_len[card_history_count] = (uint8_t)len;
    card_history_count++;

    append_entropy_bits(bits, len);

    return true;
}

static void remove_last_card_entropy(void) {
    if (card_history_count <= 0) {
        return;
    }

    card_history_count--;
    uint16_t start_bit = card_history_start_bits[card_history_count];
    uint8_t len = card_history_bit_len[card_history_count];

    for (uint8_t i = 0; i < len; i++) {
        set_bit(data_array_256b, start_bit + i, 0);
    }

    bit_count_dice = start_bit;
    last_input_len = 0; // Clear highlight on delete
}


void print_checksum_screen(void) {
    int target_bits = (size_pointer == cSIZE_12) ? 128 : 256;
    int b_len = (size_pointer == cSIZE_12) ? 7 : 3;
    int c_len = (size_pointer == cSIZE_12) ? 4 : 8;
    int b_start = target_bits - b_len;
    
    // Calculate final checksum Hash 
    BYTE hash[SHA256_BLOCK_SIZE];
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data_array_256b, (size_t)(target_bits / 8));
    sha256_final(&ctx, hash);
    
    // Extract 'b' bits (from true entropy input)
    char b_str[8] = {0};
    unsigned int b_val = 0;
    for (int i = 0; i < b_len; i++) {
        int bit = read_entropy_bit(data_array_256b, b_start + i);
        b_str[i] = bit ? '1' : '0';
        b_val = (b_val << 1) | bit;
    }
    
    // Extract 'c' bits (from mathematical hash)
    char c_str[9] = {0};
    unsigned int c_val = 0;
    for (int i = 0; i < c_len; i++) {
        int bit = (hash[0] >> (7 - i)) & 1;
        c_str[i] = bit ? '1' : '0';
        c_val = (c_val << 1) | bit;
    }
    
    // Derived values mapping
    unsigned int correct_group = (b_val << c_len) | c_val;
    const char* correct_word = get_word(correct_group);
    char correct_dec_str[6];
    (void)u16_to_str_pad(correct_group, correct_dec_str, 4);

    int y_cursor = 5;

    // Handle User input sections (Word Mode vs Raw Bits Mode)
    if (seed_pointer == cSEED_word) {
        int r_len = c_len;
        char r_str[9] = {0};
        unsigned int r_val = 0;
        for (int i = 0; i < r_len; i++) {
            int bit = read_entropy_bit(data_array_256b, target_bits + i);
            r_str[i] = bit ? '1' : '0';
            r_val = (r_val << 1) | bit;
        }
        unsigned int user_group = (b_val << c_len) | r_val;
        char user_dec_str[6];
        (void)u16_to_str_pad(user_group, user_dec_str, 4);
        
        uint16_t r_color = (r_val == c_val) ? ST7735_GREEN : ST7735_RED;

        text_at(1, y_cursor, "USER WORD:", ST7735_WHITE);
        y_cursor += 10;
        
        text_at(1, y_cursor, b_str, ST7735_ORANGE);
        text_at(1 + (b_len * 6), y_cursor, r_str, r_color);
        y_cursor += 10;
        
        text_at(1, y_cursor, "DECIMAL: ", ST7735_WHITE);
        text_at(55, y_cursor, user_dec_str, ST7735_YELLOW);
        y_cursor += 10;
        
        text_at(1, y_cursor, "WORD: ", ST7735_WHITE);
        text_at(37, y_cursor, (char*)get_word(user_group), r_color);
        y_cursor += 15;
    } else if (bit_count_dice > target_bits) {
        // Display excess overrun bits in red
        int r_len = bit_count_dice - target_bits;
        char r_str[16] = {0};
        for (int i = 0; i < r_len && i < 15; i++) {
            r_str[i] = read_entropy_bit(data_array_256b, target_bits + i) ? '1' : '0';
        }
        
        text_at(1, y_cursor, "EXCESS BITS (DISCARDED):", ST7735_WHITE);
        y_cursor += 10;
        text_at(1, y_cursor, b_str, ST7735_ORANGE);
        text_at(1 + (b_len * 6), y_cursor, r_str, ST7735_RED);
        y_cursor += 15;
    }

    // Unified Correct Checksum Section
    text_at(1, y_cursor, "CHECKSUM WORD:", ST7735_WHITE);
    y_cursor += 10;
    text_at(1, y_cursor, b_str, ST7735_ORANGE);
    text_at(1 + (b_len * 6), y_cursor, c_str, ST7735_CYAN);
    y_cursor += 10;
    
    text_at(1, y_cursor, "DECIMAL: ", ST7735_WHITE);
    text_at(55, y_cursor, correct_dec_str, ST7735_YELLOW);
    y_cursor += 10;
    
    text_at(1, y_cursor, "WORD: ", ST7735_WHITE);
    text_at(37, y_cursor, (char*)correct_word, ST7735_GREEN);

    grid_OK_only(); 
}

void print_triple_checksum(int word_target) {
    int b_len, c_len, b_start;
    unsigned int b_val = 0, c_val = 0;
    char b_str[8] = {0}, c_str[9] = {0};

    if (word_target == 12) {
        b_len = 7; c_len = 4; b_start = 121;
        draw_title("WORD 12 CHECKSUM:", ST7735_LIGHTGREY);
        for(int i=0; i<7; i++) {
            int bit = read_entropy_bit(data_array_256b, b_start + i);
            b_str[i] = bit ? '1' : '0';
            b_val = (b_val << 1) | bit;
        }
        for(int i=0; i<4; i++) {
            int bit = read_entropy_bit(data_array_256b, 128 + i);
            c_str[i] = bit ? '1' : '0';
            c_val = (c_val << 1) | bit;
        }
    } else {
        b_len = 3; c_len = 8; b_start = 253;
        draw_title("WORD 24 CHECKSUM:", ST7735_LIGHTGREY);
        for(int i=0; i<3; i++) {
            int bit = read_entropy_bit(data_array_256b, b_start + i);
            b_str[i] = bit ? '1' : '0';
            b_val = (b_val << 1) | bit;
        }
        for(int i=0; i<8; i++) {
            int bit = read_entropy_bit(data_array_256b, 256 + i);
            c_str[i] = bit ? '1' : '0';
            c_val = (c_val << 1) | bit;
        }
    }

    unsigned int correct_group = (b_val << c_len) | c_val;
    const char* correct_word = get_word(correct_group);
    char correct_dec_str[6];
    (void)u16_to_str_pad(correct_group, correct_dec_str, 4);

    int y_cursor = 25;
    text_at(1, y_cursor, b_str, ST7735_ORANGE);
    text_at(1 + (b_len * 6), y_cursor, c_str, ST7735_CYAN);
    y_cursor += 15;

    text_at(1, y_cursor, "DECIMAL: ", ST7735_WHITE);
    text_at(55, y_cursor, correct_dec_str, ST7735_YELLOW);
    y_cursor += 15;

    text_at(1, y_cursor, "WORD: ", ST7735_WHITE);
    text_at(37, y_cursor, (char*)correct_word, ST7735_GREEN);
    grid_OK_only(); 
}


// Unified Obfuscation Configuration Screen
int obfus_cursor = 0;
int obfus_dir_op = 0;
int obfus_amount = 1;


int get_nearest_valid_key(int current_idx, const char *current_word, bool ok_is_valid) {
    bool valid_letters[27];
    get_valid_next_letters(current_word, valid_letters);
    valid_letters[26] = ok_is_valid; // Dynamic OK state

    if (current_idx >= 0 && current_idx < 27 && valid_letters[current_idx]) {
        return current_idx;
    }

    int best_idx = current_idx; // Fallback to current position
    int best_dist = 9999;
    
    int cx = current_idx % 9;
    int cy = current_idx / 9;
    
    for (int i = 0; i < 27; i++) {
        if (!valid_letters[i]) {
            continue;
        }
        
        int tx = i % 9;
        int ty = i / 9;
        
        int dx = tx - cx;
        int dy = ty - cy;
        
        int dist = (dx * dx) + (dy * dy);
        
        if (dist < best_dist) {
            best_dist = dist;
            best_idx = i;
        }
    }
    
    return best_idx;
}

int get_next_valid_key(int current_idx, int step, const char *current_word, bool ok_is_valid) {
    bool valid_letters[27];
    get_valid_next_letters(current_word, valid_letters);
    valid_letters[26] = ok_is_valid; // Dynamic OK state
    
    bool has_other_valid = false;
    for (int i = 0; i < 27; i++) {
        if (i != current_idx && valid_letters[i]) {
            has_other_valid = true;
            break;
        }
    }
    
    if (!has_other_valid) {
        return current_idx;
    }
    
    int best_idx = current_idx;
    int best_score = 99999;
    
    int cx = current_idx % 9;
    int cy = current_idx / 9;
    
    for (int i = 0; i < 27; i++) {
        if (i == current_idx || !valid_letters[i]) {
            continue;
        }
        
        int tx = i % 9;
        int ty = i / 9;
        
        int forward_dist = 0;
        int lateral_dist = 0;
        int axis_max = 0;
        
        if (step == 1) { 
            forward_dist = tx - cx;
            int diff = ty - cy;
            lateral_dist = (diff < 0) ? -diff : diff;
            axis_max = 9;
        } else if (step == -1) { 
            forward_dist = cx - tx;
            int diff = ty - cy;
            lateral_dist = (diff < 0) ? -diff : diff;
            axis_max = 9;
        } else if (step == 9) { 
            forward_dist = ty - cy;
            int diff = tx - cx;
            lateral_dist = (diff < 0) ? -diff : diff;
            axis_max = 3;
        } else if (step == -9) { 
            forward_dist = cy - ty;
            int diff = tx - cx;
            lateral_dist = (diff < 0) ? -diff : diff;
            axis_max = 3;
        }
        
        int score = 0;
        
        if (forward_dist > 0) {
            if (lateral_dist == 0) {
                score = forward_dist; 
            } else {
                score = 100 + forward_dist + (lateral_dist * 4); 
            }
        } else {
            int wrapped_forward = forward_dist + axis_max;
            if (lateral_dist == 0) {
                score = 200 + wrapped_forward; 
            } else {
                score = 300 + wrapped_forward + (lateral_dist * 4); 
            }
        }
        
        if (score < best_score) {
            best_score = score;
            best_idx = i;
        }
    }
    
    return best_idx;
}

// The list is packed: a word is decoded into one of two buffers (some screens
// use two words at once). They can hold words of a seed: wiped in transition_to_main().
static char word_ring[2][WORDLIST_WORD_MAX + 1];

const char* get_word(int index) {
    static uint8_t next_ring = 0;

    if (index < 0 || index >= 2048) {
        return NULL;
    }
    char *word = word_ring[next_ring];
    next_ring ^= 1;
    wordlist_get(&bip39_list, (uint32_t)index, word);
    return word;
}


int find_word_index(const char *word) {
    if (word == NULL || word[0] == '\0') {
        return -1;
    }
    return wordlist_find(&bip39_list, word);
}


int read_11bit_value(const BYTE data_array[36], int index) {
    int bit_pos = (index - 1) * 11;
    int max_bits = (16 + size_pointer * 16) * 8;
    int value = 0;

    if (index < 1 || bit_pos + 11 > max_bits) {
        return -1;
    }

    for (int i = 0; i < 11; i++) {
        value = (value << 1) | read_entropy_bit(data_array, bit_pos + i);
    }

    return value;
}

const char* get_confirmed_word_from_entropy(const BYTE data_array[36], int index) {
    int word_index = read_11bit_value(data_array, index);

    if (word_index < 0) {
        return NULL;
    }

    return get_word(word_index);
}

static void write_11bit_value(BYTE *buffer, int index, int value) {
    int bit_pos;

    if (buffer == NULL || index < 1 || value < 0 || value > 2047) {
        return;
    }

    bit_pos = (index - 1) * 11;
    for (int bit = 0; bit < 11; bit++) {
        int bit_value = (value >> (10 - bit)) & 1;
        set_bit(buffer, bit_pos + bit, bit_value);
    }
}

static void clear_string(char *text) {
    if (text != NULL) {
        text[0] = '\0';
    }
}

static void remove_last_char(char *text) {
    size_t len;

    if (text == NULL) {
        return;
    }

    len = strlen(text);
    if (len > 0) {
        text[len - 1] = '\0';
    }
}

static char *add_char(char *text, int letter_index, size_t capacity) {
    size_t len;

    if (text == NULL || capacity == 0 || letter_index < 0 || letter_index > 25) {
        return text;
    }

    len = strlen(text);
    if (len + 1 >= capacity) {
        return text;
    }
    
    // FIX: Base character is now 'a' instead of 'A'
    text[len] = (char)('a' + letter_index);
    text[len + 1] = '\0';
    return text;
}

static char *add_char_dice(char *text, int num, size_t capacity) {
    size_t len;
    if (text == NULL || capacity == 0 || num < 1 || num > 6) {
        return text;
    }
    len = strlen(text);
    if (len + 1 >= capacity) {
        return text;
    }
    text[len] = (char)('0' + num);
    text[len + 1] = '\0';
    return text;
}

static void get_valid_next_letters(const char *prefix, bool *valid_letters) {
    for (int i = 0; i < 26; i++) {
        valid_letters[i] = false;
    }

    size_t prefix_len = 0;
    if (prefix != NULL) {
        prefix_len = strlen(prefix);
    }

    if (prefix_len == 0) {
        for (int i = 0; i < 26; i++) {
            if (i != ('x' - 'a')) { valid_letters[i] = true; }
        }
        return;
    }

    wordlist_iter_t it;
    wordlist_seek_prefix(&it, &bip39_list, prefix, prefix_len);
    while (wordlist_next(&it)) {
        int cmp = strncmp(it.word, prefix, prefix_len);
        if (cmp == 0) {
            char next_char = it.word[prefix_len];
            if (next_char >= 'a' && next_char <= 'z') {
                valid_letters[next_char - 'a'] = true;
            }
        } else if (cmp > 0) {
            break; // Dictionary is sorted, we can stop
        }
    }
}

static const char *search_unique_prefix(const char *prefix, char *result, size_t result_size) {
    size_t prefix_len;
    int match_count = 0;
    char match[WORDLIST_WORD_MAX + 1];
    wordlist_iter_t it;

    if (result == NULL || result_size == 0) { return NULL; }
    result[0] = '\0';
    if (prefix == NULL) { return NULL; }

    prefix_len = strlen(prefix);
    if (prefix_len == 0) { return NULL; }

    wordlist_seek_prefix(&it, &bip39_list, prefix, prefix_len);
    while (wordlist_next(&it)) {
        int cmp = strncmp(it.word, prefix, prefix_len);
        if (cmp == 0) {
            (void)strcpy(match, it.word);
            if (it.word[prefix_len] == '\0') {    // Exact match, stop searching
                match_count = 1;
                break;
            }
            if (++match_count > 1) {
                return NULL;                        // More than one match
            }
        } else if (cmp > 0) {
            break;                                  // The list is sorted
        }
    }
    if (match_count == 0) {
        return NULL;
    }
    size_t i = 0;
    while (i < (result_size - 1) && match[i] != '\0') {
        result[i] = match[i];
        i++;
    }
    result[i] = '\0';
    return result;
}


bool check_last_word(BYTE *data, size_t size, char* word_user) {
    int bit_index = 0;
    int unused_tail_bits = 4; // Unused trailing bits for 128-bit entropy
    if (size==33){
        unused_tail_bits = 0; // No unused trailing bits for 256-bit entropy
    }
    unsigned int group = 0;
    for (size_t i = ((size * 8) - 11 - unused_tail_bits); i < size * 8; i++) {
        // Read the current bit.
        int byte_index = i / 8;
        int bit_position = 7 - (i % 8);
        int bit = (data[byte_index] >> bit_position) & 1;

        // Add the current bit to the 11-bit group.
        group = (group << 1) | bit;
        bit_index++;

        // Once 11 bits are collected, validate the last word.
        if (bit_index == 11) {
            const char *word = get_word(group);
            group = 0;
            bit_index = 0;
            if (strcmp(word_user, word) == 0) {
                return true;
            }   else{
                return false;
            }
        }
    }
    return false;
}


void redraw_show_seed_with_offset(void) {
    black_screen();
    if (main_pointer == cMAIN_create && seed_pointer == cSEED_triple) {
         extract_word_offset = (triple_view_state == 2) ? 12 : 0;
    } else {
         extract_word_offset = 0;
         triple_view_state = 0;
    }
    
    BYTE *c_buf = append_checksum(data_array_256b, 16 + size_pointer*16);
    extract_11bit_groups(c_buf, 16  + size_pointer*16 +1);    
    
    // Keys are derived only when the user opens the wallet menu (Rule 4):
    // see load_wallet_keys()
    estado = SHOW_SEED;
}

void refresh_triple_view(void) {
    if (triple_view_state == 0) {
        for(int i=0; i<36; i++) { data_array_256b[i] = triple_backup_256b[i]; }
        size_pointer = cSIZE_24;
    } else if (triple_view_state == 1) {
        for(int i=0; i<36; i++) { data_array_256b[i] = 0; }
        for(int i=0; i<16; i++) { data_array_256b[i] = triple_backup_256b[i]; }
        size_pointer = cSIZE_12;
    } else if (triple_view_state == 2) {
        for(int i=0; i<36; i++) { data_array_256b[i] = 0; }
        for(int b=0; b<128; b++) {
            int bit = read_entropy_bit(triple_backup_256b, 132 + b);
            set_bit(data_array_256b, b, bit);
        }
        size_pointer = cSIZE_12;
    }
    redraw_show_seed_with_offset();
}

void reset_current_word_list_buffer(void) {
    for (int i = 0; i < 36; i++) {
        data_array_256b[i] = 0;
    }
}


// ============================================================================
// Shared Keyboard Selection Updater
// ============================================================================
void update_keyboard_selection(int *lt_idx, int step, const char *word, bool found_bool, int word_number, char *word_number_text) {
    *lt_idx = get_next_valid_key(*lt_idx, step, word, found_bool);
    print_word_number_top(word_number, word_number_text);
    print_keyboard_with_validation(*lt_idx, found_bool, word);
}


void print_keyboard_with_validation(int index, bool word_found, const char *current_word) {
    bool valid_letters[26];
    get_valid_next_letters(current_word, valid_letters);
    print_keyboard(index, word_found, valid_letters);
    // Nothing left to delete: BACK leaves the word entry
    grid_del_back_label(word_number > 1 || current_word[0] != '\0');
}


void set_bit(BYTE data_array[36], int bit_index, int value) {
    if (bit_index < 0 || bit_index >= 288 || (value != 0 && value != 1)) {
        // Index out of range
        return;
    }

    int byte_index = bit_index / 8;
    int bit_position = 7 - (bit_index % 8); // MSB to LSB

    if (value == 1) {
        data_array[byte_index] |= (1 << bit_position);
    } else {
        data_array[byte_index] &= ~(1 << bit_position);
    }
}


void addsub_11bit_groups(size_t size, int amount, int add_sub) {
    const size_t total_bits = size * 8;
    unsigned int group = 0;   // Current 11-bit value (0..2047)
    int bit_index = 0;        // Number of bits accumulated so far (0..11)

    for (size_t i = 0; i < total_bits; i++) {
        // Read the current bit (MSB-first in each byte).
        size_t byte_index = i / 8;
        int bit_position = 7 - (int)(i % 8);
        int bit = (data_array_256b[byte_index] >> bit_position) & 1;

        // Accumulate the bit into the current group.
        group = (group << 1) | (unsigned int)bit;
        bit_index++;

        // Process the group every time 11 bits are collected.
        if (bit_index == 11) {
            // Add or subtract with 11-bit wraparound (mod 2048).
            unsigned int new_group;
            if (add_sub == 0) {
                new_group = (group + (unsigned int)amount) & 0x7FFu;
            } else {
                // Using & 0x7FF keeps the value wrapped to 11 bits.
                new_group = (group - (unsigned int)amount) & 0x7FFu;
            }

            // Write the updated 11 bits back to positions [i-10 .. i].
            for (int j = 0; j < 11; j++) {
                size_t k = (size_t)(i - 10 + j);        // Bit index in the global stream
                size_t bi = k / 8;                      // Target byte
                int bp = 7 - (int)(k % 8);              // Bit position (MSB-first)
                int b = (int)((new_group >> (10 - j)) & 1u);

                if (b) {
                    data_array_256b[bi] |= (uint8_t)(1u << bp);
                } else {
                    data_array_256b[bi] &= (uint8_t)~(1u << bp);
                }
            }

            // Reset accumulators for the next group.
            group = 0;
            bit_index = 0;
        }
    }
}


void extract_11bit_groups(BYTE *data, size_t size) {
    int bit_index = 0;
    int y_index = 1;
    int x_index = 0;
    int word_index = 1 + extract_word_offset;
    unsigned int group = 0;
    int total_words = (size * 8) / 11;
    for (size_t i = 0; i < size * 8; i++) {
        // Read the current bit.
        int byte_index = i / 8;
        int bit_position = 7 - (i % 8);
        int bit = (data[byte_index] >> bit_position) & 1;

        // Add the current bit to the 11-bit group.
        group = (group << 1) | bit;
        bit_index++;

        // Once 11 bits are collected, render the word index.
        if (bit_index == 11) {

            char word_index_text[12]; // 3 digits plus null terminator
            (void)u16_to_str((unsigned int)word_index, word_index_text);
            text_at(x_index,y_index, word_index_text, ST7735_WHITE);
            const char *word = get_word(group);
            
            uint16_t color;
            if (main_pointer == cMAIN_create && seed_pointer == cSEED_triple && triple_view_state == 0) {
                color = (word_index == 12 || word_index == 23 || word_index == 24) ? ST7735_GREEN : ST7735_WHITE;
            } else {
                color = (word_index == total_words + extract_word_offset) ? ST7735_GREEN : ST7735_WHITE;
            }

            text_at(x_index + 15, y_index, (char *)word, color);
            y_index+=9;
            if (y_index>100){
                x_index= 70;
                y_index= 0;
            }
            group = 0;
            bit_index = 0;
            word_index+=1;
        }
    }
    print_camera(145,20,cNOTSAFE);
    // QR functions moved to the next menu, so we just show a MENU hint
    text_at(112, 117, "WALLET", ST7735_WHITE);    // RIGHT opens the wallet menu
    print_rigth_arrow(150, 123, ST7735_WHITE);
    
    text_at(7,117, "SEED BACKUP", ST7735_WHITE);
    print_left_arrow(0,123, ST7735_WHITE);
    if ((main_pointer==cMAIN_SSS) & (sss_pointer==cSPLIT)){
        char shareid_text[4];
        (void)u16_to_str((unsigned int)selected_share_id, shareid_text);
        text_at(145,30, "ID", ST7735_CYAN);
        drawtext(146,40, shareid_text, ST7735_CYAN, ST7735_BLACK, 2);
        text_at(141, 62, "K/N", ST7735_CYAN);           // To copy it on the label too (audit OP-02)
        text_at(141, 71, fmt(shareid_text, "%u/%u", (uint32_t)SSS_K, (uint32_t)split_n), ST7735_CYAN);
        if (selected_share_id>1) {print_up_arrow(76,123, ST7735_WHITE); }
        if (selected_share_id < split_n) { print_down_arrow(84, 123, ST7735_WHITE); }   // DOWN stops at share N
    }
    if (main_pointer == cMAIN_create && seed_pointer == cSEED_triple) {
         if (triple_view_state > 0) { print_up_arrow(76,123, ST7735_WHITE); }
         if (triple_view_state < 2) { print_down_arrow(84,123, ST7735_WHITE); }
    }
}


void print_previous_confirmed_word(int current_word_number, char *word_number_text) {
    if (capturing_xor_word) { return; } // Do not draw previous word on XOR capture
    
    const char *previous_word;

    clear_write_word_previous_display();

    if (current_word_number <= 1) {
        return;
    }

    previous_word = get_confirmed_word_from_entropy(data_array_256b, current_word_number - 1);
    if (previous_word == NULL) {
        return;
    }

    (void)u16_to_str((unsigned int)(current_word_number - 1), word_number_text);
    text_at(45,80, word_number_text, ST7735_GREEN);
    text_at(60,80, (char *)previous_word, ST7735_GREEN);
}

static BYTE *append_checksum(BYTE *data_array, int N) {
    BYTE hash[SHA256_BLOCK_SIZE];
    SHA256_CTX ctx;
    
    // Statically allocated buffer handles up to 32 bytes of entropy + 1 checksum byte
    static BYTE checksum_buffer[33]; 

    sha256_init(&ctx);
    sha256_update(&ctx, data_array, (size_t)N);
    sha256_final(&ctx, hash);

    // A 12 word seed after a 24 word one leaves nothing of it in bytes 17..32
    memzero(checksum_buffer, sizeof(checksum_buffer));
    for (int i = 0; i < N; i++) {
        checksum_buffer[i] = data_array[i];
    }

    if (N == 16) {
        checksum_buffer[16] = hash[0] & 0xF0;
    } else {
        checksum_buffer[32] = hash[0];
    }
    memzero(hash, sizeof(hash));        // The hash of the entropy (audit IND-M11)
    memzero(&ctx, sizeof(ctx));

    return checksum_buffer;
}

static bool matches_last_word_checksum(BYTE *data_array, char *word_user, int sel_size) {
    BYTE *checksum_buffer = append_checksum(data_array, 16 + 16 * sel_size);
    bool matches;

    if (checksum_buffer == NULL) {
        return false;
    }

    matches = check_last_word(checksum_buffer, (size_t)(17 + 16 * sel_size), word_user);
    
    return matches;
}

static void shift_left(BYTE *data, int N)
{
    uint8_t carry;

    if (!data || N <= 0) {
        return;
    }

    carry = (uint8_t)((data[0] & 0x80) >> 7);

    for (int i = N - 1; i >= 0; --i) {
        uint8_t new_carry = (uint8_t)((data[i] & 0x80) >> 7);
        data[i] = (uint8_t)((data[i] << 1) | carry);
        carry = new_carry;
    }
}

static void not_operator(BYTE *data, int N)
{
    if (!data || N <= 0) {
        return;
    }

    for (int i = 0; i < N; ++i) {
        data[i] = (BYTE)~data[i];
    }
}

// Byte swap obfuscation: exchanges bytes 0 and 1, 2 and 3, and so on. The
// entropy length (16 or 32 bytes) is even, and the operation is its own
// inverse: applying it again restores the original entropy.
static void byte_swap_pairs(BYTE *data, int N)
{
    if (!data || N <= 0) {
        return;
    }

    for (int i = 0; i + 1 < N; i += 2) {
        BYTE tmp = data[i];
        data[i] = data[i + 1];
        data[i + 1] = tmp;
    }
}

static void shift_right(BYTE *data, int N)
{
    BYTE carry;

    if (!data || N <= 0) {
        return;
    }

    carry = (BYTE)(data[N - 1] & 0x01);

    for (int i = 0; i < N; ++i) {
        BYTE new_carry = (BYTE)(data[i] & 0x01);
        data[i] = (BYTE)((data[i] >> 1) | (carry << 7));
        carry = new_carry;
    }
}


const char* refresh_word_input_preview(char *word, char *result, size_t result_size, bool *found_bool) {
    const char *found = search_unique_prefix(word, result, result_size);

    *found_bool = false;
    clear_write_word_current_display();
    text_at(130, 60, OK_MSG, ST7735_DARKGREY);

    if (strlen(word) == 0) {
        return found;
    }

    text_at(60, 10, word, ST7735_WHITE);

    
    if (found != NULL) {
        clear_write_word_current_display();
        text_at(60, 10, result, ST7735_GREEN);
        text_at(130, 60, OK_MSG, ST7735_GREEN);
        *found_bool = true;
    }

    return found;
}


// The CRC of the SD card (audit OP-07 of 2026-12-22): sd_init() turns it on in
// the card (CMD59), which then refuses a command or a block that arrives with a
// wrong bit, and the blocks read are checked here. Without it a wrong bit in an
// address reads or writes another sector, and one in the key byte of a seed slot
// gives another valid seed. A card that refuses CMD59 works as before, unchecked.
static bool sd_crc_on = false;

// CRC16 of the SD data blocks (polynomial 0x1021, from 0), one more byte
static inline uint16_t sd_crc16(uint16_t crc, uint8_t b) {
    uint16_t x = (uint16_t)((crc >> 8) ^ b);
    x ^= x >> 4;
    return (uint16_t)((crc << 8) ^ (x << 12) ^ (x << 5) ^ x);
}

//  [cmd|0x40][arg3][arg2][arg1][arg0][crc7 of those five, then a 1]
static void sd_send_cmd(uint8_t cmd, uint32_t arg) {
    uint8_t crc = 0;                            // In the seven high bits
    for (int i = 4; i >= 0; i--) {
        uint8_t b = (i == 4) ? (uint8_t)(0x40u | cmd) : (uint8_t)(arg >> (8 * i));
        spi_send(b);
        crc ^= b;
        for (int bit = 0; bit < 8; bit++) {
            crc = (uint8_t)((crc & 0x80u) ? ((crc << 1) ^ 0x12u) : (crc << 1));
        }
    }
    spi_send(crc | 1u);
}

uint8_t spi_recv(void) {
    // --- V2: Hardware SPI3 ---
    SPI3BUF = 0xFF;                  // Send a dummy byte to generate the clock pulses (SCK)
    while (!SPI3STATbits.SPIRBF) {; }    // Wait until the receive buffer is full
    return SPI3BUF;                  // Read and return the incoming data from the SD card

}

static uint8_t sd_wait_response(uint32_t timeout) {
    while (timeout > 0) {
        uint8_t r = spi_recv();
        if (r != 0xFF) { return r; } // Response received
        timeout--;
    }
    return 0xFF; // Timeout
}

uint8_t sd_get_response(void) {
    return sd_wait_response(20000); // Adjust for the SPI speed in use.
}


// Assumes: SD_CS controls chip select, spi_send()/spi_recv() are implemented,
// sd_get_response() uses the timeout-safe loop, and drawtext() renders on ST7735.

static bool sd_is_sdhc = false;

// CMD59: the card checks and sends CRCs, or not. False if it does not take it
static bool sd_set_crc(bool on) {
    SD_CS = 0;
    sd_send_cmd(59, on ? 1 : 0);
    uint8_t r1 = sd_get_response();
    SD_CS = 1; spi_send(0xFF);
    return r1 == 0x00;
}

bool sd_init(void) {
        SPI3BRG = 0x0004;     // SLOW speed for initialization (sd_init)
    sd_crc_on = false;    // CMD0 turns it off in the card
    // ---- CMD0: GO_IDLE_STATE ----
    // Several times: a card just put in may not answer the first one, or answer
    // it with the error of a command it got before (a read, when the card was put
    // in after the power-on: "SD READ ERROR" on the first save, 2026-12-25). An
    // answer takes 8 bytes at most; without a card, ten waits are about 100 ms
    uint8_t r1 = 0xFF;
    for (int tries = 0; tries < 10 && r1 != 0x01; tries++) {
        SD_CS = 1;                                // 74+ clocks with CS held high
        for (int i = 0; i < 10; i++) { spi_send(0xFF); } // 80 clocks
        SD_CS = 0;
        sd_send_cmd(0, 0);
        r1 = sd_wait_response(2000);              // Read R1
        SD_CS = 1; spi_send(0xFF);                // Release + extra clocks
    }
    if (r1 != 0x01) {                             // Card must be in IDLE
        return false;
    }

    // ---- CMD8: SEND_IF_COND ----
    SD_CS = 0;
    sd_send_cmd(8, 0x000001AA);             // Check 2.7-3.6V range + echo 0xAA
    r1 = sd_get_response();
    uint8_t cmd8_extra[4] = {0};
    // Read the 4 extra bytes (echo + voltage).
    cmd8_extra[0] = spi_recv();
    cmd8_extra[1] = spi_recv();
    cmd8_extra[2] = spi_recv();
    cmd8_extra[3] = spi_recv();
    SD_CS = 1; spi_send(0xFF);

    if (r1 == 0x01) {
        if (cmd8_extra[2] == 0x01 && cmd8_extra[3] == 0xAA) {
            // OK
        } else {
            return false;
        }
    }


    bool v2_card = (r1 == 0x01);                  // v2 cards usually answer with 0x01

    // ---- Loop: CMD55 + ACMD41 ----
    // Request HCS=1 for SDHC/SDXC-capable cards.
    uint32_t tries = 10000;
    do {
        // CMD55
        SD_CS = 0;
        sd_send_cmd(55, 0);
        r1 = sd_get_response();
        SD_CS = 1; spi_send(0xFF);

        // ACMD41 (argument carries HCS when the card is v2)
        SD_CS = 0;
        uint32_t arg = v2_card ? 0x40000000 : 0x00000000; // HCS bit31
        sd_send_cmd(41, arg);
        r1 = sd_get_response();
        SD_CS = 1; spi_send(0xFF);

        if (r1 == 0x00) { break; } // Ready: leaves idle state
    } while (--tries);

    if (r1 != 0x00) {
        return false;
    }

    // ---- CMD58: READ_OCR ----
    SD_CS = 0;
    sd_send_cmd(58, 0);
    r1 = sd_get_response();
    uint8_t ocr[4] = {0};
    ocr[0] = spi_recv(); // MSB
    ocr[1] = spi_recv();
    ocr[2] = spi_recv();
    ocr[3] = spi_recv(); // LSB
    SD_CS = 1; spi_send(0xFF);

    if (r1 != 0x00) {
        return false;
    }

    // Bit CCS (Card Capacity Status) in OCR MSB bit6
    sd_is_sdhc = (ocr[0] & 0x40) != 0;

    // ---- CMD16: SET_BLOCKLEN (only SDSC; SDHC ignores, always 512) ----
    if (!sd_is_sdhc) {
        SD_CS = 0;
        sd_send_cmd(16, 512);
        r1 = sd_get_response();
        SD_CS = 1; spi_send(0xFF);
        if (r1 != 0x00) {
            return false;
        }
    }
    
    sd_crc_on = sd_set_crc(true);

        // Switch SPI3 back to high speed for data transfers
        SPI3BRG = 1; 


    return true;
}


// Read R1 response of SD command (first byte different from 0xFF)
// Returns 0xFF if there is a timeout
uint8_t sd_get_r1(void) {
    uint8_t r;
    uint32_t timeout = 20000; // Wide margin for bit banging
    while (timeout--) {
        r = spi_recv();
        if (r != 0xFF) { return r; } // Response received
    }
    return 0xFF; // Timeout
}

// One try of a read or a write. SD_CRC: something arrived with a wrong bit and,
// for a write, nothing was written, so it can be tried again
typedef enum { SD_FAILED, SD_DONE, SD_CRC } sd_try_t;
#define SD_TRIES        3
#define SD_R1_CRC       0x08u               // R1 of a command with a wrong CRC

// End of a try: the card released, with the clocks it needs after it
static sd_try_t sd_release(sd_try_t result) {
    SD_CS = 1;
    spi_send(0xFF);
    return result;
}

static sd_try_t sd_write_try(uint32_t sector, const uint8_t *buffer) {
    SD_CS = 0;
    sd_send_cmd(24, sd_is_sdhc ? sector : (sector * 512)); // CMD24: WRITE_SINGLE_BLOCK
    uint8_t r1 = sd_get_r1();
    if (r1 != 0x00) { return sd_release((r1 & 0x80u) == 0 && (r1 & SD_R1_CRC) != 0 ? SD_CRC : SD_FAILED); }

    // Data start token
    spi_send(0xFE);

    // Write 512 bytes, the CRC worked out while each one goes out
    uint16_t crc = 0;
    for (int i = 0; i < 512; i++) {
        SPI3BUF = buffer[i];
        crc = sd_crc16(crc, buffer[i]);
        while (!SPI3STATbits.SPIRBF) {; }
        (void)SPI3BUF;
    }
    spi_send((uint8_t)(crc >> 8));
    spi_send((uint8_t)crc);

    // Data response: 0bXXX00101 accepted, 0bXXX01011 refused for its CRC
    uint8_t resp = spi_recv() & 0x1Fu;
    if (resp != 0x05) { return sd_release(resp == 0x0B ? SD_CRC : SD_FAILED); }

    // Wait for the card to finish (busy = 0x00, until it returns 0xFF): up to
    // 500 ms by the core timer, the write timeout of SDHC / SDXC cards (audit
    // IND-M13; a count of reads was shorter than that on a fast clock)
    uint32_t start = _CP0_GET_COUNT();
    uint8_t b;
    do {
        b = spi_recv();
    } while (b != 0xFF && (uint32_t)(_CP0_GET_COUNT() - start) < 500u * (CPU_CLOCK_FREQUENCY / 2000u));
    return sd_release((b == 0xFF) ? SD_DONE : SD_FAILED);
}

bool sd_write_block(uint32_t sector, const uint8_t *buffer) {
    // No write with cells too low for the card: it could take half a sector
    if (battery_under(battery_mv(), BATTERY_STOP_MV)) {
        battery_write_refused = true;
        return false;
    }
    sd_try_t r = SD_CRC;
    for (int i = 0; i < SD_TRIES && r == SD_CRC; i++) { r = sd_write_try(sector, buffer); }
    return r == SD_DONE;
}


// For SDHC, 'sector' is passed as a direct argument.
// For SDSC, the argument is byte address = sector * 512.
bool sd_read_block(uint32_t sector, uint8_t *buffer) {
    return sd_read_partial(sector, 0, 512, buffer);
}

static sd_try_t sd_read_try(uint32_t sector, uint32_t offset, uint32_t count, uint8_t *dst) {
    SD_CS = 0;
    sd_send_cmd(17, sd_is_sdhc ? sector : (sector * 512)); // CMD17: READ_SINGLE_BLOCK
    uint8_t r1 = sd_get_r1();
    if (r1 != 0x00) { return sd_release((r1 & 0x80u) == 0 && (r1 & SD_R1_CRC) != 0 ? SD_CRC : SD_FAILED); }

    // Wait for data start token 0xFE
    uint32_t wait = 100000;
    uint8_t token;
    do {
        token = spi_recv();
        if (token == 0xFE) { break; }
    } while (--wait);

    if (token != 0xFE) { return sd_release(SD_FAILED); }

    // The CRC of the block and then of its two CRC bytes: zero if all is right
    uint16_t crc = 0;
    for (uint32_t i = 0; i < 514; i++) {
        uint8_t b = spi_recv();
        crc = sd_crc16(crc, b);
        if (dst != NULL && i < 512u && i >= offset && i - offset < count) { dst[i - offset] = b; }
    }
    return sd_release((crc != 0 && sd_crc_on) ? SD_CRC : SD_DONE);
}

// Reads 'count' bytes at 'offset' inside one sector. The rest of the sector
// is clocked out and only counts for the CRC, so no 512-byte buffer is needed.
// dst == NULL discards the data too. A block whose CRC is wrong is read again,
// up to three times; if it never is right, dst is left at zero.
bool sd_read_partial(uint32_t sector, uint32_t offset, uint32_t count, uint8_t *dst) {
    if (offset > 512 || count > 512 - offset) { return false; }
    sd_try_t r = SD_CRC;
    for (int i = 0; i < SD_TRIES && r == SD_CRC; i++) { r = sd_read_try(sector, offset, count, dst); }
    if (r == SD_CRC && dst != NULL) { memzero(dst, count); }
    return r == SD_DONE;
}

// Buffer for the SD card
uint8_t buffer[512];

// Seed slot holding an encrypted seed (KEF, the same envelope as the encrypted
// QR, so Krux can read it too): "SEEDMATE KEF", the format version, the text
// length (2 bytes, big endian), then from byte 16 the base43 text of the
// envelope, zeros after it. Every check of a slot knows this format.
#define KEF_TITLE           "ENCRYPTED (KEF)"     // Title of the KEF screens (SEED BACKUP)
#define SD_KEF_MAGIC        "SEEDMATE KEF"
#define SD_KEF_MAGIC_LEN    12
#define SD_KEF_VERSION      1
#define SD_KEF_TEXT_AT      16
#define SD_KEF_TEXT_MAX     (512 - SD_KEF_TEXT_AT - 1)

bool sd_sector_is_kef(const uint8_t *b) {
    uint32_t len = (uint32_t)b[13] << 8 | b[14];
    return memcmp(b, SD_KEF_MAGIC, SD_KEF_MAGIC_LEN) == 0 && b[12] == SD_KEF_VERSION &&
           len > 0 && len <= SD_KEF_TEXT_MAX;
}

// The encrypted seed text between ENCRYPTED (KEF) and its SHOW QR / SAVE TO
// SD CARD menu, at the start of the fountain buffer (buffer does the SD I/O
// and the slot previews meanwhile), and the text of a slot being opened.
// Wiped when that menu is left and on every return to the main menu.
#define KEF_TEXT_CAP        512
static char *kef_text(void) {
    uint32_t cap;
    return (char *)fountain_scratch_buffer(&cap);
}

static bool kef_sd_mode;                // The slot list writes the KEF text, not the XOR slot

typedef enum { KEF_LOAD_NOT_KEF, KEF_LOAD_OK, KEF_LOAD_CANCELLED } kef_load_t;
static kef_load_t kef_load_from_qr(const char *text, int len);

// Shamir share ID kept with a slot since 2026-12-08 (the simulator dry run
// showed that MERGE > FROM SD took any ID for any slot): one byte, the ID
// (1..cN_MAX) in its low half and the complement of the ID in its high half,
// 0 for a seed that is not a share. It lives in a byte that was always zero
// (cSD_ID_ADDR in an XOR slot, SD_KEF_ID_AT in an encrypted one), so slots
// of older firmware and of the first Seedmate read as "no ID" and their ID
// is asked as before, and older firmware, which reads only the checksum and
// the size, still loads the new slots. Host bench in test/opsec/.
#define SD_KEF_ID_AT        15
uint8_t sd_share_id_code(uint8_t id) {
    return (id >= 1 && id <= cN_MAX) ? (uint8_t)(id | ((~id & 0x0Fu) << 4)) : 0;
}
// The share ID of the slot in b (a valid XOR or KEF slot), 0 if it keeps none
uint8_t sd_slot_share_id(const uint8_t *b) {
    uint8_t code = sd_sector_is_kef(b) ? b[SD_KEF_ID_AT] : b[cSD_ID_ADDR];
    uint8_t id = code & 0x0Fu;
    return (id >= 1 && id <= cN_MAX && (code >> 4) == (~id & 0x0Fu)) ? id : 0;
}

// The Shamir share read from a slot that keeps its ID: the ID and a short tag of
// its entropy, so WALLET can say that those words are a share while they are the
// ones on screen (audit OP-10). Wiped with the seed
static uint8_t share_loaded_id;
static uint8_t share_loaded_tag[8];
static void share_loaded_mark(uint8_t id);
static uint8_t screen_share_id(void);

static const char *const menu_kef_out[] = {"SHOW QR", "SAVE TO SD CARD"};
static uint8_t kef_out_pointer;


// Reads a seed slot into data_array_256b and size_pointer: an encrypted one
// (KEF) after its key, as an encrypted QR, or an XOR one. 0 loaded, 1 SD
// error, 2 no seed (or a damaged encrypted text), 3 cancelled by the user
// (the screen must be drawn again).
// Seed slot of the SD card: the entropy (16 or 32 bytes, no word checksum)
// XOR one key byte, the sum of the stored bytes plus 1 (so a blank card is
// not a seed), the size and the key. Obfuscation, not encryption. Host bench
// in test/opsec/.
static void sd_seed_encode(BYTE sector[512], const BYTE *entropy, int size, BYTE key) {
    int n = 16 + 16 * size;
    memzero(sector, 512);
    sector[cSD_XOR_ADDR] = key;
    for (int i = 0; i < n; i++) {
        sector[i] = entropy[i] ^ key;
        sector[cSD_CHECKSUM_ADDR] += sector[i];
    }
    sector[cSD_CHECKSUM_ADDR] += 1;
    sector[cSD_SIZE_ADDR] = (BYTE)size;
}

// The size of the seed in a slot (cSIZE_12 or cSIZE_24) with its entropy in
// 'entropy', or -1 (entropy wiped) if the checksum or the size is wrong: the
// size byte comes from the card too, anything else would be used as a length
static int sd_seed_decode(const BYTE sector[512], BYTE entropy[32]) {
    BYTE sum = 1;
    BYTE key = sector[cSD_XOR_ADDR];
    for (int i = 0; i < 32; i++) {
        entropy[i] = sector[i] ^ key;
        sum += sector[i];
    }
    if (sum == sector[cSD_CHECKSUM_ADDR] && sector[cSD_SIZE_ADDR] <= cSIZE_24) { return sector[cSD_SIZE_ADDR]; }
    memzero(entropy, 32);
    return -1;
}

static int load_and_verify_sd_slot(int absolute_slot) {
    if (!sd_read_block(absolute_slot, buffer)) {
        sd_init();
    }
    if (sd_read_block(absolute_slot, buffer)) {
        if (sd_sector_is_kef(buffer)) {
            uint32_t len = (uint32_t)buffer[13] << 8 | buffer[14];
            char *text = kef_text();
            (void)memcpy(text, &buffer[SD_KEF_TEXT_AT], len);
            text[len] = '\0';
            uint8_t id = sd_slot_share_id(buffer);
            memzero(buffer, sizeof(buffer));
            kef_load_t r = kef_load_from_qr(text, (int)len);
            memzero(text, len + 1);
            if (r == KEF_LOAD_OK) {
                share_loaded_mark(id);
                return 0;
            }
            return (r == KEF_LOAD_CANCELLED) ? 3 : 2;
        }
        int size = sd_seed_decode(buffer, data_array_256b);
        bool ok = size >= 0;
        if (ok) {
            size_pointer = size;
            share_loaded_mark(sd_slot_share_id(buffer));
        }
        memzero(buffer, sizeof(buffer));    // The slot read: only data_array_256b keeps the seed (audit IND-H11)
        if (ok) { return 0; } // Success
        memzero(data_array_256b, sizeof(data_array_256b));
        return 2; // Checksum Error
    }
    return 1; // SD Error
}


#ifndef BS_LANES
#define BS_LANES 32  // Number of parallel bytes processed per block
#endif


#define POLY_DEGREE_MAX (cK_MAX - 1)    // k of at most cK_MAX: coeffs[] holds cK_MAX - 1 (audit IND-M10)

/* Evaluates Y = sum_{k=0..degree} c_k * x^k (GF(256)) for a bitsliced block.
      - c_in[0] = c0 (secret), c_in[1] = c1, ..., c_in[degree] = cN
      - blk_len: bytes in the block (<= BS_LANES)
      - x_val: same x value for all lanes
*/
static void eval_poly_block(uint8_t *y_out,
                            const uint8_t *c_in[],  // c0..cN
                            size_t degree,          // N (<= 6)
                            size_t blk_len,
                            uint8_t x_val)
{
    uint32_t X[8], Y[8], T[8], Ck[8];

    // X = x_val for all lanes
    bitslice_setall(X, x_val);

    // Y = c_N
    bitslice(Y, c_in[degree], blk_len);

    // Horner: Y = (...((c_N * X + c_{N-1}) * X + ...) * X + c_0)
    for (size_t k = degree; k-- > 0; ) {
        gf256_mul(T, Y, X);       // T = Y * X
        bitslice(Ck, c_in[k], blk_len); // Ck = c_k
        for (int i = 0; i < 8; ++i) { Y[i] = T[i]; }
        gf256_add(Y, Ck);         // Y ^= Ck
    }

    unbitslice(y_out, Y, blk_len);
}


/* Generic split:
   - f(x) = c0 + c1*x + ... + cN*x^N  (N <= 6)
   - c0: secret buffer (len bytes)
   - coeffs: array of N pointers to buffers (c1..cN), each len bytes
   - x_vals: array of x's (non-zero, distinct from each other)
   - shares: array of x_count pointers to output buffers (each len bytes)
*/
bool sss_split_polyN(const uint8_t *c0,
                     const uint8_t *coeffs[], size_t degree,  // N
                     size_t len,
                     const uint8_t *x_vals, size_t x_count,
                     uint8_t *shares[])
{
    if (degree > POLY_DEGREE_MAX) { return false; }
    if (x_count == 0) { return false; }
    for (size_t j = 0; j < x_count; ++j) {
        if (x_vals[j] == 0) { return false; }           // f(0) is the secret itself (audit IND-M10)
    }

    size_t off = 0;
    const uint8_t *c_in_local[POLY_DEGREE_MAX + 1]; // c0..cN

    // Build the coefficient vector expected by eval_poly_block
    c_in_local[0] = c0;
    for (size_t k = 1; k <= degree; ++k) {
        c_in_local[k] = coeffs[k - 1];
    }

    while (off < len) {
        size_t blk = len - off;
        if (blk > BS_LANES) { blk = BS_LANES; }

        for (size_t j = 0; j < x_count; ++j) {
            uint8_t x = x_vals[j];
            eval_poly_block(shares[j] + off,
                            (const uint8_t **)&c_in_local,
                            degree,
                            blk,
                            x);
        }

        off += blk;
    }
    return true;
}


/* Split (k-of-m) with polynomial degree N=k-1 <= 6
   - secret = c0
   - coeffs[0..k-2] = c1..cN (Non-zero random, len bytes each)
   - shares[0..m-1]: Pointers to output buffers (each len bytes)
*/
bool sss_split_kofm(const uint8_t *secret,
                    const uint8_t *coeffs[], size_t k,  // k >= 1
                    size_t len,
                    size_t m,
                    uint8_t *shares[])
{
    if (k == 0 || k > m) { return false; }     // k > m could never be merged (audit IND-H8)
    size_t degree = (k > 0) ? (k - 1) : 0;

    if (degree > POLY_DEGREE_MAX) { return false; }
    if (m == 0) { return false; }
    if (m > 255) { return false; } // x are uint8

    uint8_t x_vals[255];
    for (size_t j = 0; j < m; ++j) {
        x_vals[j] = (uint8_t)(j + 1); // x = 1..m (does not include 0)
    }

    return sss_split_polyN(secret, coeffs, degree, len,
                                x_vals, m, shares);
}


// One UP / DOWN on the Shamir split size: K (2..cK_MAX) or N (3..cN_MAX), and
// never K over N: raising K raises N with it, lowering N lowers K (audit IND-H8:
// K over N gave shares that could never be merged)
static void sss_kn_step(int *k, int *n, bool on_n, bool up) {
    if (!on_n) {
        if (up && *k < cK_MAX) { (*k)++; }
        else if (!up && *k > 2) { (*k)--; }
        if (*n < *k) { *n = *k; }
    } else {
        if (up && *n < cN_MAX) { (*n)++; }
        else if (!up && *n > 3) { (*n)--; }
        if (*k > *n) { *k = *n; }
    }
}


/* ===== Entropy extraction: LSB ADC + timer jitter ===== */

static void tmr1_init(void)
{
    T1CONbits.ON    = 0;        // Turn off Timer1 while configuring
    T1CONbits.TCS   = 0;        // 0 = Internal clock (PBCLK)
    T1CONbits.TGATE = 0;        // Gate disabled
    T1CONbits.TCKPS = 0;        // Prescaler
    T1CONbits.SIDL  = 0;        // Do not stop in Idle
    PMD4bits.T1MD   = 0;
    PR1             = 0xFFFF;
    T1CONbits.ON    = 1;        // Start Timer1
}


/* ===== Entropy extraction: LSB ADC + timer jitter ===== */
void dice_xy_pointer_line_adjust(void){
    if ((seed_pointer==cSEED_timer) ||  (main_pointer ==cMAIN_SSS)){
         if (dice_x_pointer > cEND_OF_LINE-54){
            dice_x_pointer = 0;
            dice_y_pointer = dice_y_pointer +10;
        } else {
            dice_x_pointer = dice_x_pointer+6*4;
        }
    } else{
        if (dice_x_pointer > cEND_OF_LINE){
            dice_x_pointer = 0;
            dice_y_pointer = dice_y_pointer +10;
        } else {
            dice_x_pointer = dice_x_pointer+7;
        }
    }
}

static bool entropy_check_ok(const char *dice_string, uint32_t len);
static void entropy_discard(void);

bool check_dice_count_end(void){
    int target_bits = (size_pointer == cSIZE_12) ? 128 : 256;
    if (bit_count_dice >= target_bits){
        if (main_pointer != cMAIN_SSS){
            black_screen();
            if (main_pointer == cMAIN_create) {
                if (seed_pointer == cSEED_triple) {
                    estado = PROCESS_TRIPLE;
                } else if (!entropy_check_ok(NULL, 0)) {
                    entropy_discard();          // REDO: the size menu, nothing kept
                } else {
                    black_screen();
                    print_checksum_screen();
                    estado = SHOW_CHECKSUM_DETAILS;
                }
            } else {
                redraw_show_seed_with_offset();
            }
        }
        return true;
    } else {
        return false;
    }
}

// ============================================================================
// Shared Entropy Rendering Helper
// ============================================================================
void refresh_entropy_screen(void) {
    if (check_dice_count_end()) { return; }
    draw_shared_entropy_building();
    update_dice_bit_count_display(bit_count_dice);
}


// ============================================================================
// State Machine Transition Helpers
// ============================================================================

// Helper to transition to the SEL_SD_BLOCK screen
void transition_to_sd_block(int sd_ptr) {
    black_screen();
    sel_sd_block_screen_generic(sd_ptr);
    estado = SEL_SD_BLOCK;
}
// Helper to transition to the MAIN screen
// Edits the BIP39 passphrase on a copy, so CANCEL leaves the current one
// untouched. Not inlined: the copy lives on the stack only during the call.
static __attribute__((noinline)) bool edit_bip39_passphrase(void) {
    char title[25] = "BIP39 PASSPHRASE:";
    char draft[sizeof(bip84_passphrase)];
    (void)memcpy(draft, bip84_passphrase, sizeof(draft));
    bool saved = full_text_editor(title, sizeof(title), draft, sizeof(draft), PASSPHRASE_MODE);
    if (saved) { (void)memcpy(bip84_passphrase, draft, sizeof(draft)); }
    memzero(draft, sizeof(draft));
    return saved;
}

// Every secret of the session: the seed and what derives from it
// (session_wipe(), with the share buffers of main() registered there), the
// keys and the passphrase. Run whenever the main menu is reached.
static uint8_t **wipe_shares, **wipe_shares_input, *wipe_sss_result;
static char *wipe_word, *wipe_result;       // The last word typed and its preview: main() too
static void session_wipe(uint8_t **shares, uint8_t **shares_input, uint8_t *sss_result, size_t len);
static void stack_wipe(void);
static void stack_paint(void);

// The multisig keys and wallet of the seed and passphrase on screen: wiped when
// the passphrase changes, since they belong to the old one (audit IND-H11)
static void ms_keys_wipe(void) {
    memzero(&ms_wallet, sizeof(ms_wallet));
    ms_wallet_loaded = false;
    ms_account_cached = false;
    memzero(&ms_coin_node, sizeof(ms_coin_node));
    memzero(&ms_account_node, sizeof(ms_account_node));
    memzero(&ms_receive_node_cache, sizeof(ms_receive_node_cache));
    memzero(&ms_change_node_cache, sizeof(ms_change_node_cache));
    memzero(ms_wallet_seed_tag, sizeof(ms_wallet_seed_tag));
}

// Every key of the wallet loaded and what names it, but not the session
// settings (mode, script, network, account): wiped on the way to the main menu
// and when a BIP85 child replaces its parent on screen, since the parent cannot
// be gone back to (audit IND-H11)
static void wallet_keys_wipe(void) {
    memzero(&wallet_root, sizeof(wallet_root));
    memzero(wallet_root_tag, sizeof(wallet_root_tag));
    wallet_root_ok = false;
    ms_keys_wipe();
    bip84_account_cached = false;
    memzero(&bip84_coin_node, sizeof(bip84_coin_node));
    memzero(&bip84_account_node, sizeof(bip84_account_node));
    memzero(&bip84_receive_node_cache, sizeof(bip84_receive_node_cache));
    memzero(&bip84_change_node_cache, sizeof(bip84_change_node_cache));
    memzero(shown_addr, sizeof(shown_addr));
    shown_addr_valid = false;
    memzero(vault_key, sizeof(vault_key));
    // Public, but they name the wallet: every address and its balance, and a
    // check for a guessed seed (audit A3)
    memzero(bip84_cached_xpub, sizeof(bip84_cached_xpub));
    memzero(bip84_cached_zpub, sizeof(bip84_cached_zpub));
    bip84_master_fingerprint = 0;
    memzero(bip84_seed_tag, sizeof(bip84_seed_tag));
}

static void secrets_wipe(void) {
    if (wipe_shares != NULL) {
        session_wipe(wipe_shares, wipe_shares_input, wipe_sss_result, 32);
        memzero(wipe_word, 32);
        memzero(wipe_result, 32);
    }
    memzero(word_ring, sizeof(word_ring));
    warned_seedqr = false;
    warned_sd = false;
    warned_nsec = false;
    memzero(transcript_tag, sizeof(transcript_tag));
    memzero(share_loaded_tag, sizeof(share_loaded_tag));
    share_loaded_id = 0;
    memzero(bip84_passphrase, sizeof(bip84_passphrase)); // The seed is unloaded
    wallet_keys_wipe();
    // The session settings go back to their defaults with the seed
    bip84_multisig_mode = false;
    bip84_script = SCRIPT_NATIVE;
    bip84_testnet = false;
    bip84_account_index = 0;
}

void transition_to_main(void) {
    black_screen();
    stack_wipe();                           // What the flow left in its dead frames (audit A2)
    secrets_wipe();                         // The fountain buffer too: an encrypted seed text
    kef_sd_mode = false;
    if (xor_from_create) {                  // MIX ENTROPY is a CREATE function
        xor_from_create = false;
        main_pointer = cMAIN_create;
    }
    if (main_pointer == cMAIN_SSS || main_pointer == cMAIN_XOR ||
        main_pointer == cMAIN_OBFUS || main_pointer == cMAIN_MNEM2CARD) {
        print_generic_menu(menu_opsec, cOPSEC_n_opt, opsec_pointer);    // Back to OPSEC
        estado = OPSEC_MENU;
        return;
    }
    main_screen(main_sel);
    estado = MAIN;
}

// Helper to transition to the SEL_INPUT screen
// XOR and Shamir merge take several seeds, each one from its own source
static bool multi_input_mode(void) {
    return main_pointer == cMAIN_XOR || (main_pointer == cMAIN_SSS && sss_pointer == cMERGE);
}

// Inputs already stored, and inputs needed
static int multi_input_count(void) {
    return (main_pointer == cMAIN_XOR) ? xor_merge_words_available : shares_loaded;
}

static int multi_input_total(void) {
    return (main_pointer == cMAIN_XOR) ? xor_pointer + 2 : SSS_K;
}

// Source menu. For XOR and Shamir merge the title says which input is next
// ("SEED 2 OF 3 FROM") and the inputs already loaded are listed with their source.
static void print_input_menu(int sel_ptr) {
    char text[28];

    if (!multi_input_mode()) {
        print_generic_menu(menu_input, cSELINPUT_n_opt, sel_ptr);
        return;
    }
    int n = multi_input_count();
    (void)fmt(text, "%s%u OF %u FROM", (main_pointer == cMAIN_XOR) ? "SEED " : "SHARE ", (uint32_t)(n + 1), (uint32_t)multi_input_total());
    print_titled_menu(text, menu_input, cSELINPUT_n_opt, sel_ptr);
    for (int i = 0; i < n && i < 6; i++) {
        fast_itoa((uint32_t)i + 1, text);
        (void)strcat(text, " ");
        (void)strcat(text, menu_input[multi_sources[i]]);
        text_at(5, 48 + i * 9, text, ST7735_GREEN);
    }
}

void transition_to_input(int sel_ptr) {
    black_screen();
    print_input_menu(sel_ptr);
    estado = SEL_INPUT;
}

#define MULTI_MORE          0   // Stored; the next input is needed
#define MULTI_DONE          1   // Last input: the result is in data_array_256b
#define MULTI_WRONG_SIZE    2   // Not the size of the first input
#define MULTI_SHAMIR_ERROR  3

// Stores the seed just loaded (data_array_256b, size_pointer) as the next XOR
// input or Shamir share, read from 'source'. After the last one the result is
// computed into data_array_256b. The same step for keyboard, SD and QR.
// XOR of the seeds, byte by byte: the last input (in data) with the ones kept
// before it; the inputs not used are all zero (host bench in test/opsec/)
static void xor_combine(BYTE *data, const BYTE *a, const BYTE *b, const BYTE *c, int len) {
    for (int i = 0; i < len; i++) { data[i] ^= a[i] ^ b[i] ^ c[i]; }
}

// An XOR of the same seed twice gives zero, the public seed abandon ... about
// (AI audit 2026-12-20, F-011): said in yellow, not refused, since an XOR is
// also a way to see whether two seeds are the same
static void xor_zero_warning(int len) {
    for (int i = 0; i < len; i++) {
        if (data_array_256b[i] != 0u) { return; }
    }
    black_screen();
    draw_title(xor_from_create ? "MIX ENTROPY - XOR" : "SEED WORD XOR", ST7735_LIGHTGREY);
    text_lines(5, 24, 10, "THE RESULT IS ALL ZERO:\nTHE INPUTS CANCEL OUT,\nAS THE SAME SEED TWICE", ST7735_YELLOW);
    text_lines(5, 60, 10, "ITS WORDS ARE PUBLIC:\nNEVER USE THEM FOR FUNDS", ST7735_YELLOW);
    grid_labels(NULL, NULL, "SEE", NULL, NULL, NULL);
    while (wait_any_key() != OK_BT) { }
}

// RANDOM WORD PICK first says how the words are chosen (F-011): a seed whose
// words a person chose can be guessed. OK goes on, BACK returns to the sizes.
static bool word_pick_intro(void) {
    black_screen();
    draw_title("RANDOM WORD PICK", ST7735_LIGHTGREY);
    text_lines(5, 22, 10, "DRAW EACH WORD AT RANDOM\nFROM A BAG OF 2048 TILES\nOR WITH DICE AND A LIST", ST7735_WHITE);
    text_lines(5, 60, 10, "NEVER PICK THEM YOURSELF:\nA CHOSEN SEED CAN BE\nGUESSED AND STOLEN", ST7735_YELLOW);
    grid_confirm("GO");
    int key;
    do {
        key = wait_any_key();
    } while (key != OK_BT && key != BACK_BT);
    return key == OK_BT;
}

static int multi_input_store(int source, uint8_t **shares_input, uint8_t *share_indices,
                             uint8_t *sss_result, size_t len) {
    int n = multi_input_count();
    if (n > 0 && size_pointer != multi_input_size) { return MULTI_WRONG_SIZE; }
    if (n == 0) { multi_input_size = size_pointer; }
    if (n < (int)sizeof(multi_sources)) { multi_sources[n] = (uint8_t)source; }

    if (main_pointer == cMAIN_XOR) {
        if (xor_merge_words_available <= xor_pointer) {
            BYTE *slot = (xor_merge_words_available == 0) ? xor_merge_word1 :
                         (xor_merge_words_available == 1) ? xor_merge_word2 : xor_merge_word3;
            (void)memcpy(slot, data_array_256b, 32);
            xor_merge_words_available++;
            return MULTI_MORE;
        }
        xor_combine(data_array_256b, xor_merge_word1, xor_merge_word2, xor_merge_word3, 16 + size_pointer * 16);
        xor_zero_warning(16 + size_pointer * 16);
        return MULTI_DONE;
    }

    (void)memcpy(shares_input[shares_loaded], data_array_256b, 32);
    share_indices[shares_loaded] = selected_share_id;
    shares_loaded++;
    if (shares_loaded < SSS_K) {
        if (selected_share_id < cN_MAX) { selected_share_id++; }    // Suggest the next ID
        return MULTI_MORE;
    }
    if (!shamir_interpolate(sss_result, 0, share_indices, shares_input, (uint8_t)SSS_K, len)) { return MULTI_SHAMIR_ERROR; }
    (void)memcpy(data_array_256b, sss_result, 32);
    return MULTI_DONE;
}

// Forgets and wipes every stored input (start, cancel, or after the result)
static void multi_input_wipe(uint8_t **shares_input, uint8_t *sss_result, size_t len) {
    memzero(xor_merge_word1, sizeof(xor_merge_word1));
    memzero(xor_merge_word2, sizeof(xor_merge_word2));
    memzero(xor_merge_word3, sizeof(xor_merge_word3));
    xor_merge_words_available = 0;
    for (int i = 0; i < cN_MAX; i++) { memzero(shares_input[i], len); }
    memzero(sss_result, len);
    shares_loaded = 0;
}

// TRIPLE MNEMONIC: keeps the first 128 bits, fixes the checksum of the first
// 12 words, then counts up the bits 132..255 until the second half (bits
// 132..259) is a valid 12 word seed too, and writes the checksum of the 24
// words. No screen, so the host bench runs it (test/opsec/).
static void triple_search(BYTE data_array_256b[36]) {
    // 1. Fixing Word 12 (first 128 bits checksum)
    BYTE hash12_first[SHA256_BLOCK_SIZE];
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data_array_256b, 16);
    sha256_final(&ctx, hash12_first);

    for (int b = 0; b < 4; b++) {
        int bit = (hash12_first[0] >> (7 - b)) & 1;
        set_bit(data_array_256b, 128 + b, bit);
    }

    // 2. Bruteforcing the second half entropy (hashes of the seed, wiped after: F-012)
    BYTE hash24[SHA256_BLOCK_SIZE];
    BYTE second_half_entropy[16];
    BYTE hash12_second[SHA256_BLOCK_SIZE];
    while (1) {
        SYS_Tasks(); // Keep watchdog/system happy
        
        // Hash full 256 bits for Word 24
        sha256_init(&ctx);
        sha256_update(&ctx, data_array_256b, 32);
        sha256_final(&ctx, hash24);

        for (int b = 0; b < 8; b++) {
            int bit = (hash24[0] >> (7 - b)) & 1;
            set_bit(data_array_256b, 256 + b, bit);
        }

        // Hash the 128 bits of the second seed
        (void)memset(second_half_entropy, 0, sizeof(second_half_entropy));
        for (int b = 0; b < 128; b++) {
            int bit = read_entropy_bit(data_array_256b, 132 + b);
            if (bit) { second_half_entropy[b / 8] |= (1 << (7 - (b % 8))); }
        }
        
        sha256_init(&ctx);
        sha256_update(&ctx, second_half_entropy, 16);
        sha256_final(&ctx, hash12_second);

        // Check if both hashes match
        bool match = true;
        for (int b = 0; b < 4; b++) {
            int bit_array = read_entropy_bit(data_array_256b, 260 + b);
            int bit_hash = (hash12_second[0] >> (7 - b)) & 1;
            if (bit_array != bit_hash) {
                match = false;
                break;
            }
        }

        if (match) { break; }

        // Increment the 256-bit entropy starting backwards
        int pos = 255;
        while (pos >= 132) {
            if (read_entropy_bit(data_array_256b, pos) == 0) {
                set_bit(data_array_256b, pos, 1);
                break;
            } else {
                set_bit(data_array_256b, pos, 0);
                pos--;
            }
        }
    }
    memzero(hash12_first, sizeof(hash12_first));
    memzero(hash24, sizeof(hash24));
    memzero(second_half_entropy, sizeof(second_half_entropy));
    memzero(hash12_second, sizeof(hash12_second));
    memzero(&ctx, sizeof(ctx));
}

// Helper to transition to the SEL_SIZE screen
void transition_to_size(void) {
    black_screen();
    print_generic_menu(menu_size, cSIZE_n_opt, size_pointer);
    estado = SEL_SIZE;
}

// --- Coins and raw dice: one key enters one coin or roll. BACK is a die face on the
// dice screen, so there a short press is the die and holding it deletes rolls. A
// roll gives 1 or 2 bits: one history bit per roll says which, so whole rolls go. ---
#define DICE_HOLD_MS        800u    // Held this long, BACK deletes instead of entering
#define DICE_DELETE_NEXT_MS 300u    // Then one more roll each time this passes
static uint8_t dice_two_bits[32];   // Bit n: roll n gave 2 bits. A roll gives at least 1 bit.
static uint16_t dice_rolls;

static void dice_history_clear(void) {
    memzero(dice_two_bits, sizeof(dice_two_bits));
    dice_rolls = 0;
}

// One coin or roll. The last one leaves the screen, for the checksum.
static void entropy_key(const char *bits, size_t len) {
    bool dice = (seed_pointer == cSEED_dice);
    if (dice) {
        if (len == 2) { dice_two_bits[dice_rolls >> 3] |= (uint8_t)(1u << (dice_rolls & 7u)); }
        dice_rolls++;
    }
    append_entropy_bits(bits, len);
    refresh_entropy_screen();
    if (estado != ROLL_DICE1) {
        dice_history_clear();
    } else if (dice) {
        if (dice_rolls == 1) { draw_dice_back_hint(true); }
    } else if (bit_count_dice == 1) {
        grid_del_back_label(true);
    }
}

static void dice_delete_roll(void) {
    dice_rolls--;
    uint8_t mask = (uint8_t)(1u << (dice_rolls & 7u));
    int bits = (dice_two_bits[dice_rolls >> 3] & mask) ? 2 : 1;
    dice_two_bits[dice_rolls >> 3] &= (uint8_t)~mask;
    while (bits-- > 0) {
        bit_count_dice--;
        set_bit(data_array_256b, bit_count_dice, 0);
    }
    last_input_len = 0;
    refresh_entropy_screen();
    if (dice_rolls == 0) { draw_dice_back_hint(false); }
}

// BACK on the dice screen, from the press to the release. Released early it is the
// die that shows one. Held, it deletes rolls and stops at none, even if still held,
// so only a new hold on the empty screen goes back to the size.
static void dice_back_key(void) {
    uint32_t start = _CP0_GET_COUNT();
    uint32_t wait = DICE_HOLD_MS;
    bool held = false, leave = (dice_rolls == 0);

    while (BT1 == 0) {
        SYS_Tasks();
        if ((uint32_t)(_CP0_GET_COUNT() - start) < wait * (CPU_CLOCK_FREQUENCY / 2000u)) { continue; }
        start = _CP0_GET_COUNT();
        wait = DICE_DELETE_NEXT_MS;
        held = true;
        if (leave) {
            dice_history_clear();
            transition_to_size();
            break;
        }
        if (dice_rolls > 0) { dice_delete_roll(); }
    }
    wait_back_released();
    delay_ms(30);
    if (!held) { entropy_key("01", 2); }
}

// --- Entropy check of CREATE: coins, dice and cards entered by hand that a
// fair source would give less than once in a thousand sessions (integer
// tests at p = 0.001). Nothing is stored for it: the counts come from the
// entropy bits, the dice history, the card history or the dice string. It
// warns and lets the user choose; it never refuses. ---

// The warning, shown only when a test fails. True: use the entropy anyway.
static bool entropy_warning(const char *why, const char *l1, const char *l2) {
    int bt;
    black_screen();
    draw_title("ENTROPY CHECK", ST7735_LIGHTGREY);
    text_at(5, 20, why, ST7735_YELLOW);
    text_at(5, 36, l1, ST7735_WHITE);
    text_at(5, 46, l2, ST7735_WHITE);
    text_lines(5, 62, 10, "UNLIKELY BY CHANCE:\nREDO, OR USE IT ANYWAY", ST7735_WHITE);
    grid_labels("REDO", NULL, "USE", NULL, NULL, NULL);
    while ((bt = wait_any_key()) != OK_BT && bt != BACK_BT) { }
    while (BT1 == 0 || BT_OK == 0) { SYS_Tasks(); }
    return bt == OK_BT;
}

// Bits pos..pos+len-1 of the entropy as a number
static int entropy_value(int pos, int len) {
    int v = 0;
    while (len-- > 0) { v = (v << 1) | read_entropy_bit(data_array_256b, pos++); }
    return v;
}

// Chi-square of n draws over k equally likely outcomes, k sum(c^2) / n - n,
// above limit100 / 100 (coins: k 2, dice: 6, suits: 4)
static bool chi_square_over(const uint16_t *c, int k, uint32_t n, int32_t limit100) {
    uint32_t s = 0;
    for (int i = 0; i < k; i++) { s += (uint32_t)c[i] * c[i]; }
    return 100 * ((int32_t)(k * s) - (int32_t)(n * n)) > limit100 * (int32_t)n;
}

// "1:14 2:4 3:9 ": one label character per count
static void count_line(char *s, const char *labels, const uint16_t *c) {
    s[0] = '\0';
    for (; *labels; labels++, c++) {
        size_t n = strlen(s);
        s[n] = *labels;
        s[n + 1] = ':';
        s[n + 2] = '\0';
        strcat_num(s, *c);
        (void)strcat(s, " ");
    }
}

// dice_string: the faces of STRING HASH ('1'..'6'), else the entropy entered
// on the coins, raw dice or cards screen. Limits for p = 0.001.
static bool entropy_check_ok(const char *dice_string, uint32_t len) {
    char l1[28], l2[28];
    const char *why = NULL;
    uint16_t c[52], suit[4] = {0, 0, 0, 0};    // Per face, side or card
    uint32_t n = 0;
    (void)memset(c, 0, sizeof(c));

    if (dice_string != NULL || seed_pointer == cSEED_dice) {
        // Raw dice: a roll gave 1 bit ("0" 4, "1" 5) or 2 ("00" 6, "01" 1, "10" 2, "11" 3)
        static const uint8_t face[6] = {3, 4, 5, 0, 1, 2};
        int pos = 0;
        if (dice_string != NULL) {
            for (n = 0; n < len; n++) { c[dice_string[n] - '1']++; }
        } else {
            for (n = 0; n < dice_rolls; n++) {
                int two = (dice_two_bits[n >> 3] >> (n & 7u)) & 1;
                c[face[2 * two + entropy_value(pos, 1 + two)]]++;
                pos += 1 + two;
            }
        }
        if (chi_square_over(c, 6, n, 2052)) {
            why = "DICE DO NOT LOOK FAIR";
            count_line(l1, "123", c);
            count_line(l2, "456", &c[3]);
        }
    } else if (seed_pointer == cSEED_coin) {
        // Also the runs test (Wald-Wolfowitz): too regular, or too streaky
        uint32_t runs = 0;
        int prev = -1;
        for (n = 0; n < (uint32_t)bit_count_dice; n++) {
            int b = entropy_value((int)n, 1);        // 0 head, 1 tail
            c[b]++;
            runs += (b != prev);
            prev = b;
        }
        int32_t r = 2 * (int32_t)runs - (int32_t)n - 1;
        if (chi_square_over(c, 2, n, 1083) || 100 * r * r > 1083 * ((int32_t)n - 1)) {
            why = "COINS DO NOT LOOK FAIR";
            count_line(l1, "HT", c);
            (void)fmt(l2, "RUNS %u, EXPECTED %u", (uint32_t)runs, (uint32_t)((n + 1) / 2));
        }
    } else if (seed_pointer == cSEED_cards) {
        // A card too often (limit for that many cards), or the suits off balance
        int top = 0;
        n = (uint32_t)card_history_count;
        for (uint32_t i = 0; i < n; i++) {
            int bits = card_history_bit_len[i];     // 5 bits: cards 0..31, 4: 32..47, 2: 48..51
            int card = entropy_value(card_history_start_bits[i], bits) + ((bits == 5) ? 0 : (bits == 4) ? 32 : 48);
            c[card]++;
            suit[card / 13]++;
            if (c[card] > c[top]) { top = card; }
        }
        if (c[top] >= 6 + (n >= 30) + (n >= 44) + (n >= 60) || chi_square_over(suit, 4, n, 1627)) {
            why = "CARDS NOT SHUFFLED WELL";
            (void)strcpy(l1, "MOST SEEN ??, ");
            l1[10] = card_rank_chars[top % 13];
            l1[11] = card_suit_chars[top / 13];
            strcat_num(l1, c[top]);
            (void)strcat(l1, " TIMES");
            count_line(l2, "CDHS", suit);
        }
    }
    return why == NULL || entropy_warning(why, l1, l2);
}

// REDO: the entropy, the histories and the dice string go; back to the size menu
static void entropy_discard(void) {
    reset_card_entropy_mode();
    memzero(data_array_256b, sizeof(data_array_256b));
    memzero(dice_string_buf, sizeof(dice_string_buf));
    dice_history_clear();
    transition_to_size();
}


// Entries of the CREATE menu: STOPWATCH is the last one and is left out
// unless SETTINGS turned it on
static int create_menu_count(void) {
    return stopwatch_enabled ? cSEED_n_opt : cSEED_n_opt - 1;
}

// Entry id (cSEED_*) at a position of the CREATE menu, and back: MIX ENTROPY
// is always the last position, STOPWATCH the one before it when shown
static int create_id(int pos) {
    return (pos == create_menu_count() - 1) ? cSEED_mix : pos;
}

static int create_pos(int id) {
    return (id == cSEED_mix) ? create_menu_count() - 1 : id;
}

static void draw_create_menu(void) {
    const char *options[cSEED_n_opt];
    if (seed_pointer == cSEED_timer && !stopwatch_enabled) { seed_pointer = cSEED_coin; }
    for (int i = 0; i < create_menu_count(); i++) { options[i] = menu_create[create_id(i)]; }
    print_titled_menu(menu_main[cMAIN_create], options, create_menu_count(), create_pos(seed_pointer));
    // STOPWATCH: its help is a warning, so yellow
    draw_help(help_create[seed_pointer], (seed_pointer == cSEED_timer) ? ST7735_YELLOW : ST7735_CYAN);
}

// The XOR menu: SEED WORD XOR in OPSEC, or MIX ENTROPY in CREATE
static void print_xor_menu(void) {
    if (xor_from_create) { print_titled_menu("MIX ENTROPY - XOR", menu_mix, cXOR_n_opt, xor_pointer); }
    else { print_generic_menu(menu_xor, cXOR_n_opt, xor_pointer); }
}

// Helper to transition to the CREATE_SEED screen
void transition_to_create_seed(void) {
    black_screen();
    draw_create_menu();
    estado = CREATE_SEED;
}

// Helper to transition to the SEL_OBFUS screen
void transition_to_obfus(void) {
    black_screen();
    print_generic_menu(menu_obfus, cOBFUS_n_opt, obfuscation_pointer);
    estado = SEL_OBFUS;
}

bool is_share_id_already_loaded(uint8_t id, uint8_t *indices) {
    for (int i = 0; i < shares_loaded; i++) {
        if (indices[i] == id) {
            return true;
        }
    }
    return false;
}


void apply_1word_xor(int word_idx, int size) {
    BYTE xor_mask[36] = {0};
    int total_words = (size == cSIZE_12) ? 12 : 24;

    // Repeat the 11-bit word index across the mask buffer
    for (int i = 1; i <= total_words + 1; i++) {
        write_11bit_value(xor_mask, i, word_idx);
    }

    // Apply bitwise XOR to the main entropy array
    int total_bytes = 16 + size * 16;
    for (int i = 0; i < total_bytes; i++) {
        data_array_256b[i] ^= xor_mask[i];
    }
}
// You can tweak this value. 
// BEAM_WIDTH 12 uses ~4.5 KB of RAM. 
// BEAM_WIDTH 8 uses ~3.0 KB of RAM.
#define BEAM_WIDTH 8

// Highly compact state structure to fit inside PIC RAM limits
typedef struct {
    uint16_t bit_offset;
    uint16_t score;
    uint8_t  usage[52];
    uint8_t  seq[130];
    uint8_t  seq_len;
    uint8_t  max_usage;
} BeamState;

// Define the two state buffers globally or statically to avoid Stack Overflow
static BeamState current_beams[BEAM_WIDTH];
static BeamState next_beams[BEAM_WIDTH];
// --- HELPER: READ BITS FROM ARRAY ---

unsigned int read_bits(uint8_t *array, int offset, int len) {
    unsigned int result = 0;
    for (int i = 0; i < len; i++) {
        int bit_idx = offset + i;
        int byte_idx = bit_idx / 8;
        int bit_in_byte = 7 - (bit_idx % 8); // MSB first
        int bit = (array[byte_idx] >> bit_in_byte) & 1;
        result = (result << 1) | bit;
    }
    return result;
}

// --- HELPER: GET CARD VALUE ---
static int get_card(int offset, int len) {
    if (len == 5) { return read_bits(data_array_256b, offset, 5); }
    if (len == 4) { return 32 + read_bits(data_array_256b, offset, 4); }
    return 48 + read_bits(data_array_256b, offset, 2);
}

// --- MAIN FUNCTION: BEAM SEARCH ENCODING ---
void calculate_card_encoding(void) {
    int total_bits = (size_pointer == cSIZE_12) ? 128 : 256;
    
    // Initialize the root state
    (void)memset(&current_beams[0], 0, sizeof(BeamState));
    int num_current_beams = 1;
    
    bool all_paths_done = false;

    while (!all_paths_done) {
        all_paths_done = true;
        int max_inserted = 0; // Tracks how many candidates we have in next_beams
        
        for (int i = 0; i < num_current_beams; i++) {
            BeamState *curr = &current_beams[i];
            
            // If this specific path has already reached the target, 
            // just pass it forward to the next generation without expanding.
            if (curr->bit_offset >= total_bits) {
                // Top-N Insertion logic for finished paths
                if (max_inserted < BEAM_WIDTH || curr->score < next_beams[BEAM_WIDTH - 1].score) {
                    int pos = (max_inserted < BEAM_WIDTH) ? max_inserted++ : (BEAM_WIDTH - 1);
                    while (pos > 0 && curr->score < next_beams[pos - 1].score) {
                        next_beams[pos] = next_beams[pos - 1];
                        pos--;
                    }
                    next_beams[pos] = *curr;
                }
                continue;
            }
            
            // If at least one path is still growing, we are not done
            all_paths_done = false; 
            int rem = total_bits - curr->bit_offset;
            int lengths[] = {5, 4, 2};
            
            // Branch out this path into 3 new possible futures
            for (int j = 0; j < 3; j++) {
                int len = lengths[j];
                
                if (rem >= len && (rem - len != 1) && (rem - len != 3)) {
                    // Create a candidate state based on the current path
                    BeamState cand = *curr;
                    
                    int card = get_card(cand.bit_offset, len);
                    cand.usage[card]++;
                    
                    if (cand.usage[card] > cand.max_usage) {
                        cand.max_usage = cand.usage[card];
                    }
                    
                    cand.seq[cand.seq_len++] = card;
                    cand.bit_offset += len;
                    
                    // Unified Heuristic Score:
                    // Primary metric: Deck usage (shifted by 8 to make it dominant)
                    // Secondary metric: Sequence length (rewards paths that use 5-bit jumps)
                    cand.score = ((uint16_t)cand.max_usage << 8) + cand.seq_len;
                    
                    // TOP-N INSERTION: Keep only the absolute best BEAM_WIDTH paths
                    if (max_inserted < BEAM_WIDTH || cand.score < next_beams[BEAM_WIDTH - 1].score) {
                        int pos = (max_inserted < BEAM_WIDTH) ? max_inserted++ : (BEAM_WIDTH - 1);
                        
                        // Shift worse candidates down
                        while (pos > 0 && cand.score < next_beams[pos - 1].score) {
                            next_beams[pos] = next_beams[pos - 1];
                            pos--;
                        }
                        // Insert new candidate in its sorted position
                        next_beams[pos] = cand;
                    }
                }
            }
        }
        
        if (all_paths_done) { break; }
        
        // Prepare current_beams for the next depth level
        num_current_beams = max_inserted;
        for (int i = 0; i < num_current_beams; i++) {
            current_beams[i] = next_beams[i];
        }
    }
    
    // The very best path will naturally sit at index 0
    BeamState *best_path = &current_beams[0];
    
    // Copy the winning path back to the global device variables
    card_sequence_len = best_path->seq_len;
    for (int i = 0; i < card_sequence_len; i++) {
        card_sequence[i] = best_path->seq[i];
    }
    
    card_decks_needed = best_path->max_usage;
    card_view_page = 0;
    // Every beam is a card sequence, the best ones the whole seed (audit A1)
    memzero(current_beams, sizeof(current_beams));
    memzero(next_beams, sizeof(next_beams));
}

// ============================================================================

// Reads the CSD register (CMD9) to determine exact SD card capacity
// Returns total number of sectors (512 bytes each), or 0 if error occurs
uint32_t sd_get_sector_count(void) {
    uint8_t csd[16];
    
    SD_CS = 0;
    sd_send_cmd(9, 0); // CMD9: SEND_CSD
    
    if (sd_get_r1() != 0x00) {
        SD_CS = 1; 
        spi_send(0xFF);
        return 0;
    }
    
    // Wait for the data start token 0xFE
    uint32_t wait = 100000;
    uint8_t token;
    do {
        token = spi_recv();
        if (token == 0xFE) { break; }
    } while (--wait);

    if (token != 0xFE) { 
        SD_CS = 1; 
        spi_send(0xFF); 
        return 0; 
    }

    // The 16 bytes of the CSD register and the two of its CRC
    uint16_t crc = 0;
    for (int i = 0; i < 18; i++) {
        uint8_t b = spi_recv();
        crc = sd_crc16(crc, b);
        if (i < 16) { csd[i] = b; }
    }

    SD_CS = 1; 
    spi_send(0xFF);
    if (crc != 0 && sd_crc_on) { return 0; }        // sd_card_sectors() tries again

    uint32_t sectors = 0;
    uint8_t csd_ver = (csd[0] >> 6) & 0x03;

    if (csd_ver == 0x00) {
        // CSD Version 1.0 (Standard Capacity SD, e.g., 32MB cards)
        uint16_t c_size = ((csd[6] & 0x03) << 10) | (csd[7] << 2) | ((csd[8] >> 6) & 0x03);
        uint8_t c_size_mult = ((csd[9] & 0x03) << 1) | ((csd[10] >> 7) & 0x01);
        uint8_t read_bl_len = csd[5] & 0x0F;
        
        uint32_t mult = 1 << (c_size_mult + 2);
        uint32_t block_len = 1 << read_bl_len;
        
        sectors = (c_size + 1) * mult * (block_len / 512);
    } else if (csd_ver == 0x01) {
        // CSD Version 2.0 (High Capacity SDHC/SDXC)
        uint32_t c_size = ((uint32_t)(csd[7] & 0x3F) << 16) | ((uint32_t)csd[8] << 8) | csd[9];
        sectors = (c_size + 1) * 1024;
    }
    
    return sectors;
}


//QR animated scan

// Helper: Fast trigger command via UART
static inline void trigger_gm861_scanner(void) {
    const uint8_t trigger_cmd[] = {0x7E, 0x00, 0x08, 0x01, 0x00, 0x02, 0x01, 0xAB, 0xCD};
    for (int i = 0; i < sizeof(trigger_cmd); i++) {
        while (U2STAbits.UTXBF) {; }
        U2TXREG = trigger_cmd[i];
    }
}

// Helper: safe integer to string conversion
static void fast_itoa(uint32_t val, char* buf) {
    if (val == 0) {
        buf[0] = '0';
        buf[1] = '\0';
        return;
    }
    char temp[12];
    int i = 0;
    while (val > 0) {
        temp[i++] = (val % 10) + '0';
        val /= 10;
    }
    int j = 0;
    while (i > 0) {
        buf[j++] = temp[--i];
    }
    buf[j] = '\0';
}

// Appends the decimal of val to the string s (the same as fast_itoa() into a
// temporary and strcat(), once for the 79 lines built that way)
static void strcat_num(char *s, uint32_t val) {
    fast_itoa(val, s + strlen(s));
}


// Unsigned CBOR integer (major type 0, up to 32 bits) at *idx, within len bytes;
// false for another type or past the end (audit IND-H6: it read past the
// frame); through the CBOR reader of descriptor.c (flash audit A10 of 2026-12-06)
static bool read_cbor_uint(const uint8_t *buf, uint32_t len, uint32_t *idx, uint32_t *out) {
    uint8_t major;
    desc_cbor_t c = { buf + *idx, buf + len };
    if (*idx >= len || !desc_cbor_head(&c, &major, out) || major != 0) { return false; }
    *idx = (uint32_t)(c.p - buf);
    return true;
}


// ============================================================================
// PSBT VIEWER (test screen; to be moved to screens.c once the flow is final)
// ============================================================================
#define PSBT_VIEW_LINE_CHARS 26     // 160 px / 6 px per char at text size 1

// Network of the addresses in the PSBT viewer: the wallet's when signing, the
// one of the PSBT's key paths in REVIEW PSBT (psbt_viewer() sets it)
static bool psbt_view_testnet;
static bool psbt_is_testnet(const psbt_t *psbt);

// Writes the address of an output script, or a short description when the
// script has no address form.
// Returns false for the description.
static bool psbt_view_address(const uint8_t *script, uint32_t len, char *out) {
    psbt_script_type_t type = psbt_script_type(script, len);
    uint8_t payload[21];

    if (psbt_segwit_address(script, len, net_hrp(psbt_view_testnet), out, PSBT_ADDRESS_MAX_LEN)) { return true; }

    if (type == PSBT_SCRIPT_P2PKH || type == PSBT_SCRIPT_P2SH) {
        payload[0] = (type == PSBT_SCRIPT_P2PKH) ? NET_P2PKH(psbt_view_testnet) : NET_P2SH(psbt_view_testnet);
        (void)memcpy(&payload[1], (type == PSBT_SCRIPT_P2PKH) ? &script[3] : &script[2], 20);
        if (base58_encode_check(payload, sizeof(payload), out, PSBT_ADDRESS_MAX_LEN) > 0) { return true; }
    }
    (void)strcpy(out, (type == PSBT_SCRIPT_OP_RETURN) ? "OP_RETURN DATA" : "NON-STANDARD SCRIPT");
    return false;
}

// A script that cannot be shown as an address cannot be checked by eye: yellow,
// except the OP_RETURN (only data: an amount in one has its own warning)
static uint16_t psbt_no_address_color(const psbt_output_t *out) {
    return psbt_script_type(out->script, out->script_len) == PSBT_SCRIPT_OP_RETURN ? ST7735_WHITE : ST7735_YELLOW;
}

// Amounts use one unit each: under 100 000 sats in SAT ("48 000 SAT"),
// otherwise BTC with the 8 decimals grouped ("0.01 500 000 BTC", not from
// 1,000 BTC on), so the
// magnitude shows at a glance. The unit is always written next to the number.
#define PSBT_SAT_LIMIT      100000u
#define PSBT_AMOUNT_STR_LEN 32

static void psbt_format_amount(uint64_t sats, char *out) {
    char digits[PSBT_BTC_STR_LEN];
    char *o = out;

    if (sats < PSBT_SAT_LIMIT) {
        fast_itoa((uint32_t)sats, digits);
        size_t n = strlen(digits);
        for (size_t i = 0; i < n; i++) {
            if (i > 0 && (n - i) % 3 == 0) { *o++ = ' '; }
            *o++ = digits[i];
        }
        (void)strcpy(o, " SAT");
        return;
    }
    psbt_format_btc(sats, digits);                  // "B.BBBBBBBB"
    const char *d = strchr(digits, '.');
    size_t whole = (size_t)(d - digits) + 1;        // Integer part and the dot
    (void)memcpy(o, digits, whole);
    o += whole;
    for (int i = 1; i <= 8; i++) {                  // 2, 3 and 3 decimals
        *o++ = d[i];
        // From 1,000 BTC on not grouped: with its label it would not fit the line
        if ((i == 2 || i == 5) && whole < 5) { *o++ = ' '; }
    }
    (void)strcpy(o, " BTC");
}

// Short form for the flow diagram, at most 12 characters: BTC without the
// trailing zeros (2 decimals kept), cut with "~" when longer ("~0.03498 BTC")
static void psbt_format_amount_short(uint64_t sats, char *out) {
    char btc[PSBT_BTC_STR_LEN];
    if (sats < PSBT_SAT_LIMIT) {
        psbt_format_amount(sats, out);              // "99 999 SAT" at most
        return;
    }
    psbt_format_btc(sats, btc);
    size_t dot = (size_t)(strchr(btc, '.') - btc);
    size_t n = strlen(btc);
    while (n > dot + 3 && btc[n - 1] == '0') { n--; }
    if (n > 8) {
        n = (dot >= 7) ? dot : 7;
        *out++ = '~';
    }
    (void)memcpy(out, btc, n);
    (void)strcpy(&out[n], " BTC");
}

static void psbt_view_amount_line(int y, const char *label, bool known, uint64_t sats, uint16_t color) {
    char line[PSBT_AMOUNT_STR_LEN + 12];
    (void)strcpy(line, label);
    if (known) {
        psbt_format_amount(sats, &line[strlen(line)]);
    } else {
        (void)strcat(line, "UNKNOWN");
    }
    text_at(5, y, line, color);
}

// Who owns an input or output, checked against the loaded seed
typedef enum {
    PSBT_OWNER_NO_INFO,     // No BIP32 derivation in the PSBT
    PSBT_OWNER_OTHER,       // Derivations present, none with our fingerprint
    PSBT_OWNER_FP_ONLY,     // Our fingerprint, but a path outside our BIP84 account
    PSBT_OWNER_VERIFIED,    // Key and script derived from our BIP84 account
    PSBT_OWNER_VERIFIED_MULTI,  // Our key in a P2WSH multisig input, verified
    PSBT_OWNER_MULTISIG_CHANGE, // Our key in a multisig output: cosigners not verified
    PSBT_OWNER_NOT_IN_WALLET,   // Our multisig path, but not the loaded wallet's script
    PSBT_OWNER_OTHER_MODE,      // Output verified as ours, but of the other mode (audit S3):
                                // single sig while in multisig or the reverse; counted as sent
PSBT_OWNER_MISMATCH     // Our fingerprint and path, but a different key or script
} psbt_owner_t;

// A sighash type other than ALL (or DEFAULT, which is ALL, on a taproot input)
static bool psbt_odd_sighash(const psbt_input_t *in) {
    return in->has_sighash && in->sighash != PSBT_SIGHASH_ALL &&
           !(in->sighash == PSBT_SIGHASH_DEFAULT && psbt_script_type(in->script, in->script_len) == PSBT_SCRIPT_P2TR);
}

static bool psbt_fp_is_mine(uint32_t fingerprint) {
    return bip84_account_cached && fingerprint == bip84_master_fingerprint;
}

// m/84'/0'/account'/chain/index, m/49'/..., m/86'/... or m/44'/... (single
// sig: native, nested, taproot or legacy; coin type 1' on testnet) with chain 0 (receive) or 1
// (change), any account
// (returned in *account)
static bool psbt_bip84_path(const psbt_keypath_t *kp, uint32_t *account) {
    *account = 0;
    if (kp->path == NULL || kp->path_len != 5) { return false; }
    *account = psbt_path_element(kp, 2) & ~PSBT_HARDENED;
    uint32_t purpose = psbt_path_element(kp, 0) & ~PSBT_HARDENED;
    return (psbt_path_element(kp, 0) & PSBT_HARDENED) && (purpose == 84 || purpose == 49 || purpose == 86 || purpose == 44) &&
           psbt_path_element(kp, 1) == (coin_type() | PSBT_HARDENED) &&
           (psbt_path_element(kp, 2) & PSBT_HARDENED) &&
           psbt_path_element(kp, 3) <= 1 &&
           psbt_path_element(kp, 4) < PSBT_HARDENED;
}

// m/48'/0'/account'/2'/chain/index (BIP48 P2WSH multisig) or /1'/ (P2SH-P2WSH)
// with chain 0 or 1
static bool psbt_multisig_path(const psbt_keypath_t *kp, uint32_t *account) {
    *account = 0;
    if (kp->path == NULL || kp->path_len != 6) { return false; }
    *account = psbt_path_element(kp, 2) & ~PSBT_HARDENED;
    return
           psbt_path_element(kp, 0) == (48 | PSBT_HARDENED) &&
           psbt_path_element(kp, 1) == (coin_type() | PSBT_HARDENED) &&
           (psbt_path_element(kp, 2) & PSBT_HARDENED) &&
           (psbt_path_element(kp, 3) == (2 | PSBT_HARDENED) || psbt_path_element(kp, 3) == (1 | PSBT_HARDENED)) &&
           psbt_path_element(kp, 4) <= 1 &&
           psbt_path_element(kp, 5) < PSBT_HARDENED;
}

// A path of another script type: single sig m/44', m/49', m/84' or m/86' that is
// not the one chosen, multisig .../1'/ while native or .../2'/ while nested
// (or any while taproot)
static bool psbt_other_single_script(const psbt_keypath_t *kp) {
    uint32_t account;
    if (psbt_multisig_path(kp, &account)) {
        return single_taproot() || psbt_path_element(kp, 3) != (ms_script_index() | PSBT_HARDENED);
    }
    return psbt_bip84_path(kp, &account) && psbt_path_element(kp, 0) != (single_purpose() | PSBT_HARDENED);
}

// Script type (SCRIPT_*) of a single sig or multisig path
static uint8_t psbt_path_script(const psbt_keypath_t *kp) {
    uint32_t e = psbt_path_element(kp, (kp->path_len == 6) ? 3 : 0) & ~PSBT_HARDENED;
    return (e == 49 || e == 1) ? SCRIPT_NESTED : (e == 86) ? SCRIPT_TAPROOT : (e == 44) ? SCRIPT_LEGACY : SCRIPT_NATIVE;
}

// The refusal that names the script type of such a path
static const char *psbt_switch_text(const psbt_keypath_t *kp) {
    static const char *const text[4] = {"SWITCH TO LEGACY", "SWITCH TO NESTED SEGWIT", "SWITCH TO NATIVE SEGWIT",
                                        "SWITCH TO TAPROOT"};
    return text[psbt_path_script(kp)];
}

// The same, restricted to the selected account and script type
static bool psbt_is_bip84_path(const psbt_keypath_t *kp) {
    uint32_t account;
    return psbt_bip84_path(kp, &account) && account == bip84_account_index && !psbt_other_single_script(kp);
}

// Derives the path's key from the cached account and checks that it is the
// key in the PSBT and that the script is the P2WPKH paying to it (P2SH-P2WPKH
// for nested: the script hash of OP_0 <key hash>; for taproot the P2TR of its
// BIP86 output key, the PSBT key being x-only and for the key path only; for
// legacy the P2PKH of the key hash).
// TAP_INTERNAL_KEY and TAP_MERKLE_ROOT are not used: the key path is signed
// for the output key derived here, which the script must already be.
static bool psbt_bip84_key_matches(const psbt_keypath_t *kp, const uint8_t *script, uint32_t script_len) {
    bool nested = single_nested(), taproot = single_taproot(), legacy = single_legacy();
    if (kp->key_len != (taproot ? 32u : 33u) || (taproot && kp->leaf_count != 0) ||
        psbt_script_type(script, script_len) !=
            (nested ? PSBT_SCRIPT_P2SH : taproot ? PSBT_SCRIPT_P2TR : legacy ? PSBT_SCRIPT_P2PKH :
             PSBT_SCRIPT_P2WPKH)) { return false; }

    HDNode node = (psbt_path_element(kp, 3) == 0) ? bip84_receive_node_cache : bip84_change_node_cache;
    bool match = hdnode_private_ckd(&node, psbt_path_element(kp, 4)) != 0;
    if (match) {
        hdnode_fill_public_key(&node);
        match = memcmp(taproot ? &node.public_key[1] : node.public_key, kp->key, kp->key_len) == 0;
    }
    if (match) {
        uint8_t hash[32];               // At offset 2 in every script, 3 in P2PKH
        if (taproot) {
            match = psbt_taproot_output_key(node.public_key, hash) && memcmp(hash, &script[2], 32) == 0;
        } else {
            single_script_hash(node.public_key, nested, hash);
            match = memcmp(hash, &script[legacy ? 3 : 2], 20) == 0;
        }
    }
    memzero(&node, sizeof(node));   // Holds a private key
    return match;
}

static bool psbt_is_multisig_path(const psbt_keypath_t *kp) {
    uint32_t account;
    return psbt_multisig_path(kp, &account) && account == bip84_account_index && !psbt_other_single_script(kp);
}

// Derives the path's key from the cached multisig account and checks that it
// is the PSBT key, that it is one of the witness script keys, and that the
// script being spent is the P2WSH (P2SH-P2WSH for nested) of that witness script
static bool psbt_multisig_key_matches(const psbt_keypath_t *kp, const uint8_t *script, uint32_t script_len,
                                      const uint8_t *witness_script, uint32_t witness_len) {
    if (kp->key_len != 33 || witness_script == NULL ||
        !ms_script_matches(script, script_len, witness_script, witness_len, single_nested()) ||
        !psbt_multisig_has_key(witness_script, witness_len, kp->key)) {
        return false;
    }
    HDNode node = (psbt_path_element(kp, 4) == 0) ? ms_receive_node_cache : ms_change_node_cache;
    bool match = hdnode_private_ckd(&node, psbt_path_element(kp, 5)) != 0;
    if (match) {
        hdnode_fill_public_key(&node);
        match = memcmp(node.public_key, kp->key, 33) == 0;
    }
    memzero(&node, sizeof(node));   // Holds a private key
    return match;
}

// Master fingerprint of a descriptor key, as the PSBT code stores it
static uint32_t desc_key_fingerprint(const desc_key_t *k) {
    return (uint32_t)k->fingerprint[0] << 24 | (uint32_t)k->fingerprint[1] << 16 |
           (uint32_t)k->fingerprint[2] << 8 | k->fingerprint[3];
}

// The loaded multisig wallet applies to the seed, account and script type on screen
static bool ms_wallet_active(void) {
    return ms_wallet_loaded && ms_account_cached && ms_wallet_account == bip84_account_index &&
           ms_wallet.nested == single_nested() && ms_wallet.testnet == bip84_testnet &&
           memcmp(ms_wallet_seed_tag, bip84_seed_tag, sizeof(ms_wallet_seed_tag)) == 0;
}

// A loaded multisig descriptor sets the script type and the network of
// multisig for the seed on screen and its account only: under another account
// it is inactive (MS-09) and sets nothing (audit Neon AUD-L2, 2026-12-17)
static bool ms_wallet_sets_config(uint32_t account) {
    return ms_wallet_loaded && ms_wallet_account == account &&
           memcmp(ms_wallet_seed_tag, bip84_seed_tag, sizeof(ms_wallet_seed_tag)) == 0;
}

// Witness script of wallet 'w' at change/index: every cosigner key derived
// from its xpub (two public derivations each). Returns 0 on a bad key.
static void (*address_step)(void);          // Progress of an address on screen (declared above too)
static uint32_t ms_wallet_script(const desc_wallet_t *w, uint32_t change, uint32_t index, uint8_t *script) {
    uint8_t keys[DESC_MAX_KEYS][33];
    uint8_t chain[32];
    for (uint8_t i = 0; i < w->key_count; i++) {
        if (!psbt_public_ckd(w->keys[i].chain_code, w->keys[i].public_key, change, chain, keys[i])) { return 0; }
        if (address_step != NULL) { address_step(); }
        if (!psbt_public_ckd(chain, keys[i], index, chain, keys[i])) { return 0; }
        if (address_step != NULL) { address_step(); }
    }
    return desc_witness_script((const uint8_t (*)[33])keys, w->key_count, w->threshold, w->sorted, script);
}

// Address text of witness script ws of wallet w (prog gets its SHA256, the
// P2WSH program): bc1q... or, nested, 3... (testnet tb1q / 2...)
static bool ms_script_address(const desc_wallet_t *w, const uint8_t *ws, uint32_t len, uint8_t prog[32],
                              char *addr, size_t cap) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, ws, len);
    sha256_final(&ctx, prog);
    if (w->nested) {
        uint8_t redeem[34], payload[21];
        redeem[0] = 0x00;
        redeem[1] = 0x20;
        (void)memcpy(&redeem[2], prog, 32);
        payload[0] = NET_P2SH(w->testnet);
        hash160_of(redeem, sizeof(redeem), &payload[1]);
        return base58_encode_check(payload, sizeof(payload), addr, cap) > 0;
    }
    return cap >= 63 && segwit_addr_encode(addr, net_hrp(w->testnet), 0, prog, 32) == 1;
}

// Address text of wallet 'w' at change/index: bc1q... (P2WSH) or 3...
// (P2SH-P2WSH, the P2SH of OP_0 <sha256(ws)>). False on a bad cosigner key.
static bool ms_wallet_address(const desc_wallet_t *w, uint32_t change, uint32_t index, char *addr, size_t cap) {
    uint8_t ws[3 + 34 * DESC_MAX_KEYS];
    uint8_t prog[32];
    uint32_t len = ms_wallet_script(w, change, index, ws);
    if (len == 0) { return false; }
    return ms_script_address(w, ws, len, prog, addr, cap);
}

// True if 'script' pays to the loaded wallet at the path's change/index
static bool ms_wallet_matches(const psbt_keypath_t *kp, const uint8_t *script, uint32_t script_len) {
    uint8_t ws[3 + 34 * DESC_MAX_KEYS];
    uint32_t len = ms_wallet_script(&ms_wallet, psbt_path_element(kp, 4), psbt_path_element(kp, 5), ws);
    return len > 0 && ms_script_matches(script, script_len, ws, len, ms_wallet.nested);
}

// Classifies an input (is_input) or output and returns in 'shown' the
// derivation to display: ours if present, else the first one
static psbt_owner_t psbt_check_owner(const psbt_t *psbt, bool is_input, uint32_t index,
                                     const uint8_t *script, uint32_t script_len,
                                     const uint8_t *witness_script, uint32_t witness_len,
                                     psbt_keypath_t *shown) {
    psbt_keypath_t kp;
    bool any = false;

    for (uint32_t n = 0;
         is_input ? psbt_input_keypath(psbt, index, n, &kp) : psbt_output_keypath(psbt, index, n, &kp);
         n++) {
        if (!any) {
            *shown = kp;
            any = true;
        }
        if (!psbt_fp_is_mine(kp.fingerprint)) { continue; }

        *shown = kp;
        if (psbt_is_bip84_path(&kp)) {
            if (!psbt_bip84_key_matches(&kp, script, script_len)) { return PSBT_OWNER_MISMATCH; }
            // Our single sig key is not change of a multisig wallet: the coins
            // would leave the shared wallet for this seed alone (audit S3)
            return (!is_input && bip84_multisig_mode) ? PSBT_OWNER_OTHER_MODE : PSBT_OWNER_VERIFIED;
        }
        if (psbt_is_multisig_path(&kp)) {
            if (!ms_account_cached) { return PSBT_OWNER_FP_ONLY; }  // Multisig mode not active
            if (ms_wallet_active()) {
                // With the wallet descriptor every cosigner key is checked
                if (!ms_wallet_matches(&kp, script, script_len)) { return PSBT_OWNER_NOT_IN_WALLET; }
                if (!is_input) { return bip84_multisig_mode ? PSBT_OWNER_VERIFIED_MULTI : PSBT_OWNER_OTHER_MODE; }
            } else if (!is_input) {
                return PSBT_OWNER_MULTISIG_CHANGE;              // Needs the wallet descriptor
            }
            return psbt_multisig_key_matches(&kp, script, script_len, witness_script, witness_len) ?
                   PSBT_OWNER_VERIFIED_MULTI : PSBT_OWNER_MISMATCH;
        }
        return PSBT_OWNER_FP_ONLY;
    }
    return any ? PSBT_OWNER_OTHER : PSBT_OWNER_NO_INFO;
}

// Owners found by psbt_plan_signing(), which checks every input and output
// before the review is shown: the pages read them here instead of deriving
// the keys again. Inputs and outputs past the table are checked when shown.
#define PSBT_OWNER_CACHE 64
static struct {
    bool valid;
    uint8_t in[PSBT_OWNER_CACHE];       // psbt_owner_t
    uint8_t out[PSBT_OWNER_CACHE];
    uint32_t mine_inputs;               // Ours and signed or to sign
    bool high_fee;                      // The fee deserves a warning
} psbt_checked;

// The derivation psbt_check_owner() reports: the first with our fingerprint,
// else the first one (no key derivation)
static bool psbt_shown_keypath(const psbt_t *psbt, bool is_input, uint32_t index, psbt_keypath_t *shown) {
    psbt_keypath_t kp;
    bool any = false;
    for (uint32_t n = 0;
         is_input ? psbt_input_keypath(psbt, index, n, &kp) : psbt_output_keypath(psbt, index, n, &kp);
         n++) {
        if (!any || psbt_fp_is_mine(kp.fingerprint)) { *shown = kp; }
        any = true;
        if (psbt_fp_is_mine(kp.fingerprint)) { break; }
    }
    return any;
}

static psbt_owner_t psbt_owner_of(const psbt_t *psbt, bool is_input, uint32_t index, psbt_keypath_t *kp) {
    if (psbt_checked.valid && index < PSBT_OWNER_CACHE) {
        psbt_shown_keypath(psbt, is_input, index, kp);
        return (psbt_owner_t)(is_input ? psbt_checked.in[index] : psbt_checked.out[index]);
    }
    if (is_input) {
        psbt_input_t in;
        if (!psbt_get_input(psbt, index, &in)) { return PSBT_OWNER_MISMATCH; }
        return psbt_check_owner(psbt, true, index, in.script, in.script_len,
                                in.witness_script, in.witness_script_len, kp);
    }
    psbt_output_t out;
    if (!psbt_get_output(psbt, index, &out)) { return PSBT_OWNER_MISMATCH; }
    return psbt_check_owner(psbt, false, index, out.script, out.script_len,
                            out.witness_script, out.witness_script_len, kp);
}

// Verified ours: the output comes back to the wallet
static bool psbt_owner_verified(psbt_owner_t owner) {
    return owner == PSBT_OWNER_VERIFIED || owner == PSBT_OWNER_VERIFIED_MULTI;
}

// Change chain (1) of a verified output's path
static bool psbt_is_change_path(psbt_owner_t owner, const psbt_keypath_t *kp) {
    return psbt_path_element(kp, owner == PSBT_OWNER_VERIFIED ? 3 : 4) == 1;
}

// Ownership line at y and, when there is one, the derivation path below it

// An output to our key of the other mode: where the coins really go
static const char *psbt_other_mode_text(void) {
    return bip84_multisig_mode ? "TO YOUR SINGLE SIG" : "TO YOUR MULTISIG";
}

// Text of the ownership line and its color
static uint16_t psbt_owner_text(psbt_owner_t owner, const psbt_keypath_t *kp, bool is_output, char *text) {
    switch (owner) {
        case PSBT_OWNER_NO_INFO:
            // What the PSBT says, not whose it is: an address of ours without its path
            // looks the same (audit of 2026-12-22, OP-15)
            (void)strcpy(text, "NO KEY INFO");
            if (!psbt_inspect_only) { return ST7735_WHITE; }
            (void)strcat(text, ", NOT CHECKED");
            return ST7735_YELLOW;
        case PSBT_OWNER_OTHER:
            (void)strcpy(text, psbt_inspect_only ? "FP " : "OTHER FP ");
            psbt_format_fingerprint(kp->fingerprint, &text[psbt_inspect_only ? 3 : 9]);
            if (psbt_inspect_only) { (void)strcat(text, " NOT CHECKED"); }
            return ST7735_YELLOW;
        case PSBT_OWNER_FP_ONLY: {
            uint32_t account;
            bool single = psbt_bip84_path(kp, &account);
            bool multi = !single && psbt_multisig_path(kp, &account);
            if ((single || multi) && psbt_other_single_script(kp)) {
                (void)strcpy(text, "MY FP, OTHER SCRIPT TYPE");
            } else if ((single || multi) && account != bip84_account_index) {
                (void)strcpy(text, "MY FP, OTHER ACCOUNT");
            } else if (multi && !ms_account_cached) {
                (void)strcpy(text, "MY FP, MULTISIG MODE OFF");
            } else {
                (void)strcpy(text, "MY FP, PATH NOT CHECKED");
            }
            return ST7735_YELLOW;
        }
        case PSBT_OWNER_VERIFIED:
        case PSBT_OWNER_VERIFIED_MULTI:
            if (!is_output) {
                (void)strcpy(text, owner == PSBT_OWNER_VERIFIED ? "MINE (VERIFIED)" : "MINE, MULTISIG (VERIFIED)");
            } else {
                (void)strcpy(text, psbt_is_change_path(owner, kp) ? "BACK TO YOU, VERIFIED" : "YOUR ADDRESS, VERIFIED");
            }
            return ST7735_GREEN;
        case PSBT_OWNER_MULTISIG_CHANGE:
            (void)strcpy(text, "MULTISIG, NOT VERIFIED");
            return ST7735_YELLOW;
        case PSBT_OWNER_NOT_IN_WALLET:
            (void)strcpy(text, "NOT IN LOADED WALLET");
            return is_output ? ST7735_YELLOW : ST7735_RED;
        case PSBT_OWNER_OTHER_MODE:
            (void)strcpy(text, psbt_other_mode_text());
            return ST7735_YELLOW;
        default:
            (void)strcpy(text, "KEY MISMATCH! NOT YOURS");
            return ST7735_RED;
    }
}

static void psbt_view_owner(int y, psbt_owner_t owner, const psbt_keypath_t *kp, bool is_output) {
    char text[PSBT_PATH_STR_LEN];

    uint16_t color = psbt_owner_text(owner, kp, is_output, text);
    text_at(5, y, text, color);
    if (owner == PSBT_OWNER_NO_INFO) { return; }
    psbt_format_path(kp, text);
    draw_bip84_wrapped_text(text, 5, y + 10, PSBT_VIEW_LINE_CHARS, 2);
}

// "MULTISIG m-OF-n" at y and up to 6 key fingerprints below, ours in green
static void psbt_view_multisig(int y, const psbt_t *psbt, bool is_input, uint32_t index,
                               const uint8_t *witness_script, uint32_t witness_len,
                               const uint8_t *redeem_script, uint32_t redeem_len) {
    uint8_t m, n;
    char line[24];
    char num[4];
    psbt_keypath_t kp;

    const uint8_t *script = witness_script;
    uint32_t script_len = witness_len;
    if (!psbt_multisig_info(witness_script, witness_len, &m, &n)) {
        if (!psbt_multisig_info(redeem_script, redeem_len, &m, &n)) { return; }
        script = redeem_script;
        script_len = redeem_len;
    }
    (void)fmt(line, "MULTISIG %u-OF-%u", (uint32_t)m, (uint32_t)n);
    text_at(5, y, line, ST7735_CYAN);

    // Only the derivations whose key is in the script: a fingerprint of a key
    // that does not sign it says nothing about the cosigners (audit IND-M9).
    // Three per row; the second row only has room left of the button grid:
    // a 4th fingerprint, or "+n MORE" when there are more
    uint32_t count = 0;
    for (int pass = 0; pass < 2; pass++) {
        uint32_t k = 0;
        for (uint32_t d = 0; d < 16 && (is_input ? psbt_input_keypath(psbt, index, d, &kp)
                                                  : psbt_output_keypath(psbt, index, d, &kp)); d++) {
            bool in_script = false;
            for (uint32_t i = 0; kp.key_len == 33 && i + 34 <= script_len && !in_script; i++) {
                in_script = script[i] == 33 && memcmp(&script[i + 1], kp.key, 33) == 0;
            }
            if (!in_script) { continue; }
            if (pass == 1) {
                if (k == 3 && count > 4) {
                    fast_itoa(count - 3, num);
                    (void)fmt(line, "+%s MORE", num);
                    text_at(1, y + 20, line, ST7735_WHITE);
                    return;
                }
                psbt_format_fingerprint(kp.fingerprint, line);
                text_at(1 + (k % 3) * 54, y + 10 + (k / 3) * 10, line,
                         psbt_fp_is_mine(kp.fingerprint) ? ST7735_GREEN : ST7735_WHITE);
            }
            if (++k == 4 && pass == 1) { return; }
        }
        count = k;
    }
}

static void draw_grouped(const char *s, int y);
static int psbt_wait_key(void);
static void psbt_count_label(const char *kind, uint32_t index, uint32_t count, char *out);

// What an output is: 0 sent out, 1 change, 2 one of our receive addresses
static const char *const psbt_kind_title[3] = {"SEND ", "CHANGE ", "TO YOU "};

static uint32_t psbt_output_kind(psbt_owner_t owner, const psbt_keypath_t *kp) {
    if (!psbt_owner_verified(owner)) { return 0; }
    return psbt_is_change_path(owner, kp) ? 1 : 2;
}

// Outputs the user must see before SIGN appears: everything that is not
// verified as ours. Returns the first one from 'from' on (output_count: none).
static uint32_t psbt_next_destination(const psbt_t *psbt, uint32_t from) {
    psbt_keypath_t kp;
    for (uint32_t o = from; o < psbt->output_count; o++) {
        if (!psbt_owner_verified(psbt_owner_of(psbt, false, o, &kp))) { return o; }
    }
    return psbt->output_count;
}

static uint32_t psbt_varint_size(uint32_t n) {
    return (n < 0xFD) ? 1 : (n <= 0xFFFF) ? 3 : 5;
}

// Estimated virtual size of the signed transaction: the unsigned one plus the
// scriptSig or witness each input will carry (72 byte signatures with sighash)
static uint32_t psbt_estimate_vsize(const psbt_t *psbt) {
    psbt_input_t in;
    psbt_output_t out;
    uint32_t base = 8 + psbt_varint_size(psbt->input_count) + psbt_varint_size(psbt->output_count);
    uint32_t witness = 0;
    bool segwit = false;

    for (uint32_t i = 0; i < psbt->input_count; i++) {
        if (!psbt_get_input(psbt, i, &in)) { return 0; }
        base += 41;                                 // Outpoint, empty scriptSig, sequence
        psbt_script_type_t type = psbt_script_type(in.script, in.script_len);
        bool wsh = type == PSBT_SCRIPT_P2WSH;
        if (type == PSBT_SCRIPT_P2PKH) {
            base += 107;                            // Signature and public key
            continue;
        }
        if (type == PSBT_SCRIPT_P2SH) {
            wsh = in.witness_script != NULL;
            base += wsh ? 35 : 23;                  // Push of the nested witness program
        }
        segwit = true;
        uint8_t m, n;
        if (type == PSBT_SCRIPT_P2TR) {
            witness += 66;                          // Key path: one Schnorr signature
        } else if (wsh && psbt_multisig_info(in.witness_script, in.witness_script_len, &m, &n)) {
            witness += 2 + 73u * m + psbt_varint_size(in.witness_script_len) + in.witness_script_len;
        } else {
            witness += 108;                         // P2WPKH: signature and public key
        }
    }
    for (uint32_t o = 0; o < psbt->output_count; o++) {
        if (!psbt_get_output(psbt, o, &out)) { return 0; }
        base += 8 + psbt_varint_size(out.script_len) + out.script_len;
    }
    return (base * 4 + witness + (segwit ? 2 : 0) + 3) / 4;
}

// "~9.6 SAT/VB" for the fee, whole numbers from 1,000 on, whatever the fee
// (audit OP-04); false when the size cannot be estimated
#define PSBT_RATE_TEXT_MAX 99999999u    // 8 digits: with HIGH FEE it still fits the line
static bool psbt_fee_rate_text(const psbt_t *psbt, uint64_t fee, char *out) {
    uint32_t vsize = psbt_estimate_vsize(psbt);
    if (vsize == 0) { return false; }
    if (fee >= (uint64_t)vsize * PSBT_RATE_TEXT_MAX) {
        (void)fmt(out, ">%u SAT/VB", PSBT_RATE_TEXT_MAX);
        return true;
    }
    // Long division by bits: the 64 bit one of the library is not in the binary
    uint64_t tenths = fee * 10u + vsize / 2u;
    uint32_t rate10 = 0, rest = 0;
    for (int i = 63; i >= 0; i--) {
        rest = (rest << 1) | (uint32_t)((tenths >> i) & 1u);
        rate10 <<= 1;
        if (rest >= vsize) {
            rest -= vsize;
            rate10 |= 1u;
        }
    }
    if (rate10 >= 10000u) {
        (void)fmt(out, "~%u SAT/VB", rate10 / 10u);
    } else {
        (void)fmt(out, "~%u.%u SAT/VB", rate10 / 10u, rate10 % 10u);
    }
    return true;
}

// ----------------------------------------------------------------------------
// Flow diagram: inputs on the left, outputs and fee on the right, each block
// as tall as its share of the amount, joined through a bar in the middle
// ----------------------------------------------------------------------------
#define FLOW_Y0       20            // Between the title and the grid (centered on the device)
#define FLOW_H        57
#define FLOW_IN_X     4
#define FLOW_MID_X    42
#define FLOW_OUT_X    78
#define FLOW_TEXT_X   87
#define FLOW_BLOCKS   5             // Per side; the rest share one block
#define FLOW_BAND     0x4208        // Bands: decoration, darker than the 0x8410 outlines
#define FLOW_MID      0x8410

typedef struct {
    uint64_t sats;
    uint16_t color;
} flow_block_t;

// Amounts scaled down until their total fits 24 bits, so the pixel math needs
// no 64-bit division. Returns the scaled total (equal shares when it is 0).
static uint32_t flow_scale(const flow_block_t *b, uint32_t n, uint32_t *w) {
    uint64_t total = 0;
    uint32_t shift = 0, sum = 0;
    for (uint32_t i = 0; i < n; i++) { total += b[i].sats; }
    while (total >= (1u << 24)) {
        total >>= 1;
        shift++;
    }
    for (uint32_t i = 0; i < n; i++) {
        uint64_t v = b[i].sats;
        for (uint32_t k = 0; k < shift; k++) { v >>= 1; }
        w[i] = (uint32_t)v;
        sum += w[i];
    }
    if (sum == 0) {
        for (uint32_t i = 0; i < n; i++) { w[i] = 1; }
        sum = n;
    }
    return sum;
}

// Blocks stacked with 'gap' pixels between them, 3 pixels tall at least
static void flow_stack(const uint32_t *w, uint32_t sum, uint32_t n, int gap, uint8_t *top, uint8_t *bot) {
    int h[FLOW_BLOCKS];
    int avail = FLOW_H - gap * (int)(n - 1), used = 0;
    uint32_t big = 0;
    for (uint32_t i = 0; i < n; i++) {
        h[i] = (int)((w[i] * (uint32_t)avail) / sum);
        if (h[i] < 3) { h[i] = 3; }
        used += h[i];
        if (h[i] > h[big]) { big = i; }
    }
    h[big] += avail - used;                         // Rounding goes to the biggest block
    int y = FLOW_Y0;
    for (uint32_t i = 0; i < n; i++) {
        top[i] = (uint8_t)y;
        bot[i] = (uint8_t)(y + h[i]);
        y += h[i] + gap;
    }
}

// The same shares on the middle bar, without gaps
static void flow_slices(const uint32_t *w, uint32_t sum, uint32_t n, uint8_t *top, uint8_t *bot) {
    uint32_t acc = 0;
    for (uint32_t i = 0; i < n; i++) {
        top[i] = (uint8_t)(FLOW_Y0 + acc * FLOW_H / sum);
        acc += w[i];
        bot[i] = (uint8_t)(FLOW_Y0 + acc * FLOW_H / sum);
    }
}

// Band from the span ta..ba at xa to tb..bb at xb, one column at a time
static void flow_band(int xa, int ta, int ba, int xb, int tb, int bb) {
    for (int x = xa; x < xb; x++) {
        int t = ta + (tb - ta) * (x - xa) / (xb - xa);
        int b = ba + (bb - ba) * (x - xa) / (xb - xa);
        if (b > t) { rectan(x, t, x, b - 1, FLOW_BAND); }
    }
}

// One side of the diagram: blocks at x, bands to the middle bar
static void flow_side(const flow_block_t *b, uint32_t n, bool left, uint8_t *top, uint8_t *bot) {
    uint32_t w[FLOW_BLOCKS];
    uint8_t mtop[FLOW_BLOCKS], mbot[FLOW_BLOCKS];
    uint32_t sum = flow_scale(b, n, w);
    int x = left ? FLOW_IN_X : FLOW_OUT_X;

    flow_stack(w, sum, n, left ? 2 : 3, top, bot);
    flow_slices(w, sum, n, mtop, mbot);
    for (uint32_t i = 0; i < n; i++) {
        if (left) { flow_band(x + 6, top[i], bot[i], FLOW_MID_X, mtop[i], mbot[i]); }
        else { flow_band(FLOW_MID_X + 4, mtop[i], mbot[i], x, top[i], bot[i]); }
        rectan(x, top[i], x + 5, bot[i] - 1, b[i].color);
    }
}

// Color of an input block: verified ours green, someone else's white, ours
// but not checked or another wallet yellow, a mismatch red
static uint16_t flow_input_color(psbt_owner_t owner) {
    if (!psbt_checked.valid) { return ST7735_YELLOW; }          // REVIEW PSBT: no seed
    if (psbt_owner_verified(owner)) { return ST7735_GREEN; }
    if (owner == PSBT_OWNER_OTHER || owner == PSBT_OWNER_NO_INFO) { return ST7735_WHITE; }
    if (owner == PSBT_OWNER_MISMATCH) { return ST7735_RED; }
    return ST7735_YELLOW;
}

static void psbt_view_flow(const psbt_t *psbt) {
    flow_block_t ins[FLOW_BLOCKS], outs[FLOW_BLOCKS];
    char label[FLOW_BLOCKS][18];           // "+4294967295 MORE" at most (audit IND-H5)
    char amount[FLOW_BLOCKS][20];
    uint8_t top[FLOW_BLOCKS], bot[FLOW_BLOCKS];
    char text[16];
    psbt_input_t in;
    psbt_output_t out;
    psbt_keypath_t kp;
    bool amounts_known = true;
    uint32_t n_in = 0, n_out = 0;

    draw_net_title("TRANSACTION", psbt_view_testnet);

    // Inputs: one block each; past the 4th they share one when there are more than 5
    uint32_t single = (psbt->input_count <= FLOW_BLOCKS) ? psbt->input_count : FLOW_BLOCKS - 1;
    for (uint32_t i = 0; i < psbt->input_count; i++) {
        uint16_t color = flow_input_color(psbt_owner_of(psbt, true, i, &kp));
        uint32_t k = (i < single) ? i : single;
        if (k == n_in) {
            ins[k].sats = 0;
            ins[k].color = color;
            n_in++;
        } else if (ins[k].color != color) {
            ins[k].color = ST7735_YELLOW;           // A shared block of mixed inputs
        }
        flow_block_t *b = &ins[k];
        if (psbt_get_input(psbt, i, &in) && in.has_amount) { b->sats += in.amount; }
        else { amounts_known = false; }
    }
    if (!amounts_known) {                           // Equal shares: the sizes would be wrong
        for (uint32_t i = 0; i < n_in; i++) { ins[i].sats = 1; }
    }

    // Outputs: past the 3rd they share one block when there are more than 4,
    // then the fee
    single = (psbt->output_count <= FLOW_BLOCKS - 1) ? psbt->output_count : FLOW_BLOCKS - 2;
    for (uint32_t o = 0; o < psbt->output_count; o++) {
        uint32_t k = (o < single) ? o : single;
        if (k == n_out) {
            outs[k].sats = 0;
            outs[k].color = ST7735_WHITE;
            n_out++;
            if (o < single) {
                psbt_owner_t owner = psbt_owner_of(psbt, false, o, &kp);
                if (!psbt_checked.valid) {
                    (void)strcpy(label[k], "OUT ");
                    fast_itoa(o + 1, &label[k][4]);
                } else if (psbt_owner_verified(owner)) {
                    (void)strcpy(label[k], psbt_is_change_path(owner, &kp) ? "CHANGE" : "TO YOU");
                    outs[k].color = ST7735_GREEN;
                } else {
                    (void)strcpy(label[k], (owner == PSBT_OWNER_MULTISIG_CHANGE ||
                                      (owner == PSBT_OWNER_OTHER_MODE && !bip84_multisig_mode)) ? "MULTISIG" :
                                     (owner == PSBT_OWNER_OTHER_MODE) ? "SINGLE" : "SEND");
                    if (owner != PSBT_OWNER_OTHER && owner != PSBT_OWNER_NO_INFO) { outs[k].color = ST7735_YELLOW; }
                }
            } else {
                (void)strcpy(label[k], "+");
                fast_itoa(psbt->output_count - single, &label[k][1]);
                (void)strcat(label[k], " MORE");
            }
        }
        if (psbt_get_output(psbt, o, &out)) { outs[k].sats += out.amount; }
    }
    for (uint32_t k = 0; k < n_out; k++) { psbt_format_amount_short(outs[k].sats, amount[k]); }
    uint64_t fee;
    if (psbt_get_fee(psbt, &fee)) {
        outs[n_out].sats = fee;
        outs[n_out].color = ST7735_YELLOW;
        (void)strcpy(label[n_out], (psbt_checked.valid && psbt_checked.high_fee) ? "HIGH FEE" : "FEE");
        psbt_format_amount_short(fee, amount[n_out]);
        n_out++;
    }

    if (n_in > 0) { flow_side(ins, n_in, true, top, bot); }
    if (n_out > 0) {
        flow_side(outs, n_out, false, top, bot);
        // Labels next to their blocks, two lines each, kept between title and grid
        int need = (int)n_out * 18 - 1;
        int prev = FLOW_Y0 + FLOW_H / 2 - need / 2;
        if (prev > 104 - need) { prev = 104 - need; }
        if (prev < 13) { prev = 13; }
        prev--;
        for (uint32_t k = 0; k < n_out; k++) {
            int y = (top[k] + bot[k]) / 2 - 9;
            if (y < prev + 1) { y = prev + 1; }
            if (y > 104 - 17 - (int)(n_out - 1 - k) * 18) { y = 104 - 17 - (int)(n_out - 1 - k) * 18; }
            text_at(FLOW_TEXT_X, y, label[k], outs[k].color);
            text_at(FLOW_TEXT_X, y + 9, amount[k], outs[k].color);
            prev = y + 17;
        }
    }
    rectan(FLOW_MID_X, FLOW_Y0, FLOW_MID_X + 3, FLOW_Y0 + FLOW_H - 1, FLOW_MID);

    // Left of the grid: how many inputs and whose they are
    if (!psbt_checked.valid) {
        text_lines(1, 106, 11, "NO SEED\nUNCHECKED", ST7735_YELLOW);
        return;
    }
    fast_itoa(psbt->input_count, text);
    (void)strcat(text, (psbt->input_count == 1) ? " INPUT" : " INPUTS");
    text_at(1, 106, text, ST7735_WHITE);
    if (psbt_checked.mine_inputs == psbt->input_count) {
        text_at(1, 117, "ALL MINE", ST7735_GREEN);
    } else {
        (void)fmt(text, "MINE %u/%u", (uint32_t)psbt_checked.mine_inputs, (uint32_t)psbt->input_count);
        text_at(1, 117, text, ST7735_YELLOW);
    }
}

// Last page: counts, totals, our fingerprint, locktime/RBF and warnings
static void psbt_view_details(const psbt_t *psbt) {
    char line[32];
    uint64_t sum_in, sum_out, fee;
    bool totals_ok = psbt_get_totals(psbt, &sum_in, &sum_out);
    bool fee_ok = psbt_get_fee(psbt, &fee);
    uint32_t my_inputs = 0, signed_inputs = 0, odd_sighash = 0;
    psbt_input_t in;
    psbt_keypath_t kp;

    for (uint32_t i = 0; i < psbt->input_count; i++) {
        if (!psbt_get_input(psbt, i, &in)) { continue; }
        if (in.finalized || in.partial_sig_count > 0 || in.tap_key_sig) { signed_inputs++; }
        if (psbt_odd_sighash(&in)) { odd_sighash++; }
        for (uint32_t n = 0; psbt_input_keypath(psbt, i, n, &kp); n++) {
            if (psbt_fp_is_mine(kp.fingerprint)) {
                my_inputs++;
                break;
            }
        }
    }

    draw_title("DETAILS", ST7735_LIGHTGREY);

    (void)fmt(line, "INPUTS: %u  OUTPUTS: %u", (uint32_t)psbt->input_count, (uint32_t)psbt->output_count);
    text_at(5, 15, line, ST7735_WHITE);

    psbt_view_amount_line(25, "IN:  ", totals_ok, sum_in, ST7735_WHITE);
    psbt_view_amount_line(35, "OUT: ", true, sum_out, ST7735_WHITE);
    psbt_view_amount_line(45, "FEE: ", fee_ok, fee, fee_ok ? ST7735_YELLOW : ST7735_RED);

    // Inputs carrying our master fingerprint (REVIEW PSBT: no seed, nothing checked)
    if (psbt_inspect_only) {
        text_at(5, 55, "NO SEED: KEYS NOT CHECKED", ST7735_YELLOW);
    } else {
        (void)strcpy(line, "MY FP ");
        psbt_format_fingerprint(bip84_master_fingerprint, &line[6]);
        (void)strcat(line, " IN ");
        strcat_num(line, my_inputs);
        (void)strcat(line, "/");
        strcat_num(line, psbt->input_count);
        text_at(5, 55, line, (my_inputs == psbt->input_count) ? ST7735_GREEN :
                              (my_inputs > 0) ? ST7735_YELLOW : ST7735_RED);
    }

    // Locktime: block height or UNIX time, and replace-by-fee signaling
    if (psbt->locktime == 0) {
        (void)strcpy(line, "LOCK: NONE");
    } else {
        (void)fmt(line, "%s%u", (psbt->locktime < PSBT_LOCKTIME_THRESHOLD) ? "LOCK: BLK " : "LOCK: T ", (uint32_t)psbt->locktime);
    }
    {
        uint32_t lock_value;
        bool lock_time;
        // A BIP68 relative lock also signals RBF; name the lock, which matters more (F-002)
        if (psbt_relative_lock(psbt, &lock_value, &lock_time)) {
            (void)strcat(line, " REL");
        } else if (psbt_signals_rbf(psbt)) {
            (void)strcat(line, " RBF");
        }
    }
    text_at(5, 65, line, ST7735_WHITE);

    // Global xpubs (multisig coordinators include all of them)
    uint32_t xpubs = 0;
    bool my_xpub = false;
    while (psbt_global_xpub(psbt, xpubs, &kp)) {
        if (psbt_fp_is_mine(kp.fingerprint)) { my_xpub = true; }
        xpubs++;
    }
    if (xpubs > 0) {
        (void)fmt(line, "XPUBS: %u", (uint32_t)xpubs);
        if (!psbt_inspect_only) { (void)strcat(line, my_xpub ? " (MY FP IN)" : " (NOT MINE)"); }   // By fingerprint only (F-013)
        text_at(5, 75, line, (my_xpub || psbt_inspect_only) ? ST7735_WHITE : ST7735_YELLOW);
    }

    if (odd_sighash > 0) {
        text_at(5, 85, "WARNING: SIGHASH NOT ALL", ST7735_RED);
    }
    if (signed_inputs > 0) {
        (void)fmt(line, "ALREADY SIGNED: %u", (uint32_t)signed_inputs);
        text_at(5, 95, line, ST7735_CYAN);
    }
}

static void psbt_view_input(const psbt_t *psbt, uint32_t index) {
    psbt_input_t in;
    psbt_keypath_t kp;
    char line[32];
    char text[PSBT_ADDRESS_MAX_LEN];

    psbt_count_label("INPUT ", index, psbt->input_count, line);
    if (!psbt_get_input(psbt, index, &in)) {
        draw_title(line, ST7735_LIGHTGREY);
        text_at(5, 22, "READ ERROR", ST7735_RED);
        return;
    }
    draw_title_pair(line, ST7735_LIGHTGREY,
                    in.has_amount ? psbt_script_type_name(psbt_script_type(in.script, in.script_len)) : "",
                    ST7735_CYAN);

    // Shortened outpoint: first and last 8 txid chars, then ":vout"
    psbt_format_txid(in.prev_txid, text);
    (void)memcpy(line, text, 8);
    (void)memcpy(&line[8], "...", 3);
    (void)memcpy(&line[11], &text[56], 8);
    line[19] = ':';
    fast_itoa(in.prev_vout, &line[20]);
    text_at(5, 15, line, ST7735_CYAN);

    // An amount from WITNESS_UTXO alone is a claim, except on taproot (BIP341)
    psbt_view_amount_line(25, "AMOUNT: ", in.has_amount, in.amount,
                          (in.amount_from_witness && psbt_script_type(in.script, in.script_len) != PSBT_SCRIPT_P2TR)
                              ? ST7735_YELLOW : ST7735_WHITE);
    if (in.has_amount) {
        text_at(5, 35, in.amount_from_witness ? "UTXO: WITNESS ONLY" : "UTXO: FULL PREV TX",
                 ST7735_CYAN);
    }

    psbt_view_owner(45, psbt_owner_of(psbt, true, index, &kp), &kp, false);

    // Signing state and sighash, e.g. "SIGS:1 SIGHASH:ALL" (fits one line)
    if (in.finalized) {
        (void)strcpy(line, "FINAL");
    } else {
        uint32_t sigs = in.partial_sig_count + (in.tap_key_sig ? 1 : 0);
        (void)strcpy(line, "SIGS:");
        fast_itoa(sigs > 99 ? 99 : sigs, &line[5]);
    }
    bool odd_sighash = psbt_odd_sighash(&in);
    (void)strcat(line, " SIGHASH:");
    (void)strcat(line, in.has_sighash ? psbt_sighash_name(in.sighash) : "ALL");
    text_at(5, 72, line, odd_sighash ? ST7735_RED : ST7735_WHITE);

    psbt_view_multisig(83, psbt, true, index, in.witness_script, in.witness_script_len,
                       in.redeem_script, in.redeem_script_len);
}

// One output: what it is (title), the amount, whose it is and the whole
// address in groups of 4, then its path or what is known about it
static void psbt_view_output(const psbt_t *psbt, uint32_t index) {
    psbt_output_t out;
    psbt_keypath_t kp, other;
    char line[32];
    char text[PSBT_PATH_STR_LEN];
    char addr[PSBT_ADDRESS_MAX_LEN];

    if (!psbt_get_output(psbt, index, &out)) {
        psbt_count_label("OUTPUT ", index, psbt->output_count, line);
        draw_title(line, ST7735_LIGHTGREY);
        text_at(5, 22, "READ ERROR", ST7735_RED);
        return;
    }
    psbt_owner_t owner = psbt_owner_of(psbt, false, index, &kp);

    // Title: SEND / CHANGE / TO YOU, counted among the outputs of the same kind
    // (REVIEW PSBT, or too many outputs to count quickly: OUTPUT n OF m)
    if (psbt_checked.valid && psbt->output_count <= PSBT_OWNER_CACHE) {
        uint32_t kind = psbt_output_kind(owner, &kp), pos = 0, count = 0;
        for (uint32_t o = 0; o < psbt->output_count; o++) {
            psbt_shown_keypath(psbt, false, o, &other);
            if (psbt_output_kind((psbt_owner_t)psbt_checked.out[o], &other) != kind) { continue; }
            if (o < index) { pos++; }
            count++;
        }
        psbt_count_label(psbt_kind_title[kind], pos, count, line);
    } else {
        psbt_count_label("OUTPUT ", index, psbt->output_count, line);
    }
    draw_title(line, ST7735_LIGHTGREY);

    psbt_view_amount_line(17, "AMOUNT: ", true, out.amount, ST7735_WHITE);

    bool plain = owner == PSBT_OWNER_OTHER || owner == PSBT_OWNER_NO_INFO;
    if (plain) {
        text_at(5, 32, "TO:", ST7735_WHITE);
    } else {
        uint16_t color = psbt_owner_text(owner, &kp, true, text);
        text_at(5, 32, text, color);
    }

    int y = 42;
    if (psbt_view_address(out.script, out.script_len, addr)) {
        draw_grouped(addr, y);                      // 5 groups of 4 per line
        y += 10 * (int)((strlen(addr) + 19) / 20);
    } else {
        text_at(5, y, addr, psbt_no_address_color(&out));
        y += 10;
    }
    y += 4;

    if (out.amount > 0 && psbt_script_type(out.script, out.script_len) == PSBT_SCRIPT_OP_RETURN) {
        text_at(5, y, "THIS AMOUNT IS BURNED", ST7735_YELLOW);
    } else if (plain) {
        uint16_t color = psbt_owner_text(owner, &kp, true, text);
        text_at(5, y, text, color);
    } else {
        psbt_format_path(&kp, text);                // Cyan, on two lines if long
        if (strlen(text) > PSBT_VIEW_LINE_CHARS - 1) {
            (void)memcpy(line, text, PSBT_VIEW_LINE_CHARS - 1);
            line[PSBT_VIEW_LINE_CHARS - 1] = '\0';
            text_at(5, y, line, ST7735_CYAN);
            text_at(5, y + 9, &text[PSBT_VIEW_LINE_CHARS - 1], ST7735_CYAN);
        } else {
            text_at(5, y, text, ST7735_CYAN);
        }
    }
}

// Pages of a parsed PSBT: the flow, each output, each input, the details.
// UP/DOWN change page, BACK leaves (false). When signing, OK goes to the next
// destination not seen yet and, once all were shown, signs (returns true).
// REVIEW PSBT: OK is the next page, nothing is signed.
static bool psbt_viewer(const psbt_t *psbt) {
    char text[16];
    bool can_sign = !psbt_inspect_only;
    uint32_t outs = psbt->output_count, ins = psbt->input_count;
    uint32_t page_count = 2 + outs + ins;
    uint32_t page = 0;
    uint32_t next_dest = can_sign ? psbt_next_destination(psbt, 0) : outs;

    psbt_view_testnet = can_sign ? bip84_testnet : psbt_is_testnet(psbt);
    while (1) {
        black_screen();
        if (page == 0) {
            psbt_view_flow(psbt);
        } else if (page <= outs) {
            psbt_view_output(psbt, page - 1);
            if (page - 1 == next_dest) { next_dest = psbt_next_destination(psbt, page); }
        } else if (page <= outs + ins) {
            psbt_view_input(psbt, page - 1 - outs);
        } else {
            psbt_view_details(psbt);
        }
        if (page > 0) {
            // Left of the grid: 10 characters; a PSBT of 100 pages or more (up to about
            // 200 outputs fit 8,750 bytes) drops the word (test/ui/text_fit.py)
            (void)fmt(text, page_count >= 100 ? "%u/%u" : "PAGE %u/%u", (uint32_t)(page + 1), (uint32_t)page_count);
            text_at(1, 117, text, ST7735_CYAN);
        }
        grid_pager((can_sign && next_dest >= outs) ? "SIGN" : "NEXT");

        int key = psbt_wait_key();
        if (key == BACK_BT || (key == OK_BT && can_sign && next_dest >= outs)) {
            while (BT1 == 0 || BT_OK == 0) { SYS_Tasks(); }     // Do not let the key reach the next screen
            return key == OK_BT;
        }
        if (key == OK_BT) {
            page = can_sign ? 1 + next_dest : (page + 1) % page_count;
        } else if (key == DOWN_BT) {
            page = (page + 1) % page_count;
        } else if (key == UP_BT) {
            page = (page == 0) ? page_count - 1 : page - 1;
        }
    }
}

// Parses a PSBT and pages through it (see psbt_viewer); shows the reason if
// it does not parse. Returns true to sign.
static bool show_psbt_details(const uint8_t *data, uint32_t len) {
    psbt_t psbt;
    psbt_status_t status = psbt_parse(data, len, &psbt);

    if (status != PSBT_OK) {
        char reason[24];
        (void)strcpy(reason, psbt_status_name(status));   // drawtext() takes a non-const string
        black_screen();
        draw_title("PSBT PARSE ERROR", ST7735_RED);
        text_at(5, 20, reason, ST7735_WHITE);
        grid_back_only();
        wait_back_released();   // Release the key that opened us
        while (BT1 == 1) { app_tasks(); }
        return false;
    }
    return psbt_viewer(&psbt);
}

// ============================================================================
// PSBT from SD card: file picker and loader (binary .PSB or base64 .TXT)
// ============================================================================

#define PSBT_SD_LIST_ROWS 9

static void psbt_review_and_sign(uint8_t *buf, uint32_t len, uint32_t capacity);
static const char *const psbt_sd_exts[] = {"PSBT", "PSB", "TXT"};    // .PSB: an 8.3 alias
// File the PSBT came from ("" from a QR): it names the signed file
static char psbt_source_name[SD_FILES_NAME_LEN];
static bool sd_marker_valid(const uint8_t *b);

// Waits until no key is held, then for OK, BACK, UP or DOWN
static int psbt_wait_key(void) {
    led_done();                     // Waiting for the user: nothing running
    const uint8_t keys = KEY_BIT_OK | KEY_BIT_BACK | KEY_BIT_UP | KEY_BIT_DOWN;
    while (keys_down() & keys) { SYS_Tasks(); }
    delay_ms(30);
    uint8_t down;
    do {
        while (!(keys_down() & keys)) { app_tasks(); }
        delay_ms(30);
        down = keys_down() & keys;
    } while (!down);
    if (down & KEY_BIT_BACK) { return BACK_BT; }
    if (down & KEY_BIT_OK) { return OK_BT; }
    return (down & KEY_BIT_UP) ? UP_BT : DOWN_BT;
}

static void psbt_sd_message(char *title, char *detail) {
    black_screen();
    draw_title(title, ST7735_RED);
    text_at(5, 20, detail, ST7735_WHITE);
    grid_OK_back();                 // Either key goes back
    psbt_wait_key();
}

// Reads file 'name' (file_size bytes) into buf. Binary PSBTs are copied as
// they are; base64 text is decoded on the fly. Returns the PSBT length, or 0
// with a reason in err (at least 24 chars).
static uint32_t psbt_sd_load(const char *name, uint32_t file_size, uint8_t *buf, uint32_t buf_size, char *err) {
    char chunk[64];
    uint32_t len = 0;
    int32_t got;

    if (!sd_files_open(name)) {
        (void)strcpy(err, "CANNOT OPEN FILE");
        return 0;
    }
    got = sd_files_read(chunk, sizeof(chunk));
    if (got <= 0) {
        (void)strcpy(err, (got < 0) ? "SD READ ERROR" : "EMPTY FILE");
        return 0;
    }

    // Binary: the file is the PSBT itself
    if (got >= 5 && memcmp(chunk, "psbt\xff", 5) == 0) {
        if (file_size > buf_size) {
            (void)strcpy(err, "PSBT TOO BIG");
            return 0;
        }
        (void)memcpy(buf, chunk, (uint32_t)got);
        len = (uint32_t)got;
        while ((got = sd_files_read(&buf[len], buf_size - len)) > 0) { len += (uint32_t)got; }
        if (got < 0) {
            (void)strcpy(err, "SD READ ERROR");
            return 0;
        }
        return len;
    }

    // Base64 text, possibly after a UTF-8 BOM and whitespace
    uint32_t start = 0;
    if (got >= 3 && (uint8_t)chunk[0] == 0xEF && (uint8_t)chunk[1] == 0xBB && (uint8_t)chunk[2] == 0xBF) { start = 3; }
    while (start < (uint32_t)got && (chunk[start] == ' ' || chunk[start] == '\r' || chunk[start] == '\n')) { start++; }
    if ((uint32_t)got - start < 7 || memcmp(&chunk[start], "cHNidP8", 7) != 0) {
        (void)strcpy(err, "NOT A PSBT FILE");
        return 0;
    }

    psbt_base64_t b64;
    psbt_base64_init(&b64);
    bool ok = psbt_base64_feed(&b64, &chunk[start], (uint32_t)got - start, buf, buf_size, &len);
    while (ok && (got = sd_files_read(chunk, sizeof(chunk))) > 0) {
        ok = psbt_base64_feed(&b64, chunk, (uint32_t)got, buf, buf_size, &len);
    }
    if (got < 0) {
        (void)strcpy(err, "SD READ ERROR");
        return 0;
    }
    if (!ok || !psbt_base64_finish(&b64)) {
        (void)strcpy(err, (len >= buf_size) ? "PSBT TOO BIG" : "BAD BASE64 TEXT");
        return 0;
    }
    return len;
}

// One row of the SD file list (position 'index', directory entry 'entry'):
// name and size, orange when selected. False if the card cannot be read.
static bool sd_pick_row(uint32_t index, uint32_t entry, uint32_t first, bool selected,
                        const char *const *exts, uint32_t ext_count, char *name, uint32_t *size) {
    char line[32];
    char num[12];
    if (!sd_files_find(entry, exts, ext_count, name, size)) { return false; }
    fast_itoa(*size, num);
    size_t room = 25 - 1 - strlen(num) - 1;         // Name, space, size, "B" in 25 characters
    size_t n = strlen(name);
    if (n > room) {                                 // Cut, with ".." to show it
        (void)memcpy(line, name, room - 2);
        (void)memcpy(&line[room - 2], "..", 3);
    } else {
        (void)strcpy(line, name);
    }
    (void)strcat(line, " ");
    (void)strcat(line, num);
    (void)strcat(line, "B");
    text_at(5, 14 + (int)(index - first) * 10, line, selected ? ST7735_ORANGE : ST7735_WHITE);
    return true;
}

// Lists the files of the SD root with one of 'exts', with their sizes, in
// alphabetical order (case ignored). UP/DOWN move (repeating while held), LEFT/RIGHT change page
// (PAG- / PAG+, shown only when there is one), OK picks the file (name,
// size and *sel set, true), BACK returns false. No card, no file and a card
// taken out while the list is shown are explained on screen.
static bool sd_pick_file(const char *title, const char *none_title, const char *none_detail,
                         const char *const *exts, uint32_t ext_count,
                         uint32_t *sel, char *name, uint32_t *size) {
    char line[32];
    char text[24];
    char prev[SD_FILES_NAME_LEN];
    uint8_t order[99];                      // Directory entry of each position, sorted by name
    uint32_t count = 0;
    bool more = false;                      // Files left out: past entry 98, or over 99 files

    black_screen();
    draw_title("READING SD CARD...", ST7735_CYAN);
    if (!sd_files_mount()) {
        psbt_sd_message("SD CARD ERROR", "NO CARD OR NOT FAT16/32");
        return false;
    }
    // One pass per file: the next name after the previous one. A file whose
    // entry does not fit a byte of 'order' is skipped, not the end (audit R5)
    prev[0] = '\0';
    int32_t prev_entry = -1;
    while (1) {
        int32_t entry = sd_files_next_sorted(prev[0] ? prev : NULL, prev_entry, exts, ext_count, name);
        if (entry < 0) { break; }
        if (count == sizeof(order)) { more = true; break; }
        (void)memcpy(prev, name, SD_FILES_NAME_LEN);
        prev_entry = entry;
        if (entry >= (int32_t)sizeof(order)) { more = true; continue; }
        order[count++] = (uint8_t)entry;
    }
    if (count == 0) {
        (void)strcpy(line, none_title);
        (void)strcpy(text, none_detail);
        psbt_sd_message(line, text);
        return false;
    }
    if (*sel >= count) { *sel = 0; }

    // Title and grid once; then only what changes (no flicker): a new page
    // redraws the list, a move inside the page only the two rows involved
    uint32_t shown_first = 0xFFFFFFFFu;     // Page on screen (none yet)
    uint32_t shown_sel = *sel;
    while (1) {
        if (shown_first == 0xFFFFFFFFu) {
            black_screen();
            (void)strcpy(text, title);
            draw_title(text, ST7735_LIGHTGREY);
            grid_menu2();
            if (more) {                     // Left of the grid, as the raw dice note
                text_lines(1, 107, 10, "MORE FILES\nNOT SHOWN", ST7735_YELLOW);
            }
        }
        uint32_t first = *sel - *sel % PSBT_SD_LIST_ROWS;
        bool ok = true;
        if (first != shown_first) {
            rectan(0, 14, 159, 11 + PSBT_SD_LIST_ROWS * 10, ST7735_BLACK);    // Rows only (last ends at y 101): the grid starts at y 105
            for (uint32_t i = 0; ok && i < PSBT_SD_LIST_ROWS && first + i < count; i++) {
                ok = sd_pick_row(first + i, order[first + i], first, first + i == *sel, exts, ext_count, name, size);
            }
            grid_page_keys(first > 0, first + PSBT_SD_LIST_ROWS < count);
            shown_first = first;
        } else if (*sel != shown_sel) {
            ok = sd_pick_row(shown_sel, order[shown_sel], first, false, exts, ext_count, name, size) &&
                 sd_pick_row(*sel, order[*sel], first, true, exts, ext_count, name, size);
        }
        shown_sel = *sel;

        int key = ok ? wait_any_key() : NONE;       // All six keys; UP / DOWN repeat while held
        if (key == BACK_BT) { return false; }
        if (key == UP_BT) {
            *sel = (*sel == 0) ? count - 1 : *sel - 1;
        } else if (key == DOWN_BT) {
            *sel = (*sel + 1) % count;
        } else if (key == LEFT_BT || key == RIGHT_BT) {
            // Page by page as the seed slots, same row; the last page may be shorter
            if (key == LEFT_BT && first > 0) {
                *sel -= PSBT_SD_LIST_ROWS;
            } else if (key == RIGHT_BT && first + PSBT_SD_LIST_ROWS < count) {
                *sel += PSBT_SD_LIST_ROWS;
                if (*sel >= count) { *sel = count - 1; }
            }
        } else if (ok && sd_files_find(order[*sel], exts, ext_count, name, size)) {
            if (strchr(name, '?') != NULL) {
                black_screen();
                draw_title("UNSUPPORTED FILE NAME", ST7735_RED);
                text_lines(5, 25, 10, "THIS NAME HAS NON-ASCII\nCHARACTERS (SHOWN AS ?).", ST7735_WHITE);
                text_lines(5, 53, 10, "RENAME THE FILE ON A PC\nUSING ONLY A-Z, 0-9 AND\nSTANDARD SYMBOLS", ST7735_WHITE);
                grid_OK_back();
                psbt_wait_key();
                shown_first = 0xFFFFFFFFu;
                continue;
            }
            return true;
        } else if (!ok || key == OK_BT) {
            // The card no longer answers: taken out or changed
            psbt_sd_message("SD CARD ERROR", "CARD REMOVED OR CHANGED");
            return false;
        }
    }
}

// Lists .PSB/.TXT files in the SD root and shows the selected PSBT.
// OK = open, UP/DOWN = move, BACK = exit.
static void load_psbt_from_sd(void) {
    char name[SD_FILES_NAME_LEN];
    char err[24];
    uint32_t size, sel = 0;

    while (sd_pick_file("SELECT PSBT FILE", "NO PSBT FILES", "NEED .PSBT OR .TXT FILE",
                        psbt_sd_exts, 3, &sel, name, &size)) {
        black_screen();
        draw_title("LOADING PSBT...", ST7735_CYAN);
        uint32_t buf_size;
        uint8_t *buf = fountain_scratch_buffer(&buf_size);
        uint32_t len = psbt_sd_load(name, size, buf, buf_size, err);
        if (len == 0) {
            psbt_sd_message("LOAD ERROR", err);
        } else {
            (void)strcpy(psbt_source_name, name);
            psbt_review_and_sign(buf, len, buf_size);
        }
    }
    wait_back_released();   // Do not let BACK reach the menu state machine
}

// ============================================================================
// Multisig wallet descriptor import
// ============================================================================

static const char *const desc_sd_exts[] = {"TXT"};

// Shows a parsed wallet before loading it: policy, checksum, cosigner
// fingerprints (ours in green) and its first receive address, to compare
// with the wallet software. Returns true on OK, false on BACK.
static bool desc_review(const desc_wallet_t *w, int mine, const char *ok_label) {
    char line[32];
    char addr[76];

    black_screen();
    draw_net_title("MULTISIG WALLET", w->testnet);
    text_at(5, 17, "DERIVING ADDRESS...", ST7735_CYAN);
    key_progress_phase("RECEIVE ADDRESS 0", (uint8_t)(2u * w->key_count));     // Rule 4: bar and LED
    led_busy();
    address_step = key_progress_step;
    bool addr_ok = ms_wallet_address(w, 0, 0, addr, sizeof(addr));
    address_step = NULL;
    led_done();
    rectan(0, 15, 159, 127, ST7735_BLACK);

    fast_itoa(w->threshold, line);
    (void)strcat(line, " OF ");
    strcat_num(line, w->key_count);
    (void)strcat(line, w->sorted ? " SORTEDMULTI" : " MULTI");
    if (w->nested) { (void)strcat(line, " SH"); }
    text_at(5, 17, line, ST7735_WHITE);
    text_at(5, 27, w->has_checksum ? "CHECKSUM OK" : "NO CHECKSUM",
             w->has_checksum ? ST7735_GREEN : ST7735_YELLOW);
    for (int i = 0; i < w->key_count; i++) {
        psbt_format_fingerprint(desc_key_fingerprint(&w->keys[i]), line);
        text_at(1 + (i % 3) * 54, 39 + (i / 3) * 8, line, (i == mine) ? ST7735_GREEN : ST7735_WHITE);
    }
    if (!addr_ok) {
        text_at(5, 64, "BAD COSIGNER KEY", ST7735_RED);
        grid_back_only();
        while (psbt_wait_key() != BACK_BT) {}
        return false;
    }
    text_at(5, 64, "RECEIVE 0, COMPARE:", ST7735_CYAN);
    draw_bip84_wrapped_text(addr, 5, 74, PSBT_VIEW_LINE_CHARS, 3);   // Ends at y 99, clear of the grid
    grid_confirm(ok_label);

    int key;
    do {
        key = psbt_wait_key();
    } while (key != OK_BT && key != BACK_BT);
    return key == OK_BT;
}

// IMPORT DESCRIPTOR: reads a descriptor or Coldcard setup file (.TXT) from
// the SD card, checks that this seed's multisig key at the current account
// is one of the cosigners, shows it and loads it on OK. Not inlined: the
// parsed copy lives on the stack only during the call.
static void descriptor_check_and_load(const desc_wallet_t *w);
static void config_apply(uint32_t account, bool multi, uint8_t script, bool testnet);
static bool config_switch_ask(const char *subject, uint32_t account, bool multi, uint8_t script, bool testnet);

// EXPORT DESCRIPTOR (multisig ADDRESSES, active descriptor): the loaded wallet
// as an output descriptor text file on a file card, the same text as the file
// it was imported from when that was a BIP389 descriptor (desc_format()), named
// after its policy and checksum, e.g. multisig-2of3-rkn9x0sf.txt ("-test" on
// testnet), through the confirmation, write and read back of sd_save_file().
// Public data only: the cosigner xpubs. In the fountain buffer while it is saved.
static __attribute__((noinline)) void export_descriptor_to_sd(void) {
    uint32_t size;
    char *text = (char *)fountain_scratch_buffer(&size);
    char stem[40];

    uint32_t n = desc_format(&ms_wallet, text, DESC_FORMAT_CAP, base58_encode_check);
    if (n == 0) {                           // A vault entry saved before the xpub data was kept
        psbt_sd_message("CANNOT EXPORT", "IMPORT IT AGAIN FROM SD");
        return;
    }
    // The checksum, as wallets show it
    (void)fmt(stem, "multisig-%uof%u-%s", (uint32_t)ms_wallet.threshold, (uint32_t)ms_wallet.key_count, &text[n - 8]);
    if (ms_wallet.testnet) { (void)strcat(stem, "-test"); }
    text[n++] = '\n';
    sd_save_file((const uint8_t *)text, n, stem, "DESCRIPTOR", "EXPORT DESCRIPTOR");
    memzero(text, DESC_FORMAT_CAP);
}

static __attribute__((noinline)) void import_descriptor_from_sd(void) {
    char name[SD_FILES_NAME_LEN];
    char text[24];
    uint32_t size, sel = 0;
    int32_t got;
    desc_wallet_t w;

    if (!sd_pick_file("SELECT DESCRIPTOR", "NO TEXT FILES", "NEED A .TXT FILE",
                      desc_sd_exts, 1, &sel, name, &size)) {
        wait_back_released();
        return;
    }
    black_screen();
    draw_title("READING DESCRIPTOR", ST7735_CYAN);
    uint32_t buf_size, len = 0;
    char *buf = (char *)fountain_scratch_buffer(&buf_size);
    if (size >= buf_size) {
        psbt_sd_message("LOAD ERROR", "FILE TOO BIG");
        return;
    }
    if (!sd_files_open(name)) {
        psbt_sd_message("LOAD ERROR", "CANNOT OPEN FILE");
        return;
    }
    while ((got = sd_files_read(&buf[len], buf_size - len)) > 0) { len += (uint32_t)got; }
    if (got < 0) {
        psbt_sd_message("LOAD ERROR", "SD READ ERROR");
        return;
    }

    desc_result_t r = desc_parse(buf, len, &w);
    if (r != DESC_OK) {
        (void)strcpy(text, desc_error_text(r));
        psbt_sd_message("DESCRIPTOR REFUSED", text);
        return;
    }
    descriptor_check_and_load(&w);
    memzero(&w, sizeof(w));
}

// Offers to switch the wallet config to the one a descriptor needs (multisig,
// the same account unless given): true switched, false BACK
static bool descriptor_switch(uint32_t account, uint8_t script, bool testnet) {
    if (!config_switch_ask("THIS DESCRIPTOR IS FOR", account, true, script, testnet)) { return false; }
    config_apply(account, true, script, testnet);
    return true;
}

// Checks that this seed's multisig key at the current account is one of the
// cosigners of a parsed wallet and shows it for review: true if OK (labelled
// 'ok_label') was pressed. Any refusal is explained on screen. With
// 'may_switch' (loading it in multisig mode), a descriptor of another
// network, script type or account is offered a switch of the wallet config
// to it first (not while another descriptor is loaded, which sets the
// network and the script type, as in CONFIG).
static bool descriptor_check(const desc_wallet_t *w, const char *ok_label, bool may_switch) {
    char text[24];

    // None of the keys has our master fingerprint: not a wallet of this seed,
    // refused before any switch of the config is offered for it
    // The account of our key in the descriptor goes in the same switch as the
    // network and the script type, so the user is asked once
    bool ours = false;
    uint32_t its_account = bip84_account_index;
    for (int i = 0; i < w->key_count; i++) {
        const desc_key_t *k = &w->keys[i];
        if (desc_key_fingerprint(k) != bip84_master_fingerprint) { continue; }
        ours = true;
        // Only a hardened account step: m/48'/coin'/n/.. is no account this seed has (audit Carbon SM-NEW-06)
        if (k->origin_len == 4 && k->origin[0] == (48 | 0x80000000u) && (k->origin[2] & 0x80000000u) != 0u) {
            its_account = k->origin[2] & 0x7FFFFFFFu;
        }
    }
    if (!ours || its_account > BIP84_ACCOUNT_MAX) {     // The account: up to 10 digits (audit IND-H5)
        psbt_sd_message("DESCRIPTOR REFUSED", ours ? ACCOUNT_OVER_TEXT : "MY KEY IS NOT IN IT");
        return false;
    }

    for (uint8_t n = 0;; n++) {
        bool can_switch = may_switch && bip84_multisig_mode && n < 3;
        // The network and the script type of the descriptor must be the ones chosen in CONFIG
        if (w->testnet != bip84_testnet || w->nested != single_nested()) {
            if (can_switch && !ms_wallet_sets_config(bip84_account_index)) {     // Not while one sets them (AUD-L2)
                if (descriptor_switch(its_account, w->nested ? SCRIPT_NESTED : SCRIPT_NATIVE, w->testnet)) { continue; }
                return false;
            }
            if (w->testnet != bip84_testnet) {
                psbt_sd_message("DESCRIPTOR REFUSED", w->testnet ? "SWITCH TO TESTNET" : "SWITCH TO MAINNET");
            } else {
                psbt_sd_message("DESCRIPTOR REFUSED", w->nested ? "SWITCH TO NESTED SEGWIT" : "SWITCH TO NATIVE SEGWIT");
            }
            return false;
        }

        // Our cosigner key: the xpub of m/48'/0'/account'/2' (1' nested, m/48'/1' testnet) of this seed
        int mine = -1, mine_fp = -1;
        for (int i = 0; i < w->key_count; i++) {
            if (memcmp(w->keys[i].public_key, ms_account_node.public_key, 33) == 0 &&
                memcmp(w->keys[i].chain_code, ms_account_node.chain_code, 32) == 0) {
                mine = i;
            } else if (desc_key_fingerprint(&w->keys[i]) == bip84_master_fingerprint) {
                mine_fp = i;
            }
        }
        if (mine >= 0) { return desc_review(w, mine, ok_label); }

        const desc_key_t *k = (mine_fp >= 0) ? &w->keys[mine_fp] : NULL;
        if (k != NULL && k->origin_len == 4 && k->origin[0] == (48 | 0x80000000u) &&
            k->origin[1] == (coin_type() | 0x80000000u) && k->origin[3] == (ms_script_index() | 0x80000000u) &&
            (k->origin[2] & 0x80000000u) != 0u && (k->origin[2] & 0x7FFFFFFFu) != bip84_account_index) {
            // The account comes from the descriptor: up to 10 digits (audit IND-H5)
            uint32_t account = k->origin[2] & 0x7FFFFFFFu;
            if (account > BIP84_ACCOUNT_MAX) {
                (void)strcpy(text, ACCOUNT_OVER_TEXT);
            } else if (can_switch) {
                if (descriptor_switch(account, bip84_script, bip84_testnet)) { continue; }
                return false;
            } else {
                (void)fmt(text, "SWITCH TO ACCOUNT %u", (uint32_t)account);
            }
        } else {
            // Our fingerprint with another key: usually another passphrase
            (void)strcpy(text, (k != NULL) ? "MY KEY DOES NOT MATCH" : "MY KEY IS NOT IN IT");
        }
        psbt_sd_message("DESCRIPTOR REFUSED", text);
        return false;
    }
}

// The same check and review, then OK makes it the active multisig wallet
static void descriptor_check_and_load(const desc_wallet_t *w) {
    if (descriptor_check(w, "LOAD", true)) {
        ms_wallet = *w;
        ms_wallet_loaded = true;
        ms_wallet_loads++;
        (void)memcpy(ms_wallet_seed_tag, bip84_seed_tag, sizeof(ms_wallet_seed_tag));
        ms_wallet_account = bip84_account_index;
        black_screen();
        draw_title("DESCRIPTOR LOADED", ST7735_GREEN);
        text_lines(5, 25, 10, "MULTISIG CHANGE IS NOW\nCHECKED AGAINST ALL\nCOSIGNER KEYS.", ST7735_WHITE);
        text_lines(5, 65, 10, "KEPT UNTIL THE SEED\nIS UNLOADED", ST7735_WHITE);
        grid_OK_back();
        psbt_wait_key();
    }
    while (BT1 == 0 || BT_OK == 0) { SYS_Tasks(); }
}

// ============================================================================
// PSBT export as an animated "ur:crypto-psbt" QR code
// ============================================================================

#define UR_QR_VERSION       8       // 49x49 modules: 98 px tall at scale 2
#define UR_QR_SCALE         2
#define UR_QR_MAX_FRAGMENT  100     // Bytes per frame; the text fits version 8, ECC L
#define UR_FRAME_DELAY_MS   150

// Loops over the UR parts of a PSBT until BACK is pressed. The parts are
// built one at a time on the stack, so RAM use does not depend on the PSBT.
// With a type the data is that UR's CBOR (crypto-output), not a PSBT.
static void show_ur_animated_qr(const char *type, const uint8_t *psbt, uint32_t len) {
    ur_encoder_t ur;
    char part[UR_PART_MAX_CHARS(UR_QR_MAX_FRAGMENT) + 1];
    char label[12];
    uint32_t seq = 1;

    if (!ur_encoder_init_type(&ur, type ? type : "CRYPTO-PSBT", psbt, len, type == NULL, UR_QR_MAX_FRAGMENT)) {
        psbt_sd_message("QR EXPORT ERROR", "PSBT TOO BIG OR EMPTY");
        return;
    }

    wait_back_released();   // Release the key that opened us
    white_screen();
    while (1) {
        if (ur_encoder_part(&ur, seq, part, sizeof(part)) == 0 ||
            !draw_qr_frame(part, UR_QR_VERSION, UR_QR_SCALE)) {
            psbt_sd_message("QR EXPORT ERROR", "FRAME DOES NOT FIT");
            return;
        }

        // Part counter in the left margin
        fast_itoa(seq, label);
        (void)strcat(label, "/");
        strcat_num(label, ur.seq_len);
        rectan(0, 56, 29, 66, WHITE);
        drawtext(1, 58, label, ST7735_BLACK, ST7735_WHITE, 1);

        for (uint32_t t = 0; t < UR_FRAME_DELAY_MS / 10; t++) {
            if (BT1 == 0) { break; }
            delay_ms(10);
            app_tasks();
        }
        if (BT1 == 0) { break; }
        seq = (seq % ur.seq_len) + 1;
    }
    wait_back_released();   // Do not let BACK reach the menu state machine
}

// ============================================================================
// PSBT signing: safety checks, confirmation, signatures and QR export
// ============================================================================

#define PSBT_CHANGE_LOOKAHEAD 100       // Ours above the highest index of the inputs + this is flagged
#define PSBT_CHANGE_INDEX_CAP 1000000u  // Change at this index or more is flagged whatever the inputs
#define PSBT_HIGH_FEE_OF_SENT   4       // Fee over 1/4 of what is sent (change excluded)
#define PSBT_HIGH_FEE_OF_INPUTS 10      // Fee of at least 1/10 of the inputs
#define PSBT_HIGH_FEE_RATE      1000u   // Fee over 1,000 sat/vB, whatever the amounts (audit OP-04)

typedef struct {
    uint32_t signable;          // Our verified inputs without a signature yet
    uint32_t already_signed;    // Our inputs that already carry a signature
    uint32_t foreign;           // Inputs of other keys (cosigners, other wallets)
    uint32_t other_mode;        // Ours, but for the other single/multi sig mode
    uint32_t other_script;      // Ours, of another script type (native / nested segwit, taproot)
    const char *switch_text;    // Which one, as the refusal names it
    uint32_t other_account;     // Ours, but for another account index
    uint32_t other_account_index;
    char refuse_text[24];       // Built refusal reason (refuse points here)
    uint64_t send;              // Outputs that do not come back to us
    uint64_t change;            // Outputs verified as ours
    uint64_t fee;
    const char *refuse;         // Reason not to sign, NULL if signing is allowed
    bool amounts_unverified;    // Some input amount is not committed by a txid
    bool high_change_index;
    bool change_shown;          // change_chain / change_index: the change path shown (F-003)
    uint32_t change_chain;
    uint32_t change_index;      // The highest index of our verified change outputs
    bool change_unverified;     // Multisig change without a descriptor: counted as sent
    bool high_fee;              // Fee over PSBT_HIGH_FEE_* of what is spent or sent
    bool burns;                 // An OP_RETURN output carries an amount
    bool nonstandard;           // An output script of no known type (audit IND-M8)
    bool other_mode_out;        // An output to our key of the other mode (audit S3)
    uint8_t switch_kind;        // What switching the wallet config would fix (PSBT_SWITCH_*)
    bool switch_multi;          // PSBT_SWITCH_CONFIG: the config of the first input
    uint8_t switch_script;      // that is ours under another mode, script or account
    uint32_t switch_account;
} psbt_sign_plan_t;

#define PSBT_SWITCH_NONE    0
#define PSBT_SWITCH_NETWORK 1   // The other network: every key path is of it
#define PSBT_SWITCH_CONFIG  2   // Mode, script type and account of switch_*

// Coin type 'coin' (0' mainnet, 1' testnet/signet) in a BIP44-style path:
// m/44', 49', 84', 86' or 48' then the coin type
static bool psbt_keypath_has_coin(const psbt_keypath_t *kp, uint32_t coin) {
    if (kp->path_len < 2) { return false; }     // No element read past the path (audit IND-H5)
    uint32_t purpose = psbt_path_element(kp, 0);
    return psbt_path_element(kp, 1) == (coin | PSBT_HARDENED) &&
           (purpose == (44 | PSBT_HARDENED) || purpose == (49 | PSBT_HARDENED) || purpose == (84 | PSBT_HARDENED) ||
            purpose == (86 | PSBT_HARDENED) || purpose == (48 | PSBT_HARDENED));
}

// Some key path of the PSBT (inputs, outputs, global xpubs) has coin type 'coin'
static bool psbt_has_coin(const psbt_t *psbt, uint32_t coin) {
    psbt_keypath_t kp;
    for (uint32_t i = 0; i < psbt->input_count; i++) {
        for (uint32_t n = 0; psbt_input_keypath(psbt, i, n, &kp); n++) {
            if (psbt_keypath_has_coin(&kp, coin)) { return true; }
        }
    }
    for (uint32_t o = 0; o < psbt->output_count; o++) {
        for (uint32_t n = 0; psbt_output_keypath(psbt, o, n, &kp); n++) {
            if (psbt_keypath_has_coin(&kp, coin)) { return true; }
        }
    }
    for (uint32_t n = 0; psbt_global_xpub(psbt, n, &kp); n++) {
        if (psbt_keypath_has_coin(&kp, coin)) { return true; }
    }
    return false;
}

// REVIEW PSBT has no wallet: the network of its key paths (mainnet without any)
static bool psbt_is_testnet(const psbt_t *psbt) {
    return psbt_has_coin(psbt, 1);
}

// Progress screen for long PSBT operations (Rule 4): a title, what is being
// done right now and the same green bar as the key derivation
static void psbt_progress_begin(const char *title) {
    char text[24];
    (void)strcpy(text, title);
    black_screen();
    draw_title(text, ST7735_LIGHTGREY);
    rectan(9, 120, 151, 125, WHITE);
}

// Redraws the step lines (any may be NULL) and moves the bar to done/total.
// what: e.g. "INPUT 2 OF 3"; detail: e.g. a derivation path; step: the action.
// One line of the progress screen, padded with spaces to the screen width so
// it covers the previous text without clearing it first (no flicker)
static void progress_line(int y, const char *s) {
    char text[PSBT_VIEW_LINE_CHARS];
    size_t n = (s != NULL) ? strlen(s) : 0;
    if (n > sizeof(text) - 1) { n = sizeof(text) - 1; }
    (void)memset(text, ' ', sizeof(text) - 1);
    if (n > 0) { (void)memcpy(text, s, n); }
    text[sizeof(text) - 1] = '\0';
    text_at(5, y, text, ST7735_CYAN);
}

static void psbt_progress_step(const char *what, const char *detail, const char *step,
                               uint32_t done, uint32_t total) {
    static uint32_t detail_hash;            // Detail on screen (FNV-1a), redrawn only when it changes
    uint32_t h = 2166136261u;
    char text[PSBT_PATH_STR_LEN];

    progress_line(25, what);
    for (const char *c = (detail != NULL) ? detail : ""; *c; c++) { h = (h ^ (uint8_t)*c) * 16777619u; }
    if (done == 0 || h != detail_hash) {    // First step of a flow, or a new path
        detail_hash = h;
        rectan(0, 35, 159, 56, BLACK);
        if (detail != NULL) {
            (void)strcpy(text, detail);
            draw_bip84_wrapped_text(text, 5, 37, PSBT_VIEW_LINE_CHARS, 2);
        }
    }
    progress_line(62, step);
    if (done >= total) { led_done(); } else { led_busy(); }
    uint32_t fill = (total > 0) ? (140u * done) / total : 0;
    if (fill > 0) { rectan(10, 121, 10 + fill, 124, ST7735_GREEN); }
}

// "INPUT 2 OF 3" style label
static void psbt_count_label(const char *kind, uint32_t index, uint32_t count, char *out) {
    (void)fmt(out, "%s%u OF %u", kind, (uint32_t)(index + 1), (uint32_t)count);
}

// Decides whether the PSBT may be signed and gathers what the user confirms
static void psbt_plan_signing(const psbt_t *psbt, psbt_sign_plan_t *plan) {
    psbt_input_t in;
    psbt_output_t out;
    psbt_keypath_t kp;

    (void)memset(plan, 0, sizeof(*plan));
    psbt_checked.valid = false;
    if (!bip84_account_cached) {
        plan->refuse = "SEED NOT LOADED";
        return;
    }
    // A key path of the other network: its addresses and change would be
    // shown in the wrong form (a PSBT with both is refused either way)
    if (psbt_has_coin(psbt, bip84_testnet ? 0 : 1)) {
        plan->refuse = bip84_testnet ? "SWITCH TO MAINNET" : "SWITCH TO TESTNET";
        // A switch helps only if no key path is of this network too, and not
        // while a multisig descriptor sets the network (as in CONFIG)
        if (!psbt_has_coin(psbt, bip84_testnet ? 1 : 0) && !(bip84_multisig_mode && ms_wallet_loaded)) {
            plan->switch_kind = PSBT_SWITCH_NETWORK;
        }
        return;
    }
    // The same outpoint twice: no node takes it, and its amount would count
    // twice in the fee (AI audit 2026-12-20, F-008)
    if (psbt_has_duplicate_input(psbt)) {
        plan->refuse = "DUPLICATE INPUT";
        return;
    }
    if (!psbt_get_fee(psbt, &plan->fee)) {
        // The specific reason when an input's previous tx contradicts it
        plan->refuse = "FEE UNKNOWN";
        psbt_input_t in;
        for (uint32_t i = 0; i < psbt->input_count; i++) {
            if (psbt_get_input(psbt, i, &in) && in.utxo_conflict) { plan->refuse = "PREV TX MISMATCH"; }
        }
        return;
    }

    uint32_t checks = psbt->input_count + psbt->output_count;
    char label[24];
    bool other_type = false;                    // An input of a script type we do not sign
    bool target_set = false;                    // switch_* hold the config of an input
    uint32_t max_index = 0;                     // Highest address index among our inputs
    uint32_t max_branch[2] = {0, 0};            // Highest index of those on each branch, receive and change (F-003)
    bool on_branch[2] = {false, false};         // One of our inputs is on that branch

    for (uint32_t i = 0; i < psbt->input_count; i++) {
        (void)memset(&kp, 0, sizeof(kp));             // An input without derivation leaves it empty
        psbt_count_label("INPUT ", i, psbt->input_count, label);
        psbt_progress_step(label, NULL, "PREV TX, AMOUNT, KEYS", i, checks);
        if (!psbt_get_input(psbt, i, &in)) {
            plan->refuse = "PSBT READ ERROR";
            return;
        }
        // A full previous tx must hash to the outpoint: otherwise its amount is a
        // lie; and it must have the output spent, as WITNESS_UTXO says (IND-M9)
        if (in.prev_tx != NULL && (in.utxo_conflict || !psbt_prev_tx_matches(&in))) {
            plan->refuse = "PREV TX MISMATCH";
            return;
        }
        // Verified only when the amount was read from that previous tx: with an
        // output index past its outputs, the amount comes from WITNESS_UTXO (audit R1)
        bool amount_verified = in.has_amount && !in.amount_from_witness;
        if (!amount_verified) { plan->amounts_unverified = true; }      // Cleared below for taproot

        psbt_owner_t owner = psbt_check_owner(psbt, true, i, in.script, in.script_len,
                                              in.witness_script, in.witness_script_len, &kp);
        if (i < PSBT_OWNER_CACHE) { psbt_checked.in[i] = (uint8_t)owner; }
        if (owner == PSBT_OWNER_MISMATCH) {
            // A plain P2SH (its redeem script not OP_0 <20 or 32 bytes>) is a type
            // this firmware never signs: say so rather than blame the key
            bool plain_p2sh = psbt_script_type(in.script, in.script_len) == PSBT_SCRIPT_P2SH &&
                              in.redeem_script != NULL &&
                              !(in.redeem_script_len == 22u && in.redeem_script[0] == 0x00u && in.redeem_script[1] == 0x14u) &&
                              !(in.redeem_script_len == 34u && in.redeem_script[0] == 0x00u && in.redeem_script[1] == 0x20u);
            plan->refuse = plain_p2sh ? "TYPE NOT SUPPORTED" : "INPUT KEY MISMATCH";
            return;
        }
        if (owner == PSBT_OWNER_NOT_IN_WALLET) {
            plan->refuse = "INPUT NOT IN WALLET";      // Another wallet's descriptor is loaded
            return;
        }
        uint32_t account = 0;
        bool single_path = psbt_bip84_path(&kp, &account);
        bool multi_path = !single_path && psbt_multisig_path(&kp, &account);
        bool mine = owner == PSBT_OWNER_VERIFIED || owner == PSBT_OWNER_VERIFIED_MULTI;
        if (mine) {
            uint32_t index = psbt_path_element(&kp, multi_path ? 5 : 4);
            if (index > max_index) { max_index = index; }
            uint32_t chain = psbt_path_element(&kp, multi_path ? 4 : 3) & 1u;    // 0 or 1 in a path of ours
            on_branch[chain] = true;
            if (index > max_branch[chain]) { max_branch[chain] = index; }
        }
        psbt_script_type_t type = psbt_script_type(in.script, in.script_len);
        if (!mine && ((owner == PSBT_OWNER_FP_ONLY && !single_path && !multi_path) ||
                      (type != PSBT_SCRIPT_P2WPKH && type != PSBT_SCRIPT_P2WSH && type != PSBT_SCRIPT_P2SH &&
                       type != PSBT_SCRIPT_P2TR && type != PSBT_SCRIPT_P2PKH))) {
            other_type = true;                  // A path or script we do not sign
        }
        if (owner != PSBT_OWNER_FP_ONLY && !mine) {
            plan->foreign++;
        } else if (!single_path && !multi_path) {
            plan->foreign++;                    // Our fingerprint on a path we do not sign
        } else if (multi_path != bip84_multisig_mode || psbt_other_single_script(&kp) ||
                   account != bip84_account_index) {
            if (multi_path != bip84_multisig_mode) {
                plan->other_mode++;
            } else if (psbt_other_single_script(&kp)) {
                plan->other_script++;
                plan->switch_text = psbt_switch_text(&kp);
            } else {
                plan->other_account++;
                plan->other_account_index = account;
            }
            if (!target_set) {                  // The config of the first such input
                target_set = true;
                plan->switch_multi = multi_path;
                plan->switch_script = psbt_path_script(&kp);
                plan->switch_account = account;
            }
        } else if (!mine) {
            plan->foreign++;
        } else if (in.finalized || psbt_input_has_sig_from(psbt, i, kp.key, kp.key_len) ||
                   (kp.key_len == 32 && in.tap_key_sig)) {
            plan->already_signed++;
        } else if (in.has_sighash && in.sighash != PSBT_SIGHASH_ALL &&
                   !(kp.key_len == 32 && in.sighash == PSBT_SIGHASH_DEFAULT)) {
            plan->refuse = "SIGHASH NOT ALL";
            return;
        } else if (single_legacy() && !amount_verified) {
            // A legacy signature does not commit to the amount: unless it was
            // read from the previous tx, the amount and the fee could be anything
            plan->refuse = "LEGACY NEEDS PREV TX";
            return;
        } else if (psbt_input_field_count(psbt, i) >= PSBT_MAP_MAX_ENTRIES) {
            // The signature would be a 65th entry, which no reader takes (IND-M9)
            plan->refuse = "INPUT HAS 64 FIELDS";
            return;
        } else {
            plan->signable++;
        }
    }
    if (plan->signable == 0) {
        // Only these refusals can be fixed by switching to the config of
        // switch_* (the caller offers it): only to an account CONFIG offers,
        // and not to another multisig script type while a descriptor sets it
        if (target_set && plan->switch_account <= BIP84_ACCOUNT_MAX &&
            !(bip84_multisig_mode && ms_wallet_loaded && plan->switch_multi && plan->switch_script != bip84_script)) {
            plan->switch_kind = PSBT_SWITCH_CONFIG;
        }
        if (plan->other_mode > 0) {
            plan->refuse = bip84_multisig_mode ? "SWITCH TO SINGLE SIG" : "SWITCH TO MULTI SIG";
        } else if (plan->other_script > 0) {
            plan->refuse = plan->switch_text;
        } else if (plan->other_account > 0) {
            // The account comes from the PSBT: up to 10 digits, more than the text
            // holds and more than CONFIG offers (audit IND-H5)
            if (plan->other_account_index > BIP84_ACCOUNT_MAX) {
                plan->refuse = ACCOUNT_OVER_TEXT;
            } else {
                char num[12];
                (void)strcpy(plan->refuse_text, "SWITCH TO ACCOUNT ");
                fast_itoa(plan->other_account_index, num);
                (void)strcat(plan->refuse_text, num);
                plan->refuse = plan->refuse_text;
            }
        } else {
            plan->refuse = other_type ? "TYPE NOT SUPPORTED" : "NOTHING TO SIGN";
        }
        return;
    }
    // A taproot signature commits to the amount and script of every input
    // (BIP341): a wrong amount makes it invalid, so no previous tx is needed
    if (single_taproot()) { plan->amounts_unverified = false; }

    for (uint32_t o = 0; o < psbt->output_count; o++) {
        psbt_count_label("OUTPUT ", o, psbt->output_count, label);
        psbt_progress_step(label, NULL, ms_wallet_active() ? "COSIGNER KEYS" : "CHANGE KEYS",
                           psbt->input_count + o, checks);
        if (!psbt_get_output(psbt, o, &out)) {
            plan->refuse = "PSBT READ ERROR";
            return;
        }
        psbt_owner_t owner = psbt_check_owner(psbt, false, o, out.script, out.script_len,
                                              out.witness_script, out.witness_script_len, &kp);
        if (o < PSBT_OWNER_CACHE) { psbt_checked.out[o] = (uint8_t)owner; }
        if (owner == PSBT_OWNER_MISMATCH) {
            plan->refuse = "CHANGE KEY MISMATCH";
            return;
        }
        if (owner == PSBT_OWNER_VERIFIED || owner == PSBT_OWNER_VERIFIED_MULTI) {
            // Every key checked (all the cosigners' for multisig). The index is
            // compared with our inputs on the branch of this output when there
            // is one, otherwise with all our inputs (the index of one branch
            // says little about the other), and never beyond the cap (F-003, OP-09)
            bool multi = owner == PSBT_OWNER_VERIFIED_MULTI;
            uint32_t index = psbt_path_element(&kp, multi ? 5 : 4);
            uint32_t chain = psbt_path_element(&kp, multi ? 4 : 3) & 1u;
            uint32_t base = on_branch[chain] ? max_branch[chain] : max_index;
            plan->change += out.amount;
            if (index > base + PSBT_CHANGE_LOOKAHEAD || index >= PSBT_CHANGE_INDEX_CAP) {
                plan->high_change_index = true;
            }
            if (!plan->change_shown || index > plan->change_index) {
                plan->change_shown = true;
                plan->change_chain = chain;
                plan->change_index = index;
            }
        } else if (owner == PSBT_OWNER_MULTISIG_CHANGE) {
            plan->send += out.amount;
            plan->change_unverified = bip84_multisig_mode;  // In single sig it is not our change (S3)
        } else {
            if (owner == PSBT_OWNER_OTHER_MODE) { plan->other_mode_out = true; }
            plan->send += out.amount;
        }
        psbt_script_type_t out_type = psbt_script_type(out.script, out.script_len);
        if (out.amount > 0 && out_type == PSBT_SCRIPT_OP_RETURN) {
            plan->burns = true;
        }
        if (out_type == PSBT_SCRIPT_UNKNOWN) { plan->nonstandard = true; }

    }
    // Any other input needs its previous tx (audit IND-H7): a segwit v0 signature
    // commits to the amount of its own input only, so a coordinator could lie
    // about the amounts across two signings and raise the fee (CVE-2020-14199),
    // and a legacy one commits to none; with the amount of another party's input
    // unknown, the fee shown would be a guess. After the outputs, so a wrong
    // change key is named first. SIGN WITHOUT PREV TX in SETTINGS (off from the
    // factory) signs anyway, with "AMOUNTS NOT VERIFIED" on the confirmation;
    // the legacy inputs this device signs were refused above in any case, and
    // an input of another party (or one already signed) is treated as in the
    // other modes (audit Neon AUD-M4, decided by the user on 2026-12-17)
    if (plan->amounts_unverified && !prevtx_optional) {
        plan->refuse = "PREVIOUS TX MISSING";
        return;
    }
    plan->high_fee = plan->fee * PSBT_HIGH_FEE_OF_INPUTS >= plan->send + plan->change + plan->fee ||
                     (plan->send > 0 && plan->fee * PSBT_HIGH_FEE_OF_SENT > plan->send) ||
                     plan->fee > (uint64_t)psbt_estimate_vsize(psbt) * PSBT_HIGH_FEE_RATE;
    psbt_checked.high_fee = plan->high_fee;
    psbt_checked.mine_inputs = plan->signable + plan->already_signed;
    psbt_checked.valid = true;                  // The review now shows these results
}

// Shows what leaves the wallet and asks for OK. Returns true to sign.
// Lines 9 px apart from y 14; the last one (y 97) ends above the grid. The
// warnings that matter come first; the plain information only if there is room.
#define CONFIRM_LAST_Y 97

// "YYYY-MM-DD" (UTC) of a Unix time, for a nLockTime given as a date (F-002);
// days to the civil date as in H. Hinnant's days_from_civil, integers only
static void unix_date_text(uint32_t t, char out[11]) {
    uint32_t z = t / 86400u + 719468u;
    uint32_t era = z / 146097u;
    uint32_t doe = z - era * 146097u;
    uint32_t yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    uint32_t doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    uint32_t mp = (5u * doy + 2u) / 153u;
    uint32_t d = doy - (153u * mp + 2u) / 5u + 1u;
    uint32_t m = (mp < 10u) ? mp + 3u : mp - 9u;
    uint32_t y = yoe + era * 400u + ((m <= 2u) ? 1u : 0u);
    uint32_t v[3] = { y, m, d };
    uint32_t w[3] = { 4u, 2u, 2u };
    uint32_t k = 0;
    for (uint32_t i = 0; i < 3u; i++) {
        uint32_t x = v[i];
        for (uint32_t j = w[i]; j > 0u; j--) {
            out[k + j - 1u] = (char)('0' + (x % 10u));
            x /= 10u;
        }
        k += w[i];
        if (i < 2u) { out[k++] = '-'; }
    }
    out[k] = '\0';
}

static bool psbt_confirm_signing(const psbt_t *psbt, const psbt_sign_plan_t *plan) {
    char line[40];
    char rate[24];
    char addr[PSBT_ADDRESS_MAX_LEN];
    psbt_output_t out;
    psbt_keypath_t kp;
    uint32_t dests = 0, first = 0;
    uint64_t rest = 0;
    int y = 14;

    for (uint32_t o = 0; o < psbt->output_count; o++) {
        if (psbt_owner_verified(psbt_owner_of(psbt, false, o, &kp))) { continue; }
        if (dests == 0) { first = o; }
        dests++;
    }

    black_screen();
    draw_net_title("SIGN TRANSACTION?", bip84_testnet);

    if (dests == 0) {
        text_at(5, y, "ALL GOES BACK TO YOU", ST7735_WHITE);
        y += 9;
    } else if (dests == 1 && psbt_get_output(psbt, first, &out)) {
        // One destination: the amount and the whole address, as on its page
        (void)strcpy(line, "SEND ");
        psbt_format_amount(out.amount, &line[5]);
        (void)strcat(line, " TO");
        text_at(5, y, line, ST7735_WHITE);
        y += 9;
        bool is_addr = psbt_view_address(out.script, out.script_len, addr);
        size_t n = strlen(addr);
        if (is_addr && n <= 60) {                   // Groups of 4, up to 3 lines
            for (size_t i = 0; i < n; i += 20) {
                size_t k = 0;
                for (size_t j = i; j < n && j < i + 20; j++) {
                    if (j > i && (j - i) % 4 == 0) { line[k++] = ' '; }
                    line[k++] = addr[j];
                }
                line[k] = '\0';
                text_at(5, y, line, ST7735_WHITE);
                y += 9;
            }
        } else if (!is_addr) {
            text_at(5, y, addr, psbt_no_address_color(&out));
            y += 9;
        } else {                                    // 62 characters: 3 plain lines
            draw_bip84_wrapped_text(addr, 5, y, PSBT_VIEW_LINE_CHARS - 1, 3);
            y += 9 * (int)((n + PSBT_VIEW_LINE_CHARS - 2) / (PSBT_VIEW_LINE_CHARS - 1));
        }
    } else {
        // Several: one amount per line (their addresses were on their pages)
        (void)fmt(line, "SEND TO %u ADDRESSES:", (uint32_t)dests);
        text_at(5, y, line, ST7735_WHITE);
        y += 9;
        uint32_t listed = 0, room = (dests <= 3) ? dests : 2;
        for (uint32_t o = 0; o < psbt->output_count; o++) {
            if (psbt_owner_verified(psbt_owner_of(psbt, false, o, &kp))) { continue; }
            if (!psbt_get_output(psbt, o, &out)) { continue; }
            if (listed < room) {
                psbt_format_amount(out.amount, line);
                text_at(11, y, line, ST7735_WHITE);
                y += 9;
            } else {
                rest += out.amount;
            }
            listed++;
        }
        if (dests > room) {
            (void)fmt(line, "+%u MORE ", (uint32_t)(dests - room));
            psbt_format_amount(rest, &line[strlen(line)]);
            text_at(5, y, line, ST7735_WHITE);
            y += 9;
        }
    }
    y += 2;

    // Fee, and its rate on the same line when it fits
    (void)strcpy(line, "FEE ");
    psbt_format_amount(plan->fee, &line[4]);
    bool has_rate = psbt_fee_rate_text(psbt, plan->fee, rate);
    if (has_rate && !plan->high_fee && strlen(line) + 1 + strlen(rate) <= PSBT_VIEW_LINE_CHARS - 1) {
        (void)strcat(line, " ");
        (void)strcat(line, rate);
        has_rate = false;
    }
    text_at(5, y, line, ST7735_YELLOW);
    y += 9;
    if (has_rate || plan->high_fee) {           // The warning shares the line of the rate
        (void)strcpy(line, has_rate ? rate : "");
        if (plan->high_fee) { (void)strcat(line, has_rate ? " HIGH FEE" : "HIGH FEE"); }
        text_at(5, y, line, ST7735_YELLOW);
        y += 9;
    }

    (void)fmt(line, "SIGN %u OF %u INPUTS", (uint32_t)plan->signable, (uint32_t)psbt->input_count);
    text_at(5, y, line, ST7735_GREEN);
    y += 9;

    // Warnings first, always shown: all of them above the grid, or one line here
    // and the list on a page of its own, the last one before SIGN (audit IND-H17:
    // with a long address and several warnings the last ones went under the grid)
    const char *warn[8];
    int nw = 0;
    char relative[28];
    char until[28];
    uint32_t lock = 0;
    bool lock_time = false;
    bool locktime = psbt_locktime_active(psbt);
    if (plan->amounts_unverified) { warn[nw++] = "AMOUNTS NOT VERIFIED"; }
    // A transaction that cannot confirm for a while (F-002): a relative lock of
    // an input (BIP68), or a nLockTime given as a date; one given as a height
    // is what most wallets set (the current block), shown below as information
    if (psbt_relative_lock(psbt, &lock, &lock_time)) {
        if (!lock_time) {
            (void)fmt(relative, (lock == 1u) ? "LOCKED FOR %u BLOCK" : "LOCKED FOR %u BLOCKS", lock);
        } else if (lock * 512u <= 48u * 3600u) {
            (void)fmt(relative, "LOCKED FOR %u HOURS", (lock * 512u + 3599u) / 3600u);
        } else {
            (void)fmt(relative, "LOCKED FOR %u DAYS", (lock * 512u + 86399u) / 86400u);
        }
        warn[nw++] = relative;
    }
    if (locktime && psbt->locktime >= PSBT_LOCKTIME_THRESHOLD) {
        (void)strcpy(until, "LOCKED UNTIL ");
        unix_date_text(psbt->locktime, &until[13]);
        warn[nw++] = until;
    }
    if (plan->change_unverified) { warn[nw++] = "CHANGE NOT VERIFIED"; }
    if (plan->high_change_index) { warn[nw++] = "HIGH CHANGE INDEX"; }
    if (plan->burns) { warn[nw++] = "BURNS BTC"; }
    if (plan->nonstandard) { warn[nw++] = "NON-STANDARD OUTPUT"; }
    if (plan->other_mode_out) { warn[nw++] = psbt_other_mode_text(); }
    bool warn_page = nw > 0 && y + 9 * (nw - 1) > CONFIRM_LAST_Y;
    if (warn_page) {
        line[0] = '\0';
        strcat_num(line, (uint32_t)nw);
        (void)strcat(line, " WARNINGS: NEXT PAGE");
        text_at(5, y, line, ST7735_YELLOW);
        y += 9;
    } else {
        for (int i = 0; i < nw; i++) {
            text_at(5, y, warn[i], ST7735_YELLOW);
            y += 9;
        }
    }
    // Then what helps, while there is room
    if (plan->change_unverified && y <= CONFIRM_LAST_Y) {
        text_at(5, y, "IMPORT DESCRIPTOR FIRST", ST7735_YELLOW);
        y += 9;
    }
    if (plan->already_signed > 0 && y <= CONFIRM_LAST_Y) {
        (void)fmt(line, "ALREADY SIGNED: %u", (uint32_t)plan->already_signed);
        text_at(5, y, line, ST7735_CYAN);
        y += 9;
    }
    if (!plan->change_unverified && plan->change > 0 && y <= CONFIRM_LAST_Y) {
        text_at(5, y, "CHANGE VERIFIED", ST7735_GREEN);
        // Its branch and index, to compare with the wallet's (F-003); one past
        // the cap is named by HIGH CHANGE INDEX and would not fit the line
        if (plan->change_shown && plan->change_index < PSBT_CHANGE_INDEX_CAP) {
            (void)fmt(line, "/%u/%u", plan->change_chain, plan->change_index);
            text_at(5 + 16 * 6, y, line, ST7735_CYAN);
        }
        y += 9;
    }
    if (!plan->change_unverified && bip84_multisig_mode && ms_wallet_active() && y <= CONFIRM_LAST_Y) {
        (void)fmt(line, "WALLET %u-OF-%u CHECKED", (uint32_t)ms_wallet.threshold, (uint32_t)ms_wallet.key_count);
        text_at(5, y, line, ST7735_CYAN);
        y += 9;
    }
    // A nLockTime as a block height: most wallets set the current one; shown
    // to compare with the wallet's height, last since it is the least needed
    if (locktime && psbt->locktime < PSBT_LOCKTIME_THRESHOLD && y <= CONFIRM_LAST_Y) {
        (void)fmt(line, "LOCKTIME BLOCK %u", (uint32_t)psbt->locktime);
        text_at(5, y, line, ST7735_CYAN);
    }
    grid_confirm(warn_page ? "NEXT" : "SIGN");

    int key;
    do {
        key = psbt_wait_key();
    } while (key != OK_BT && key != BACK_BT);
    if (key != OK_BT || !warn_page) { return key == OK_BT; }

    black_screen();
    draw_net_title("WARNINGS", bip84_testnet);
    for (int i = 0; i < nw; i++) { text_at(5, 22 + 10 * i, warn[i], ST7735_YELLOW); }
    grid_confirm("SIGN");
    do {
        key = psbt_wait_key();
    } while (key != OK_BT && key != BACK_BT);
    return key == OK_BT;
}

// Signs every unsigned input of ours in place, showing each step on screen.
// to_sign is the number of inputs the plan found (for the progress bar).
// Returns the new PSBT length, or 0 with the reason in *why.
// buf holds the raw PSBT (no CBOR wrapper).
#define PSBT_SIGN_STEPS 5       // Derive, sighash, sign, verify, insert

// Progress shown by the callback that psbt_ecdsa_sign() runs before verifying
static struct {
    const char *label;
    const char *path;
    uint32_t step;
    uint32_t total;
} sign_progress;

static void psbt_show_verifying(void) {
    psbt_progress_step(sign_progress.label, sign_progress.path, "VERIFYING SIGNATURE",
                       sign_progress.step, sign_progress.total);
}

static uint32_t psbt_sign_inputs(uint8_t *buf, uint32_t len, uint32_t capacity, uint32_t to_sign,
                                 uint32_t *signed_count, const char **why) {
    psbt_t psbt;
    psbt_input_t in;
    psbt_keypath_t kp;
    uint8_t digest[32];
    uint8_t sig[PSBT_SIG_MAX_LEN];
    uint8_t pubkey[33];
    uint32_t sig_len = 0;
    uint32_t step = 0, total = to_sign * PSBT_SIGN_STEPS;
    char label[24];
    char path[PSBT_PATH_STR_LEN];

    *signed_count = 0;
    *why = "PSBT READ ERROR";
    for (uint32_t i = 0; ; i++) {
        // Every inserted signature moves the maps that follow: parse again
        if (psbt_parse(buf, len, &psbt) != PSBT_OK) { return 0; }
        if (i >= psbt.input_count) { break; }
        if (!psbt_get_input(&psbt, i, &in)) { return 0; }
        if (in.finalized) { continue; }
        // Checking its key derives it (and every cosigner key with a descriptor):
        // said on screen first, with the LED (simulator check of 2026-12-18)
        psbt_count_label("INPUT ", i, psbt.input_count, label);
        psbt_progress_step(label, NULL, "CHECKING THE KEY", step, total);
        psbt_owner_t owner = psbt_check_owner(&psbt, true, i, in.script, in.script_len,
                                              in.witness_script, in.witness_script_len, &kp);
        bool multi = owner == PSBT_OWNER_VERIFIED_MULTI;
        if (multi != bip84_multisig_mode || (owner != PSBT_OWNER_VERIFIED && !multi)) { continue; }
        bool taproot = kp.key_len == 32;
        if (psbt_input_has_sig_from(&psbt, i, kp.key, kp.key_len) || (taproot && in.tap_key_sig)) { continue; }

        psbt_count_label("INPUT ", i, psbt.input_count, label);
        psbt_format_path(&kp, path);
        psbt_progress_step(label, path, "DERIVING KEY", step++, total);

        // Single sig: .../chain/index at path elements 3 and 4; multisig: 4 and 5
        uint32_t depth = multi ? 4 : 3;
        HDNode node;
        if (multi) {
            node = (psbt_path_element(&kp, depth) == 0) ? ms_receive_node_cache : ms_change_node_cache;
        } else {
            node = (psbt_path_element(&kp, depth) == 0) ? bip84_receive_node_cache : bip84_change_node_cache;
        }
        bool ok = hdnode_private_ckd(&node, psbt_path_element(&kp, depth + 1)) != 0;
        *why = "KEY DERIVATION ERROR";
        if (ok) {
            hdnode_fill_public_key(&node);
            (void)memcpy(pubkey, node.public_key, 33);
            ok = memcmp(taproot ? &pubkey[1] : pubkey, kp.key, kp.key_len) == 0;
            *why = "DERIVED KEY MISMATCH";
        }
        if (ok) {
            psbt_progress_step(label, path, "COMPUTING SIGHASH", step++, total);
            *why = "SIGHASH ERROR";
            // Taproot: SIGHASH_DEFAULT unless the PSBT asks for ALL (the plan allows no other)
            uint8_t hash_type = (taproot && in.has_sighash) ? (uint8_t)in.sighash : PSBT_SIGHASH_DEFAULT;
            if (taproot) {
                ok = psbt_sighash_taproot(&psbt, i, hash_type, digest);
            } else if (multi) {
                ok = psbt_sighash_segwit_v0(&psbt, i, in.witness_script, in.witness_script_len,
                                            in.amount, PSBT_SIGHASH_ALL, digest);
            } else if (single_legacy()) {
                // The P2PKH of our key (checked against the input's script) in its scriptSig
                uint8_t spk[25] = {0x76, 0xA9, 0x14};
                hash160_of(pubkey, 33, &spk[3]);
                spk[23] = 0x88;
                spk[24] = 0xAC;
                ok = psbt_sighash_legacy(&psbt, i, spk, sizeof(spk), PSBT_SIGHASH_ALL, digest);
            } else {
                uint8_t pkh[20];            // scriptCode of P2WPKH and P2SH-P2WPKH alike
                hash160_of(pubkey, 33, pkh);
                ok = psbt_sighash_p2wpkh(&psbt, i, pkh, in.amount, PSBT_SIGHASH_ALL, digest);
            }
            if (ok) {
                psbt_progress_step(label, path, "SIGNING", step++, total);
                sign_progress.label = label;
                sign_progress.path = path;
                sign_progress.step = step++;
                sign_progress.total = total;
                *why = "SIGNATURE CHECK FAILED";
                if (taproot) {
                    ok = psbt_taproot_sign(node.private_key, pubkey, digest, sig, psbt_show_verifying);
                    sig[64] = hash_type;            // Only sent for SIGHASH_ALL
                    sig_len = (hash_type == PSBT_SIGHASH_DEFAULT) ? 64 : 65;
                } else {
                    ok = psbt_ecdsa_sign(node.private_key, pubkey, digest, PSBT_SIGHASH_ALL, sig, &sig_len,
                                         psbt_show_verifying);
                }
            }
        }
        memzero(&node, sizeof(node));   // Holds the private key
        if (!ok) { return 0; }

        psbt_progress_step(label, path, "ADDING TO PSBT", step++, total);
        len = taproot ? psbt_add_tap_key_sig(buf, capacity, &psbt, i, sig, sig_len) :
                        psbt_add_partial_sig(buf, capacity, &psbt, i, pubkey, 33, sig, sig_len);
        if (len == 0) {
            *why = "NO ROOM IN BUFFER";
            return 0;
        }
        (*signed_count)++;
    }
    psbt_progress_step(NULL, NULL, "DONE", total, total);
    return len;
}

// ============================================================================
// Signed PSBT out: animated QR or a new file on a FAT card
// ============================================================================

static void psbt_save_progress(bool verifying, uint32_t done, uint32_t total) {
    psbt_progress_step(NULL, NULL, verifying ? "VERIFYING THE FILE" : "WRITING SD CARD", done, total);
}

// Writes the signed PSBT as a new file, after a confirmation with its name and
// size, and reads it back. Never on a seed card, never over another file.
// stem: the file is stem.txt (stem-2.txt...); NULL: a signed PSBT named
// after the file it came from. what: the kind of file, on the confirmation;
// title: the top line of its screens.
// Starts the card in the slot and mounts its FAT volume, refusing a card
// initialized for seeds (no file system: files never go there); the reason
// on screen when it cannot. Run again after the confirmation, so a card
// changed meanwhile is checked as the first was (audit IND-H14).
static bool sd_file_card_open(void) {
    if (!sd_init() && !sd_init()) {             // A card just put in may miss the first start
        psbt_sd_message("SD CARD ERROR", "NO CARD");
        return false;
    }
    bool seed_card = sd_read_block(cSD_MARKER_SECTOR, buffer) && sd_marker_valid(buffer);
    memzero(buffer, sizeof(buffer));
    if (seed_card) {
        psbt_sd_message("THIS IS A SEED CARD", "USE ANOTHER CARD");
        return false;
    }
    if (!sd_files_mount()) {
        psbt_sd_message("SD CARD ERROR", "NO FAT16/32 ON THE CARD");
        return false;
    }
    return true;
}

static void sd_save_file(const uint8_t *data, uint32_t len, const char *stem, const char *what, const char *title) {
    char name[SD_FILES_NAME_LEN];
    char text[28];
    char num[12];

    if (battery_blocked()) {
        psbt_wait_key();
        return;
    }
    black_screen();
    draw_title(title, ST7735_LIGHTGREY);
    text_at(5, 25, "READING SD CARD...", ST7735_CYAN);
    if (!sd_file_card_open()) { return; }
    if (!(stem ? sd_files_free_name(stem, ".txt", name) : sd_files_new_name(psbt_source_name, name))) {
        sd_files_unmount();
        psbt_sd_message("SD CARD ERROR", "NO FREE FILE NAME");
        return;
    }

    // What will happen, before anything is written (Rule 4)
    black_screen();
    draw_title(title, ST7735_LIGHTGREY);
    text_at(5, 16, "NEW FILE:", ST7735_WHITE);
    draw_bip84_wrapped_text(name, 5, 28, 25, 3);
    fast_itoa(len, num);
    (void)fmt(text, "%s BYTES, %s", num, what);
    text_at(5, 62, text, ST7735_WHITE);
    text_at(5, 80, "WRITE IT TO THE CARD?", ST7735_WHITE);
    grid_confirm("SAVE");
    if (psbt_wait_key() != OK_BT) {
        sd_files_unmount();
        return;
    }
    // The card may have been changed while the question was on screen: the
    // same checks again on the card now in the slot (a name taken there is
    // refused by the save itself, "THE NAME IS TAKEN")
    if (!sd_file_card_open()) { return; }

    psbt_progress_begin("SAVE TO SD CARD");
    progress_line(25, name);
    sd_save_t r = sd_files_save(name, data, len, psbt_save_progress);
    sd_files_unmount();
    if (r != SD_SAVE_OK && battery_refused_write()) {
        psbt_sd_message("BATTERY TOO LOW", "REPLACE THE CELLS");
        return;
    }
    if (r != SD_SAVE_OK) {
        psbt_sd_message((r == SD_SAVE_VERIFY_ERROR) ? "VERIFY FAILED" : "WRITE FAILED",
                        (r == SD_SAVE_FULL) ? "THE CARD IS FULL" :
                        (r == SD_SAVE_EXISTS) ? "THE NAME IS TAKEN" :
                        (r == SD_SAVE_VERIFY_ERROR) ? "FILE REMOVED, TRY AGAIN" :
                        (r == SD_SAVE_NOT_REMOVED) ? "BAD FILE LEFT ON CARD" : "CARD WRITE ERROR");
        return;
    }
    black_screen();
    draw_title("SAVED TO SD CARD", ST7735_GREEN);
    draw_bip84_wrapped_text(name, 5, 20, 25, 3);
    text_at(5, 56, "WRITTEN AND VERIFIED", ST7735_GREEN);
    grid_OK_only();
    while (psbt_wait_key() != OK_BT) { }
}

static void psbt_save_to_sd(const uint8_t *psbt, uint32_t len) {
    sd_save_file(psbt, len, NULL, "SIGNED PSBT", "SAVE TO SD CARD");
}

// SHOW QR or SAVE TO SD CARD under a title, the cursor starting on sel:
// returns the one chosen with OK (0 or 1), or -1 for BACK
static int export_choice(const char *title, uint16_t color, int sel) {
    static const char *const options[2] = {"SHOW QR", "SAVE TO SD CARD"};

    black_screen();
    draw_title(title, color);
    grid_menu2();
    while (1) {
        for (int i = 0; i < 2; i++) {
            text_at(1, 13 + i * 10, (char *)options[i], (i == sel) ? ST7735_ORANGE : ST7735_WHITE);
        }
        int key = psbt_wait_key();
        if (key == BACK_BT) { return -1; }
        if (key == UP_BT || key == DOWN_BT) { sel ^= 1; }
        else { return sel; }
    }
}

// After signing: QR or SD, as many times as wanted; BACK leaves
static void psbt_export_menu(const uint8_t *psbt, uint32_t len, uint32_t signed_count) {
    char title[24];
    int sel = 0;

    (void)fmt(title, "SIGNED %u%s", (uint32_t)signed_count, signed_count == 1 ? " INPUT" : " INPUTS");
    while ((sel = export_choice(title, ST7735_GREEN, sel)) >= 0) {
        if (sel == 0) { show_ur_animated_qr(NULL, psbt, len); }
        else { psbt_save_to_sd(psbt, len); }
    }
}

// EXPORT DESCRIPTOR: the loaded multisig wallet as an animated
// "ur:crypto-output" QR (Sparrow, Krux, SeedSigner, Jade and Keystone read
// it) or as a text file, as many times as wanted; BACK leaves. The CBOR is
// in the fountain buffer while it is shown (public data: the cosigner xpubs).
static void export_descriptor(void) {
    int sel = 0;
    while ((sel = export_choice("EXPORT DESCRIPTOR", ST7735_LIGHTGREY, sel)) >= 0) {
        if (sel == 1) {
            export_descriptor_to_sd();
            continue;
        }
        uint32_t size;
        uint8_t *cbor = fountain_scratch_buffer(&size);
        uint32_t n = ur_output_cbor(&ms_wallet, cbor, size);
        if (n == 0) { psbt_sd_message("CANNOT EXPORT", "IMPORT IT AGAIN FROM SD"); }
        else { show_ur_animated_qr("CRYPTO-OUTPUT", cbor, n); }
        memzero(cbor, n);
    }
}

// Shows a PSBT, then offers to sign it with the loaded seed and returns the
// signed PSBT as an animated QR or a file. buf has room for 'capacity' bytes.
static void psbt_review_and_sign(uint8_t *buf, uint32_t len, uint32_t capacity) {
    psbt_t psbt;
    psbt_sign_plan_t plan;
    uint32_t signed_count;
    char text[32];

    psbt_checked.valid = false;                             // Nothing checked yet
    if (psbt_inspect_only || psbt_parse(buf, len, &psbt) != PSBT_OK) {
        (void)show_psbt_details(buf, len);                  // REVIEW PSBT, or the parse error
        return;
    }

    // Drop the CBOR wrapper of QR input so the PSBT can be edited in place
    if (psbt.buf != buf) {
        len = psbt.len;
        (void)memmove(buf, psbt.buf, len);
        if (psbt_parse(buf, len, &psbt) != PSBT_OK) { return; }
    }

    // Every input and output is checked first, so the review shows the results
    psbt_progress_begin("CHECKING PSBT");
    psbt_plan_signing(&psbt, &plan);
    // A PSBT of another network, mode, script type or account: offer to
    // switch the wallet config to it (shown, OK to apply, BACK leaves), then
    // check it again. At most three switches, each to another config.
    for (uint8_t n = 0; n < 3 && plan.refuse != NULL && plan.switch_kind != PSBT_SWITCH_NONE; n++) {
        uint32_t account = bip84_account_index;
        bool multi = bip84_multisig_mode, testnet = bip84_testnet;
        uint8_t script = bip84_script;
        if (plan.switch_kind == PSBT_SWITCH_NETWORK) {
            testnet = !testnet;
        } else {
            multi = plan.switch_multi;
            script = plan.switch_script;
            account = plan.switch_account;
        }
        if (account == bip84_account_index && multi == bip84_multisig_mode && script == bip84_script &&
            testnet == bip84_testnet) {
            break;                              // Nothing to switch: the refusal stands
        }
        if (!config_switch_ask("THIS PSBT IS FOR", account, multi, script, testnet)) { return; }
        config_apply(account, multi, script, testnet);
        psbt_progress_begin("CHECKING PSBT");
        psbt_plan_signing(&psbt, &plan);
    }
    if (plan.refuse != NULL) {
        (void)strcpy(text, plan.refuse);
        psbt_sd_message("CANNOT SIGN", text);
        return;
    }
    if (!psbt_viewer(&psbt)) { return; }                        // BACK: nothing signed
    if (!psbt_confirm_signing(&psbt, &plan)) { return; }

    const char *why;
    psbt_progress_begin("SIGNING TRANSACTION");
    len = psbt_sign_inputs(buf, len, capacity, plan.signable, &signed_count, &why);
    if (len == 0) {
        (void)strcpy(text, why);
        psbt_sd_message("SIGNING FAILED", text);
        return;
    }

    psbt_export_menu(buf, len, signed_count);
}

// Scanner timing, measured with the MIPS core timer (counts at SYSCLK / 2)
#define CORE_TICKS_PER_MS       (CPU_CLOCK_FREQUENCY / 2000u)
#define SCAN_FRAME_GAP_MS       15      // Silence that ends a frame (a byte takes ~87 us at 115200;
                                        // margin for a scanner that sends a frame in chunks)
#define SCAN_ACK_TIMEOUT_MS     50      // The trigger ACK did not arrive: the scanner ignored it, resend
#define SCAN_RETRIGGER_MS       300     // Silence after which a new read session is started
#define GM861_REPLY_TIMEOUT_MS  200     // Zone bit read/write reply

// GM861 zone bit 0x0060 (manual 10.6): bit 7 protocol output, bits 6-5 tail
// type (00 = CR), bit 4 RF, 3 prefix, 2 Code ID, 1 suffix, 0 tail enable
#define GM861_ZONE_OUTPUT       0x0060
#define GM861_TAIL_TYPE_MASK    0x60
#define GM861_TAIL_ENABLE       0x01
// GM861 zone bit 0x0005: pause between two reads, 0.1 s steps (0 = none).
// A trigger that arrives during this pause is ignored by the scanner.
#define GM861_ZONE_BREAK        0x0005
// GM861 zone bit 0x0000: bits 1-0 read mode (01 command triggered, 10 continuous)
#define GM861_ZONE_MODE         0x0000
#define GM861_MODE_MASK         0x03
#define GM861_MODE_CONTINUOUS   0x02
// GM861 zone bit 0x0013: bit 7 same code delay on, bits 6-0 delay in 0.1 s
#define GM861_ZONE_SAME_CODE    0x0013
#define GM861_SAME_CODE_ON      0x80

static void gm861_send(const uint8_t *cmd, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) {
        while (U2STAbits.UTXBF) {; }
        U2TXREG = cmd[i];
    }
}

// Drops anything pending, then waits until the line has been quiet a moment
static void gm861_flush(void) {
    uint32_t quiet = _CP0_GET_COUNT();
    if (U2STAbits.OERR) { U2STAbits.OERR = 0; }
    while ((uint32_t)(_CP0_GET_COUNT() - quiet) < SCAN_FRAME_GAP_MS * CORE_TICKS_PER_MS) {
        if (U2STAbits.URXDA) {
            (void)U2RXREG;
            quiet = _CP0_GET_COUNT();
        }
    }
}

#if GM861_SETUP_TEST
static uint32_t gm861_reply_ms = GM861_REPLY_TIMEOUT_MS;     // Shorter while the test build dumps
#define GM861_REPLY_MS gm861_reply_ms
#else
#define GM861_REPLY_MS GM861_REPLY_TIMEOUT_MS
#endif

// Receives exactly len bytes, or false after GM861_REPLY_MS
static bool gm861_receive(uint8_t *reply, uint32_t len) {
    uint32_t start = _CP0_GET_COUNT();
    uint32_t n = 0;
    while (n < len) {
        if (U2STAbits.OERR) { U2STAbits.OERR = 0; }
        if (U2STAbits.URXDA) {
            reply[n++] = (uint8_t)U2RXREG;
        } else if ((uint32_t)(_CP0_GET_COUNT() - start) >= GM861_REPLY_MS * CORE_TICKS_PER_MS) {
            return false;
        }
    }
    return true;
}

// Zone bit read (manual 10.2): 7E 00 07 01 <addr> 01 <CRC> -> 02 00 00 01 <value> <CRC>
static bool gm861_read_zone(uint16_t addr, uint8_t *value) {
    const uint8_t cmd[] = {0x7E, 0x00, 0x07, 0x01, (uint8_t)(addr >> 8), (uint8_t)addr, 0x01, 0xAB, 0xCD};
    uint8_t reply[7];
    gm861_flush();
    gm861_send(cmd, sizeof(cmd));
    if (!gm861_receive(reply, sizeof(reply))) { return false; }
    if (reply[0] != 0x02 || reply[1] != 0x00 || reply[2] != 0x00 || reply[3] != 0x01) { return false; }
    *value = reply[4];
    return true;
}

// Zone bit write (manual 10.3), RAM only: lost at power off, never saved to
// the scanner's flash. 7E 00 08 01 <addr> <value> <CRC> -> 02 00 00 01 00 33 31
static bool gm861_write_zone(uint16_t addr, uint8_t value) {
    const uint8_t cmd[] = {0x7E, 0x00, 0x08, 0x01, (uint8_t)(addr >> 8), (uint8_t)addr, value, 0xAB, 0xCD};
    static const uint8_t ack[7] = {0x02, 0x00, 0x00, 0x01, 0x00, 0x33, 0x31};
    uint8_t reply[7];
    gm861_flush();
    gm861_send(cmd, sizeof(cmd));
    return gm861_receive(reply, sizeof(reply)) && memcmp(reply, ack, sizeof(ack)) == 0;
}

// Zone bit 0x0003 bit 1 (manual 1.6, "Setup Code"): set, the scanner ignores
// its own setting codes, so a QR on a screen or a sticker cannot change its
// speed, mode or tail and leave it useless. Written to its RAM only, before
// every scan: a reset of the scanner opens them again. With no reply (a
// factory sensor, still at 9600 bps) nothing is done, so the setup codes of
// docs/scanner-setup.md can be scanned.
#define GM861_ZONE_SETUP        0x0003
#define GM861_SETUP_CODES_OFF   0x02
// RAW OUTPUT ("Output Data code format RAW OUTPUT", manual V1.2.4 section
// 6.5): bytes passed as they are in the code. Without it the scanner
// transcodes byte mode data it takes for Shift-JIS into GBK (output encoding
// of zone bit 0x000D), so a Compact SeedQR could load another seed with no
// error (found on 2026-12-01). The manual does not say where it is kept: a
// dump of the zone bits of one sensor before and after its setting code was
// scanned (2026-12-02, test build) shows zone bit 0x00BC going from 0x00 to
// 0x08, nothing else changed. 0x000D itself reads 0xA0 with and without it.
#define GM861_ZONE_RAW          0x00BC
#define GM861_RAW_OUTPUT        0x08
// RAW OUTPUT confirmed by the scanner at the last scan; while not, a code with
// a byte over 0x7F (binary: a Compact SeedQR) is not trusted
static bool gm861_raw_ok = false;

static void gm861_lock_setting_codes(void) {
    uint8_t v;
#if !GM861_SETUP_TEST                       // Test build: setting codes stay open, RAW as it is
    if (gm861_read_zone(GM861_ZONE_SETUP, &v) && !(v & GM861_SETUP_CODES_OFF)) {
        (void)gm861_write_zone(GM861_ZONE_SETUP, (uint8_t)(v | GM861_SETUP_CODES_OFF));
    }
    // RAW OUTPUT in its RAM too, read back: an older sensor without it keeps
    // the bit clear, and binary codes are then refused
    if (gm861_read_zone(GM861_ZONE_RAW, &v) && !(v & GM861_RAW_OUTPUT)) {
        (void)gm861_write_zone(GM861_ZONE_RAW, (uint8_t)(v | GM861_RAW_OUTPUT));
    }
#endif
    gm861_raw_ok = gm861_read_zone(GM861_ZONE_RAW, &v) && (v & GM861_RAW_OUTPUT);
}

// A code read while RAW OUTPUT is not confirmed whose bytes may have been
// changed by the scanner: any byte over 0x7F (text codes have none)
static bool qr_bytes_unsafe(const uint8_t *b, int len) {
    if (gm861_raw_ok) { return false; }
    for (int i = 0; i < len; i++) {
        if (b[i] > 0x7F) { return true; }
    }
    return false;
}

#if GM861_SETUP_TEST
// Zone bit dump of the test build (SETTINGS > MCU SERIAL NUMBER, RIGHT):
// 0x0000-0x01FF and 0x0700-0x070F, the ranges of the manual's table, in
// pages of 8 rows of 8; OK reads again and marks in yellow every byte that
// changed since the dump before (to find where a setting code is kept, e.g.
// RAW OUTPUT: dump, scan the code with QR READER, dump again). "--": no reply.
#define DUMP_LOW   0x200u
#define DUMP_N     (DUMP_LOW + 16u)
#define DUMP_ROWS  (DUMP_N / 8u)
static uint8_t dump_prev[DUMP_N], dump_prev_bad[DUMP_N / 8u];
static bool dump_prev_ok = false;

static uint16_t dump_addr(uint32_t i) {
    return (uint16_t)((i < DUMP_LOW) ? i : 0x0700u + (i - DUMP_LOW));
}

static void dump_read(uint8_t *cur, uint8_t *bad) {
    char text[24];
    black_screen();
    draw_title("ZONE BIT DUMP", ST7735_LIGHTGREY);
    text_at(5, 25, "READING THE SCANNER", ST7735_CYAN);
    memset(bad, 0, DUMP_N / 8u);
    gm861_reply_ms = 30;                    // A zone bit that does not exist does not answer
    for (uint32_t i = 0; i < DUMP_N; i++) {
        if (!gm861_read_zone(dump_addr(i), &cur[i])) {
            cur[i] = 0;
            bad[i / 8u] |= (uint8_t)(1u << (i % 8u));
        }
        if ((i & 31u) == 0) {
            fmt(text, "ZONE %u OF %u", (uint32_t)i, (uint32_t)DUMP_N);
            text_at(5, 40, text, ST7735_CYAN);
            led_busy();
        }
    }
    gm861_reply_ms = GM861_REPLY_TIMEOUT_MS;
    led_done();
}

static void dump_page(const uint8_t *cur, const uint8_t *bad, uint32_t page, uint32_t changed) {
    const char *hex = hex_upper;
    char text[28];
    black_screen();
    fmt(text, "ZONE BITS %u/%u", (uint32_t)(page + 1), (uint32_t)((DUMP_ROWS + 7u) / 8u));
    draw_title(text, ST7735_LIGHTGREY);
    for (uint32_t r = 0; r < 8u && page * 8u + r < DUMP_ROWS; r++) {
        uint32_t row = page * 8u + r;
        uint16_t a = dump_addr(row * 8u);
        int y = 13 + 10 * (int)r;
        text[0] = hex[(a >> 8) & 15];
        text[1] = hex[(a >> 4) & 15];
        text[2] = hex[a & 15];
        text[3] = '\0';
        text_at(1, y, text, ST7735_CYAN);
        for (uint32_t k = 0; k < 8u; k++) {
            uint32_t i = row * 8u + k;
            bool no = (bad[i / 8u] >> (i % 8u)) & 1u;
            bool diff = dump_prev_ok && (no != (bool)((dump_prev_bad[i / 8u] >> (i % 8u)) & 1u) ||
                                         (!no && cur[i] != dump_prev[i]));
            text[0] = no ? '-' : hex[cur[i] >> 4];
            text[1] = no ? '-' : hex[cur[i] & 15];
            text[2] = '\0';
            text_at(25 + 16 * (int)k, y, text, diff ? ST7735_YELLOW : no ? 0x8410 : ST7735_WHITE);
        }
    }
    strcpy(text, dump_prev_ok ? "CHANGED: " : "FIRST DUMP");
    if (dump_prev_ok) { strcat_num(text, changed); }
    text_at(1, 95, text, ST7735_CYAN);
    grid_labels("BACK", NULL, "READ", page > 0 ? "PAG-" : NULL, NULL,
                page + 1u < (DUMP_ROWS + 7u) / 8u ? "PAG+" : NULL);
}

static void gm861_dump_run(void) {
    uint32_t cap, page = 0, changed = 0;
    uint8_t *cur = fountain_scratch_buffer(&cap);           // Free in SETTINGS
    uint8_t *bad = cur + DUMP_N;
    dump_read(cur, bad);
    while (1) {
        changed = 0;
        for (uint32_t i = 0; dump_prev_ok && i < DUMP_N; i++) {
            bool no = (bad[i / 8u] >> (i % 8u)) & 1u;
            if (no != (bool)((dump_prev_bad[i / 8u] >> (i % 8u)) & 1u) || (!no && cur[i] != dump_prev[i])) { changed++; }
        }
        dump_page(cur, bad, page, changed);
        int bt = wait_any_key();
        while (BT1 == 0 || BT_OK == 0 || BT2 == 0 || BT6 == 0) { SYS_Tasks(); }
        if (bt == BACK_BT) { break; }
        if (bt == LEFT_BT && page > 0) { page--; }
        if (bt == RIGHT_BT && page + 1u < (DUMP_ROWS + 7u) / 8u) { page++; }
        if (bt == OK_BT) {                      // The current dump becomes the one compared with
            memcpy(dump_prev, cur, DUMP_N);
            memcpy(dump_prev_bad, bad, sizeof(dump_prev_bad));
            dump_prev_ok = true;
            dump_read(cur, bad);
        }
    }
    // Kept for the next visit: the last dump is what the next one is compared with
    memcpy(dump_prev, cur, DUMP_N);
    memcpy(dump_prev_bad, bad, sizeof(dump_prev_bad));
    dump_prev_ok = true;
    memset(cur, 0, DUMP_N + DUMP_N / 8u);
}

// "SCAN 0003=xx 00BC=xx" for the test build (setting codes lock and RAW
// OUTPUT, bit 3 of 0x00BC), "--" when the scanner does not answer
void gm861_zone_text(char *line) {
    static const uint16_t zones[2] = {GM861_ZONE_SETUP, GM861_ZONE_RAW};
    const char *hex = hex_upper;
    strcpy(line, "SCAN 0003=-- 00BC=--");
    for (int i = 0; i < 2; i++) {
        uint8_t v;
        if (gm861_read_zone(zones[i], &v)) {
            line[10 + 8 * i] = hex[v >> 4];
            line[11 + 8 * i] = hex[v & 15];
        }
    }
}
#endif

// A zone bit changed for the UR scan, with the value to put back
typedef struct {
    uint16_t addr;
    uint8_t orig;
    bool changed;
} gm861_backup_t;

// Sets the 'mask' bits of a zone bit to 'value', remembering the original
static bool gm861_override(gm861_backup_t *r, uint16_t addr, uint8_t mask, uint8_t value) {
    r->addr = addr;
    r->changed = false;
    if (!gm861_read_zone(addr, &r->orig)) { return false; }
    uint8_t v = (uint8_t)((r->orig & ~mask) | (value & mask));
    if (v == r->orig) { return true; }
    if (!gm861_write_zone(addr, v)) { return false; }
    r->changed = true;
    return true;
}

// Puts the original value back (three attempts); true if nothing is left changed
static bool gm861_restore(gm861_backup_t *r) {
    for (int attempt = 0; attempt < 3 && r->changed; attempt++) {
        if (gm861_write_zone(r->addr, r->orig)) { r->changed = false; }
    }
    return !r->changed;
}

// Interrupt-driven UART2 reception into a ring buffer, used while scanning:
// in continuous mode the scanner sends codes at any time, also while a frame
// is processed, and the 4-byte hardware FIFO alone would overflow. The
// generated driver reads one byte per request; the callback (interrupt
// context) stores it and asks for the next one.
#define SCAN_RX_RING_SIZE 512u          // Power of two
static uint8_t scan_rx_ring[SCAN_RX_RING_SIZE];
static volatile uint16_t scan_rx_head;
static volatile uint16_t scan_rx_tail;
static volatile bool scan_rx_overflow;
static uint8_t scan_rx_byte;

static void scan_rx_store(uint8_t b) {
    uint16_t next = (uint16_t)((scan_rx_head + 1u) & (SCAN_RX_RING_SIZE - 1u));
    if (next != scan_rx_tail) {
        scan_rx_ring[scan_rx_head] = b;
        scan_rx_head = next;
    } else {
        scan_rx_overflow = true;        // Byte dropped; the frame CRC rejects it
    }
}

static void scan_rx_callback(uintptr_t context) {
    (void)context;
    // The error interrupt calls this too: then no byte arrived (overrun,
    // framing or parity), and storing the previous one again would hide a
    // lost byte from a code without a CRC (a Compact SeedQR). Marked as an
    // overflow instead, which the readers refuse (audit IND-H18).
    if (UART2_ErrorGet() != UART_ERROR_NONE) {
        scan_rx_overflow = true;
        UART2_Read(&scan_rx_byte, 1);
        return;
    }
    scan_rx_store(scan_rx_byte);
    // The driver takes one byte per request and has already cleared the
    // interrupt flag: drain whatever else is waiting in the hardware FIFO,
    // or the last bytes of a frame (its CR) could stay there until more come.
    // A byte with a framing or parity error is dropped and the read marked
    // bad (audit Carbon SM-NEW-01: reading it clears the error bits)
    while (U2STAbits.URXDA) {
        bool bad = U2STAbits.FERR || U2STAbits.PERR;
        uint8_t b = (uint8_t)U2RXREG;
        if (bad) { scan_rx_overflow = true; } else { scan_rx_store(b); }
    }
    UART2_Read(&scan_rx_byte, 1);
}

static void scan_rx_start(void) {
    idle_hold = true;
    scan_rx_head = 0;
    scan_rx_tail = 0;
    scan_rx_overflow = false;
    UART2_ReadCallbackRegister(scan_rx_callback, 0);
    UART2_Read(&scan_rx_byte, 1);
}

static void scan_rx_stop(void) {
    idle_hold = false;
    UART2_ReadAbort();
    UART2_ReadCallbackRegister(NULL, 0);
    // The bytes were copied out: the ring keeps no copy of the last QR (a seed,
    // a passphrase) until the session ends (audit IND-M11)
    memzero(scan_rx_ring, sizeof(scan_rx_ring));
}

static bool scan_rx_get(uint8_t *b) {
    if (scan_rx_tail == scan_rx_head) { return false; }
    *b = scan_rx_ring[scan_rx_tail];
    scan_rx_tail = (uint16_t)((scan_rx_tail + 1u) & (SCAN_RX_RING_SIZE - 1u));
    return true;
}

// Scans an animated UR of type 'target' (uppercase, e.g. "UR:CRYPTO-PSBT/")
// and rebuilds its CBOR message in the fountain part buffer. Returns true if
// a complete message was received; *msg is NULL if it could not be joined.
// Where the code holds 'target' (upper case), in any case; -1 if it does not
static int scan_find_target(const char *code, int len, const char *target) {
    int tl = (int)strlen(target);
    for (int i = 0; i + tl <= len; i++) {
        int j = 0;
        while (j < tl) {
            char c = code[i + j];
            if (c >= 'a' && c <= 'z') { c -= ('a' - 'A'); }
            if (c != target[j]) { break; }
            j++;
        }
        if (j == tl) { return i; }
    }
    return -1;
}

static bool scan_has_target(const char *code, int len, const char *target) {
    return scan_find_target(code, len, target) >= 0;
}

// One line about a code that was read but not taken, over the previous one
static void scan_notice(const char *text) {
    char line[PSBT_VIEW_LINE_CHARS];
    size_t n = strlen(text);
    if (n > sizeof(line) - 1) { n = sizeof(line) - 1; }
    (void)memset(line, ' ', sizeof(line) - 1);
    (void)memcpy(line, text, n);
    line[sizeof(line) - 1] = '\0';
    text_at(5, 30, line, ST7735_YELLOW);
}

// Why a BBQr code was not taken, BBQR_ERR_HEADER onwards (rule 4)
static const char *const bbqr_error_text[] = {
    "BBQR CODE NOT READABLE", "BBQR ENCODING UNKNOWN", NULL, "BBQR OF ANOTHER FILE",
    "BBQR CODE NOT READABLE", "BBQR PARTS DO NOT MATCH", "BBQR FILE TOO BIG", "BBQR DATA DAMAGED"
};

static bool scan_bbqr_text;     // The last scan_ur_message() was a BBQr text file (type U)

// Also takes a BBQr series ("B$..." codes, any order, up to 850 characters): file
// type P (PSBT) for "UR:CRYPTO-PSBT/", U (text) otherwise; whichever of UR
// and BBQr comes first is the format of the scan.
static bool scan_ur_message(const char *target, const char *title, uint8_t **msg, uint32_t *msg_len) {
    char title_text[24];
    char not_this[32];                          // "NOT A " + the UR type + " QR" (audit IND-L1)
    const int target_len = (int)strlen(target);
    static const uint8_t scan_ack[7] = {0x02, 0x00, 0x00, 0x01, 0x00, 0x33, 0x31};

    *msg = NULL;
    *msg_len = 0;
    (void)strcpy(not_this, "NOT A ");                 // "NOT A UR:CRYPTO-PSBT QR"
    (void)strncat(not_this, target, (size_t)(target_len - 1 < 22 ? target_len - 1 : 22));
    (void)strcat(not_this, " QR");
    (void)strcpy(title_text, title);
    black_screen();
    draw_title(title_text, ST7735_LIGHTGREY);
    grid_back_only();
    // Progress bar above the button grid
    rectan(9, 92, 151, 97, WHITE);

    init_bytewords_lookup();
    uint32_t bbqr_cap;
    const char bbqr_type = (strcmp(target, "UR:CRYPTO-PSBT/") == 0) ? 'P' : 'U';
    // The buffer first, in its own statement: C does not say which argument of
    // a call is evaluated first, and the size must be set before it is read
    uint8_t *bbqr_buf = fountain_large_buffer(&bbqr_cap);
    bbqr_init(bbqr_buf, bbqr_cap, bbqr_type);       // Also resets the fountain
    bool bbqr_done = false;
    scan_bbqr_text = false;

    char burst_buffer[MAX_UR_PAYLOAD_LEN * 2 + 50];

    // Clear OERR flag and flush buffer ONLY once at startup
    if (U2STAbits.OERR) { U2STAbits.OERR = 0; }
    while (U2STAbits.URXDA) { (void)U2RXREG; }

    // Scanner settings for this scan only (its RAM, restored on exit):
    //  - 0x0060 CR after each code, so a frame ends as soon as it is complete
    //  - 0x0005 no pause between reads
    //  - 0x0013 the same code is ignored for 500 ms (a Sparrow frame stays
    //    on screen ~250 ms), so one frame is not processed again and again
    //  - 0x0000 continuous mode: reads and sends codes with no trigger
    // The mode is changed last: if anything fails the scanner stays in
    // command triggered mode and the scan uses triggers instead.
    gm861_backup_t gm861_regs[4];               // Restored in this order: mode first
    (void)memset(gm861_regs, 0, sizeof(gm861_regs));
    gm861_lock_setting_codes();                 // Continuous mode reads whatever is shown
    bool continuous =
        gm861_override(&gm861_regs[1], GM861_ZONE_OUTPUT, GM861_TAIL_TYPE_MASK | GM861_TAIL_ENABLE, GM861_TAIL_ENABLE) &&
        gm861_override(&gm861_regs[2], GM861_ZONE_BREAK, 0xFF, 0x00) &&
        gm861_override(&gm861_regs[3], GM861_ZONE_SAME_CODE, 0xFF, GM861_SAME_CODE_ON | 5) &&
        gm861_override(&gm861_regs[0], GM861_ZONE_MODE, GM861_MODE_MASK, GM861_MODE_CONTINUOUS);
    if (!continuous) {
        text_at(10, 20, "SCANNER SETUP FAILED", ST7735_YELLOW);
    }

    // Fallback, command triggered mode (manual 3.4): each trigger answers
    // 02 00 00 01 00 33 31 and reads ONE code, then stops. A trigger sent
    // while the scanner is still busy is ignored, so wait for the ACK.
    scan_rx_start();
    uint32_t last_activity = _CP0_GET_COUNT();
    uint32_t trigger_sent = last_activity;
    bool awaiting_ack = false;
    if (!continuous) {
        trigger_gm861_scanner();
        awaiting_ack = true;
    }

    bool psbt_recovered = false;
    uint32_t expected_msg_len = 0;
    uint32_t single_len = 0;                    // A single part UR: the whole message in one code
    int drop_codes = 0;                         // Codes still to drop after bytes were lost

    while (BT1 == 1 && !idle_expired()) {       // AUTO UNLOAD leaves like BACK: the scanner is restored
        SYS_Tasks(); // Keep MCU watchdog alive in the main loop

        // Bytes were lost (the ring buffer filled up, or the line reported
        // an error): the code being read and the next one may miss bytes, and
        // a BBQr part has no checksum, so both are dropped, never decoded
        // (audit Carbon SM-NEW-03, 2026-12-17)
        if (scan_rx_overflow) {
            scan_rx_overflow = false;
            drop_codes = 2;
        }

        uint8_t rx;
        if (scan_rx_get(&rx)) {
            int burst_idx = 0;
            uint32_t last_byte = _CP0_GET_COUNT();
            bool have_byte = true;
            bool too_long = false;              // More than the buffer: the rest is read and dropped

            // A frame ends with CR/LF or, if the scanner sends none, with a
            // short silence measured in real time. A code longer than the
            // buffer is read to its end and dropped whole, so its tail is
            // never taken for another code.
            while (BT1 == 1) {
                if (have_byte) {
                    last_byte = _CP0_GET_COUNT();
                    if (rx == '\r' || rx == '\n') {
                        if (burst_idx > 0 || too_long) { break; }
                    } else if (burst_idx < (int)sizeof(burst_buffer) - 1) {
                        burst_buffer[burst_idx++] = (char)rx;
                    } else {
                        too_long = true;
                    }
                } else if ((uint32_t)(_CP0_GET_COUNT() - last_byte) >= SCAN_FRAME_GAP_MS * CORE_TICKS_PER_MS) {
                    break;
                }
                SYS_Tasks(); // Keep MCU alive during long UART bursts
                have_byte = scan_rx_get(&rx);
            }
            burst_buffer[burst_idx] = '\0';

            // Trigger mode: the ACK may come right before the code
            if (burst_idx >= 7 && memcmp(burst_buffer, scan_ack, sizeof(scan_ack)) == 0) {
                burst_idx -= 7;
                (void)memmove(burst_buffer, &burst_buffer[7], (size_t)burst_idx + 1);
            }
            // A code was read, so this is not idle time. The ACK alone does not
            // count: one comes for every trigger, with nothing in front of the
            // scanner, and AUTO UNLOAD never fired here (found by the monkey)
            if (burst_idx > 0) { idle_touch(); }

            // Bytes lost while this code was read: it is dropped, and so is
            // the next one, which may have lost its first bytes
            if (scan_rx_overflow) {
                scan_rx_overflow = false;
                drop_codes = 2;
            }
            bool damaged = false;
            if (drop_codes > 0 && (burst_idx > 0 || too_long)) {
                drop_codes--;
                damaged = true;
                scan_notice("CODE READ WITH ERRORS");
            }

            // A code longer than the buffer is from too dense a QR (BBQr:
            // Sparrow low and medium fit; UR: low)
            if (too_long && !damaged) { scan_notice("LOWER THE QR DENSITY"); }

            // BBQr: each part goes to its place
            bool is_bbqr = !too_long && !damaged && bbqr_is_part(burst_buffer, (uint32_t)burst_idx);
            bool ur_ok = !too_long && !damaged && !is_bbqr && bbqr_total() == 0;
            if (is_bbqr) {
                if (fountain_get_rank() > 0) {
                    scan_notice("MIXED UR AND BBQR");
                } else {
                    bbqr_result_t r = bbqr_add_part(burst_buffer, (uint32_t)burst_idx);
                    if (r == BBQR_COMPLETE) {
                        bbqr_done = true;
                    } else if (r == BBQR_ERR_TYPE) {
                        scan_notice((bbqr_type == 'P') ? "BBQR IS NOT A PSBT" : "BBQR IS NOT TEXT");
                    } else if (r >= BBQR_ERR_HEADER) {
                        scan_notice(bbqr_error_text[r - BBQR_ERR_HEADER]);
                    }
                    if (bbqr_total() > 0) {
                        uint32_t fill = (140u * bbqr_received()) / bbqr_total();
                        if (fill > 0) { rectan(10, 93, 10 + fill, 96, ST7735_GREEN); }
                    }
                }
            } else if (!too_long && !damaged && !ur_ok && burst_idx > 15) {
                scan_notice("MIXED UR AND BBQR");
            }

            // A code that is not a frame of this UR type is said on screen
            // instead of being ignored
            if (ur_ok && burst_idx > 15 && !scan_has_target(burst_buffer, burst_idx, target)) {
                scan_notice(not_this);
            }

            if (ur_ok && burst_idx > target_len) {
                char *header_start = NULL;

                for (int i = 0; i <= burst_idx - target_len; i++) {
                    bool match = true;
                    for (int j = 0; j < target_len; j++) {
                        char cu = burst_buffer[i + j];
                        if (cu >= 'a' && cu <= 'z') { cu -= ('a' - 'A'); } 
                        if (cu != target[j]) { match = false; break; }
                    }
                    if (match) { header_start = &burst_buffer[i]; break; }
                }

                if (header_start != NULL) {
                    char *payload_start = header_start + target_len;
                    char *payload_clean = NULL;

                    for (int i = 0; payload_start[i] != '\0'; i++) {
                        if (payload_start[i] == '/') {
                            payload_clean = &payload_start[i + 1];
                            break;
                        }
                    }

                    if (payload_clean == NULL && (fountain_get_rank() > 0)) {
                        // A single part UR would be decoded over the parts received (audit R4)
                        scan_notice("UR OF ANOTHER MESSAGE");
                    } else if (payload_clean == NULL) {
                        uint32_t cap;
                        uint8_t *single_buf = fountain_scratch_buffer(&cap);    // Its size before the call that reads it
                        single_len = ur_decode_single(payload_start, single_buf, cap);
                        if (single_len == 0) { scan_notice("UR CODE NOT READABLE"); }
                    }

                    if (payload_clean != NULL) {
                        uint8_t decoded_bytes[512]; 
                        uint32_t decoded_len = 0;
                        bool decode_error = false;

                        int payload_char_len = strlen(payload_clean);
                        if ((payload_char_len % 2 != 0) || (payload_char_len < 10)) {
                            decode_error = true;
                        } else {
                            for (int k = 0; k < payload_char_len; k += 2) {
                                int val = decode_bytewords_pair(payload_clean[k], payload_clean[k+1]);
                                if (val == -1) { decode_error = true; break; }
                                if (decoded_len < sizeof(decoded_bytes)) {
                                    decoded_bytes[decoded_len++] = (uint8_t)val;
                                } else {
                                    decode_error = true; break;
                                }
                            }
                        }

                        // Per-frame Bytewords CRC-32 verification
                        if (!decode_error && decoded_len > 4) {
                            uint32_t bw_data_len = decoded_len - 4;
                            
                            // Extract the 4-byte Big-Endian CRC appended to the Bytewords payload
                            uint32_t expected_bw_crc = ((uint32_t)decoded_bytes[bw_data_len] << 24) |
                                                       ((uint32_t)decoded_bytes[bw_data_len + 1] << 16) |
                                                       ((uint32_t)decoded_bytes[bw_data_len + 2] << 8)  |
                                                       ((uint32_t)decoded_bytes[bw_data_len + 3]);

                            // Compute CRC-32 over the frame CBOR data using ur_crc32_update()
                            uint32_t calc_bw_crc = ur_crc32_update(0xFFFFFFFFU, decoded_bytes, bw_data_len) ^ 0xFFFFFFFFU;

                            if (calc_bw_crc == expected_bw_crc) {
                                decoded_len = bw_data_len;
                            } else {
                                decode_error = true; // Reject corrupted UART frame before it pollutes Fountain XOR
                            }
                        } else {
                            decode_error = true;
                        }

                        if (!decode_error && decoded_len > 0) {
                            if (decoded_bytes[0] == 0x85) { 
                                uint32_t cursor = 1, cbor_seq = 0, cbor_total = 0, cbor_msg_len = 0, cbor_checksum = 0;
                                // The four numbers, then the fragment's length, all inside the
                                // frame; part 0 or an empty message is not a UR part (audit IND-H6)
                                bool head_ok = read_cbor_uint(decoded_bytes, decoded_len, &cursor, &cbor_seq) &&
                                               read_cbor_uint(decoded_bytes, decoded_len, &cursor, &cbor_total) &&
                                               read_cbor_uint(decoded_bytes, decoded_len, &cursor, &cbor_msg_len) &&
                                               read_cbor_uint(decoded_bytes, decoded_len, &cursor, &cbor_checksum) &&
                                               cbor_seq >= 1 && cbor_msg_len > 0 && cursor < decoded_len;
                                uint32_t frag_len = 0;
                                if (head_ok && (decoded_bytes[cursor] & 0xE0) == 0x40) {
                                    uint8_t v = decoded_bytes[cursor++] & 0x1F;
                                    if (v < 24) { frag_len = v; }
                                    else if (v == 24 && cursor < decoded_len) { frag_len = decoded_bytes[cursor++]; }
                                    else if (v == 25 && cursor + 1 < decoded_len) {
                                        frag_len = ((uint32_t)decoded_bytes[cursor] << 8) | decoded_bytes[cursor + 1];
                                        cursor += 2;
                                    }
                                }

                                // Fragments over the decoder's part size (Sparrow medium)
                                // or too many parts: said on screen, never ignored
                                if (frag_len > MAX_PAYLOAD_LEN) {
                                    scan_notice("LOWER THE QR DENSITY");
                                } else if (cbor_total > MAX_FOUNTAIN_PARTS) {
                                    scan_notice("UR MESSAGE TOO BIG");
                                } else if (frag_len > 0 && (cursor + frag_len) <= decoded_len) {
                                    uint8_t *fragment_data = &decoded_bytes[cursor];
                                    
                                    bool complete = fountain_process_frame(cbor_seq, cbor_total, cbor_msg_len, cbor_checksum, fragment_data, frag_len);
                                    if (fountain_frame_refused()) { scan_notice("UR OF ANOTHER MESSAGE"); }
                                    
                                    // Progress = independent frames kept / total fragments
                                    if (cbor_total > 0) {
                                        uint32_t pure = fountain_get_rank();
                                        if (pure > cbor_total) { pure = cbor_total; }
                                        uint32_t fill = (140u * pure) / cbor_total;
                                        if (fill > 0) { rectan(10, 93, 10 + fill, 96, ST7735_GREEN); }
                                    }

                                    if (complete) {
                                        uint32_t crc = 0xFFFFFFFFU;
                                        uint32_t bytes_checked = 0;
                                        
                                        // Rebuild complete message to check final CRC32
                                        for (uint32_t i = 0; i < cbor_total; i++) {
                                            uint8_t *part_data = fountain_get_part(i);
                                            uint32_t part_len = fountain_get_part_length(i);
                                            
                                            // Truncate trailing XOR padding from the final fragment
                                            if (bytes_checked + part_len > cbor_msg_len) {
                                                part_len = cbor_msg_len - bytes_checked;
                                            }
                                            crc = ur_crc32_update(crc, part_data, part_len);
                                            bytes_checked += part_len;
                                            if (bytes_checked >= cbor_msg_len) { break; }
                                        }
                                        crc ^= 0xFFFFFFFFU;

                                        if (crc == cbor_checksum) {
                                            psbt_recovered = true;
                                            expected_msg_len = cbor_msg_len; 
                                            break; // Break the URXDA loop
                                        } else {
                                            // The parts joined do not give the message checksum: never used,
                                            // the scan starts again
                                            scan_notice("UR CHECKSUM FAILED");
                                            rectan(10, 93, 150, 96, WHITE);     // Empty progress bar, as it starts
                                            fountain_init();
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            
            // Trigger mode only: anything received (the ACK or a code) means the
            // last trigger was accepted; after a code the scanner has stopped,
            // so trigger the next read. The ACK alone (7 bytes) must not.
            awaiting_ack = false;
            last_activity = _CP0_GET_COUNT();
            if (!continuous && burst_idx > 15) {
                trigger_gm861_scanner();
                trigger_sent = _CP0_GET_COUNT();
                awaiting_ack = true;
            }

        } else if (!continuous) {
            uint32_t now = _CP0_GET_COUNT();
            if (awaiting_ack && (uint32_t)(now - trigger_sent) >= SCAN_ACK_TIMEOUT_MS * CORE_TICKS_PER_MS) {
                // No ACK: the scanner was still busy and ignored the trigger
                trigger_gm861_scanner();
                trigger_sent = now;
            } else if (!awaiting_ack && (uint32_t)(now - last_activity) >= SCAN_RETRIGGER_MS * CORE_TICKS_PER_MS) {
                // Nothing received for a while: the read session ended (no QR
                // in view or it timed out), so start a new one
                trigger_gm861_scanner();
                trigger_sent = now;
                awaiting_ack = true;
            }
        }
        
        if (psbt_recovered || single_len > 0 || bbqr_done) { break; }
    }

    // Back to polled reception, then give the GM861 its original settings
    // (mode first, so it stops reading), so other functions never see the
    // continuous reads or the CR tail. Reported if it cannot be done.
    scan_rx_stop();
    bool gm861_restored = true;
    for (uint32_t i = 0; i < sizeof(gm861_regs) / sizeof(gm861_regs[0]); i++) {
        if (!gm861_restore(&gm861_regs[i])) { gm861_restored = false; }
    }
    if (!gm861_restored) {
        black_screen();
        draw_title("SCANNER RESET FAILED", ST7735_RED);
        text_lines(5, 25, 10, "TURN THE DEVICE OFF\nAND ON BEFORE USING\nOTHER QR FUNCTIONS", ST7735_WHITE);
        grid_OK_back();
        psbt_wait_key();
    }

    if (psbt_recovered) {
        // The part buffer becomes one contiguous message (no extra RAM)
        *msg = fountain_assemble_message(expected_msg_len);
        *msg_len = expected_msg_len;
    } else if (single_len > 0) {
        uint32_t cap;
        *msg = fountain_scratch_buffer(&cap);   // Decoded there already
        *msg_len = single_len;
    } else if (bbqr_done) {
        // Joined (and inflated) at the start of the buffer, within what a
        // PSBT may use there; the reason on screen if it cannot be
        uint32_t cap, n;
        uint8_t *base = fountain_scratch_buffer(&cap);
        bbqr_result_t r = bbqr_finish(cap, &n);
        if (r == BBQR_COMPLETE) {
            *msg = base;
            *msg_len = n;
            scan_bbqr_text = (bbqr_type == 'U');
        } else {
            memzero(base, bbqr_cap);
            psbt_sd_message("BBQR NOT READ", (char *)bbqr_error_text[r - BBQR_ERR_HEADER]);
            bbqr_done = false;
        }
    }
    memzero(burst_buffer, sizeof(burst_buffer));

    wait_back_released(); // Wait for button release
    return psbt_recovered || single_len > 0 || bbqr_done;
}

// SIGN > FROM QR: animated "ur:crypto-psbt", then review and signing
void scan_ur_animated_qr(void) {
    uint8_t *msg;
    uint32_t len;

    if (!scan_ur_message("UR:CRYPTO-PSBT/", "SCANNING PSBT", &msg, &len)) { return; }
    if (msg == NULL) {
        (void)show_psbt_details(NULL, 0);   // Shows the error
    } else {
        uint32_t capacity;
        (void)fountain_scratch_buffer(&capacity);   // Same buffer; the message starts at its base
        psbt_source_name[0] = '\0';
        psbt_review_and_sign(msg, len, capacity);
    }
}

static int qr_read_raw(uint8_t *out, uint32_t cap, bool keep_tail);    // With QR READER

// A descriptor QR: the first code is read like QR READER does (stored
// scanner setup, the end of a code is 50 ms of silence, into the fountain
// buffer), so a long static text QR such as the one in Sparrow's PDF arrives
// whole: the descriptor text, or a single part "ur:crypto-output" (the QR
// of Sparrow's PDF, about 1,300 characters); a frame of the animated one,
// or a BBQr part (a text file, type U), hands over to the UR scan.
// *is_text: the descriptor text is in *msg (NUL terminated), else *msg is
// the CBOR. False if BACK was pressed. Then
// "CHECKING THE DESCRIPTOR" stays on screen while it is parsed and checked.
static bool scan_descriptor_qr(uint8_t **msg, uint32_t *len, bool *is_text) {
    uint32_t cap;
    uint8_t *buf = fountain_scratch_buffer(&cap);

    *msg = NULL;
    *len = 0;
    *is_text = false;
    black_screen();
    draw_title("SCANNING DESCRIPTOR", ST7735_LIGHTGREY);
    text_at(5, 45, "UR, BBQR OR TEXT QR", ST7735_WHITE);
    text_at(5, 70, "SCANNING...", ST7735_CYAN);
    grid_back_only();
    while (1) {
        int n = qr_read_raw(buf, cap, false);
        app_tasks();
        if (BT1 == 0) {
            memzero(buf, cap);
            wait_back_released();
            return false;
        }
        int at = (n > 0) ? scan_find_target((const char *)buf, n, "UR:CRYPTO-OUTPUT/") : -1;
        if (n < 0) {
            scan_notice("QR TOO LONG OR DATA LOST");
        } else if (at >= 0 && strchr((const char *)&buf[at + 17], '/') == NULL) {
            // Single part (Sparrow's PDF): the whole CBOR in this code
            uint32_t got = ur_decode_single((const char *)&buf[at + 17], buf, cap);
            if (got > 0) {
                *msg = buf;
                *len = got;
                return true;
            }
            scan_notice("UR CODE NOT READABLE");
        } else if (at >= 0 || (n > 0 && bbqr_is_part((const char *)buf, (uint32_t)n))) {
            // A frame of the animated UR, or a BBQr part (text file)
            memzero(buf, (size_t)n);
            bool ok = scan_ur_message("UR:CRYPTO-OUTPUT/", "SCANNING DESCRIPTOR", msg, len);
            *is_text = scan_bbqr_text;
            return ok;
        } else if (n > 0) {
            *msg = buf;
            *len = (uint32_t)n;
            *is_text = true;
            return true;
        }
    }
}

// What the device does between the scan and the review (the review derives
// receive address 0 from every cosigner key)
static void descriptor_checking_screen(void) {
    black_screen();
    draw_title("SCANNING DESCRIPTOR", ST7735_LIGHTGREY);
    text_at(5, 45, "CHECKING THE DESCRIPTOR", ST7735_CYAN);
}

// IMPORT DESCRIPTOR > FROM QR: the animated "Output Descriptor" QR of
// Sparrow (ur:crypto-output), or a static QR with the descriptor text (the
// PDF that Sparrow prints), then the same checks and review as from SD.
// Not inlined: the parsed copy lives on the stack only during the call.
static __attribute__((noinline)) void import_descriptor_from_qr(void) {
    uint8_t *msg;
    uint32_t len;
    char text[24];
    desc_wallet_t w;
    bool is_text;

    if (!scan_descriptor_qr(&msg, &len, &is_text)) { return; }
    if (msg == NULL) {
        psbt_sd_message("QR ERROR", "PARTS DO NOT JOIN");
        return;
    }
    descriptor_checking_screen();
    desc_result_t r = is_text ? desc_parse((const char *)msg, len, &w) : desc_parse_cbor(msg, len, &w);
    if (r != DESC_OK) {
        (void)strcpy(text, desc_error_text(r));
        psbt_sd_message("DESCRIPTOR REFUSED", text);
        return;
    }
    descriptor_check_and_load(&w);
    memzero(&w, sizeof(w));
}


// ============================================================================
// SCAN ADDRESS: is a scanned address one of ours?
// ============================================================================

#define ADDRESS_CHECK_COUNT 20      // First receive and change addresses checked

// What the address of m/purpose'/0'/account'/chain/index pays to (from the
// cached branch): the 20 byte key hash (script hash for nested), or for
// taproot the 32 byte output key
static bool bip84_address_hash(uint32_t chain, uint32_t index, uint8_t prog[32]) {
    HDNode node = (chain == 0) ? bip84_receive_node_cache : bip84_change_node_cache;
    bool ok = hdnode_private_ckd(&node, index) != 0;
    if (ok) {
        hdnode_fill_public_key(&node);
        if (single_taproot()) {
            ok = psbt_taproot_output_key(node.public_key, prog);
        } else {
            single_script_hash(node.public_key, single_nested(), prog);
        }
    }
    memzero(&node, sizeof(node));   // Holds a private key
    return ok;
}

// One code from the GM861 with its stored setup (command triggered), as raw
// bytes: spaces and binary data kept, the trigger ACK removed. Received
// through the UART2 interrupt ring, so long codes are not lost. Returns its
// length (out is NUL terminated), 0 if nothing was read (or BACK was pressed
// while waiting), -1 if it did not fit in cap - 1 bytes or bytes were dropped.
// The only scanner read of the firmware besides the animated UR scan.
// keep_tail: binary codes (a Compact SeedQR) keep every byte; otherwise a CR
// or LF at the end, a scanner tail if one was set up, is dropped.
static int qr_read_raw(uint8_t *out, uint32_t cap, bool keep_tail) {
    static const uint8_t scan_ack[7] = {0x02, 0x00, 0x00, 0x01, 0x00, 0x33, 0x31};
    uint32_t n = 0;
    bool ack_checked = false, too_long = false;
    uint8_t b;

    gm861_lock_setting_codes();
    if (U2STAbits.OERR) { U2STAbits.OERR = 0; }
    while (U2STAbits.URXDA) { (void)U2RXREG; }
    scan_rx_start();
    trigger_gm861_scanner();
    uint32_t start = _CP0_GET_COUNT();
    uint32_t last = start;
    while (true) {
        uint32_t now = _CP0_GET_COUNT();
        if (scan_rx_get(&b)) {
            if (n < cap - 1) { out[n++] = b; }
            else { too_long = true; }
            last = now;
            if (!ack_checked && n == sizeof(scan_ack)) {
                ack_checked = true;
                if (memcmp(out, scan_ack, sizeof(scan_ack)) == 0) { n = 0; }    // Only the ACK so far
            }
            continue;
        }
        if (n == 0 && !too_long) {
            if ((uint32_t)(now - start) > 5000u * CORE_TICKS_PER_MS) { break; }     // No code
            if (BT1 == 0) { break; }                                            // BACK while waiting
        } else if ((uint32_t)(now - last) > 50u * CORE_TICKS_PER_MS) {
            break;                                                          // End of the code
        }
    }
    scan_rx_stop();
    while (!keep_tail && n > 0 && (out[n - 1] == '\r' || out[n - 1] == '\n')) { n--; }     // Tail of the scanner, if any
    out[n] = 0;
    if (too_long || scan_rx_overflow) { return -1; }
    return (int)n;
}

// Screen of SCAN ADDRESS before a scan
static void print_address_scan_screen(void) {
    black_screen();
    draw_title((char*)menu_addresses[cADDRESS_SCAN], ST7735_LIGHTGREY);
    text_lines(5, 20, 10, "SCAN THE ADDRESS QR\nTO CHECK IF IT IS IN\nTHE FIRST 20 RECEIVE\nAND CHANGE ADDRESSES", ST7735_WHITE);
    grid_scan_back();
}

// The address of the last scan is kept in shown_addr (the ADDRESSES cache,
// marked invalid, so it is never shown as one of ours) for "+20": RIGHT looks
// for it in the next 20 receive and change indexes. 0: nothing to continue.
static uint32_t scan_next_index;

// Looks for the scanned address (in shown_addr) among receive and change
// from..from+19 of the current account, with the progress on screen (BACK
// cancels). The result stays on screen: OK scans again, RIGHT (+20) goes on
// with the next 20 when it was not found, BACK leaves.
// Multisig SCAN ADDRESS: the receive and change branch of every cosigner key
// (chain code and public key), derived once per search into the fountain
// buffer (free while the scanned address waits in shown_addr), so each
// address takes one public derivation per cosigner instead of two
typedef struct {
    uint8_t chain[32];
    uint8_t pub[33];
} ms_branch_t;

// Is the multisig address at chain / index of the loaded wallet the scanned
// one: the P2WSH program (prog, from the bech32 text) or, nested, the 3... text
static bool ms_scan_same(const ms_branch_t *br, uint32_t index, const char *addr, const uint8_t *prog) {
    uint8_t keys[DESC_MAX_KEYS][33];
    uint8_t chain[32], ws[3 + 34 * DESC_MAX_KEYS], h[32];
    char text[40];
    for (uint8_t k = 0; k < ms_wallet.key_count; k++) {
        if (!psbt_public_ckd(br[k].chain, br[k].pub, index, chain, keys[k])) { return false; }
    }
    uint32_t len = desc_witness_script((const uint8_t (*)[33])keys, ms_wallet.key_count, ms_wallet.threshold,
                                       ms_wallet.sorted, ws);
    if (!ms_wallet.nested) {
        SHA256_CTX ctx;
        sha256_init(&ctx);
        sha256_update(&ctx, ws, len);
        sha256_final(&ctx, h);
        return memcmp(h, prog, 32) == 0;
    }
    return ms_script_address(&ms_wallet, ws, len, h, text, sizeof(text)) && strcmp(text, addr) == 0;
}

static void search_scanned_address(uint32_t from) {
    char line[32];
    uint8_t prog[40];
    uint8_t hash[32];
    size_t prog_len = 0;
    int ver = -1;
    bool base58 = single_nested() || single_legacy();
    bool multi = bip84_multisig_mode;
    const char *addr = shown_addr;
    ms_branch_t *br = NULL;
    uint32_t n = ms_wallet.key_count;

    if (!base58) { (void)segwit_addr_decode(&ver, prog, &prog_len, net_hrp(bip84_testnet), addr); }    // Checked by the scan
    scan_next_index = 0;
    rectan(0, 45, 159, 100, ST7735_BLACK);
    rectan(GRID_X, 105, GRID_X + 90, 125, ST7735_BLACK);
    grid_back_only();
    if (multi) {                                // The two branches of every cosigner first
        uint32_t size;
        br = (ms_branch_t *)fountain_scratch_buffer(&size);
        key_progress_phase("COSIGNER KEYS", (uint8_t)(2 * n));
        for (uint32_t c = 0; c < 2; c++) {
            for (uint32_t k = 0; k < n; k++) {
                if (!psbt_public_ckd(ms_wallet.keys[k].chain_code, ms_wallet.keys[k].public_key, c,
                                     br[c * n + k].chain, br[c * n + k].pub)) {
                    text_at(5, 50, "BAD COSIGNER KEY", ST7735_RED);
                    grid_labels("BACK", NULL, "SCAN", NULL, NULL, NULL);
                    return;
                }
                key_progress_step();
            }
        }
    }
    // Receive and change i together, so low indexes are found first
    key_progress_phase("CHECKING 40 ADDRESSES", 2 * ADDRESS_CHECK_COUNT);
    int found_chain = -1;
    uint32_t found_index = 0;
    bool cancelled = false;
    for (uint32_t i = from; i < from + ADDRESS_CHECK_COUNT && found_chain < 0 && !cancelled; i++) {
        for (uint32_t chain = 0; chain < 2; chain++) {
            if (BT1 == 0) {
                cancelled = true;
                break;
            }
            (void)fmt(line, "%s%u   ", chain ? "CHANGE " : "RECEIVE ", (uint32_t)i);
            text_at(10, 72, line, ST7735_CYAN);
            bool same;
            if (multi) {
                same = ms_scan_same(&br[chain * n], i, addr, prog);
            } else if (base58) {
                BitcoinBip84Result r;
                same = get_current_bip84_result(chain, i, &r) && strcmp(r.address, addr) == 0;
            } else {
                same = bip84_address_hash(chain, i, hash) && memcmp(hash, prog, prog_len) == 0;
            }
            if (same) {
                found_chain = (int)chain;
                found_index = i;
                break;
            }
            key_progress_step();
        }
    }
    wait_back_released();
    rectan(0, 45, 159, 100, ST7735_BLACK);

    const char *more = NULL;
    if (cancelled) {
        text_at(5, 50, "CHECK CANCELLED", ST7735_YELLOW);
    } else if (found_chain >= 0) {
        text_at(5, 50, "ADDRESS IS YOURS", ST7735_GREEN);
        (void)fmt(line, "%s%u", found_chain ? "CHANGE " : "RECEIVE ", (uint32_t)found_index);
        text_at(5, 60, line, ST7735_GREEN);
        // m/84'/0'/0'/1/5, multisig m/48'/0'/0'/2'/1/5
        (void)fmt(line, "m/%u%s%u", (uint32_t)(multi ? 48 : single_purpose()), bip84_testnet ? "'/1'/" : "'/0'/", (uint32_t)bip84_account_index);
        if (multi) { (void)strcat(line, single_nested() ? "'/1" : "'/2"); }
        (void)strcat(line, found_chain ? "'/1/" : "'/0/");
        strcat_num(line, found_index);
        text_at(5, 70, line, ST7735_CYAN);
    } else {
        // "NOT IN INDEX 20-39"
        (void)fmt(line, "NOT IN INDEX %u-%u", (uint32_t)from, (uint32_t)(from + ADDRESS_CHECK_COUNT - 1));
        text_at(5, 50, line, ST7735_YELLOW);
        text_at(5, 60, "RECEIVE / CHANGE OF", ST7735_WHITE);
        (void)fmt(line, "ACCOUNT %u", (uint32_t)bip84_account_index);
        text_at(5, 70, line, ST7735_WHITE);
        scan_next_index = from + ADDRESS_CHECK_COUNT;
        more = "+20";
    }
    rectan(GRID_X, 105, GRID_X + 90, 125, ST7735_BLACK);
    grid_labels("BACK", NULL, "SCAN", NULL, NULL, more);
}

// Scans an address, checks that it is of the wallet's script type, and looks
// for it among receive and change 0..19 (search_scanned_address())
static void check_scanned_address(void) {
    char text[200];                             // A payment URI with amount and label fits
    uint8_t prog[40];
    size_t prog_len = 0;
    int ver = -1;

    scan_next_index = 0;
    text_at(5, 70, "SCANNING...", ST7735_CYAN);
    int got = qr_read_raw((uint8_t *)text, sizeof(text), false);
    int len = got;
    int k = 0;
    for (int i = 0; i < len; i++) {             // An address: printable characters only
        if (text[i] > 0x20 && text[i] < 0x7F) { text[k++] = text[i]; }
    }
    text[k] = '\0';
    len = k;
    print_address_scan_screen();
    rectan(0, 15, 159, 60, ST7735_BLACK);

    // A payment URI carries the address between "bitcoin:" and "?"
    char *addr = text;
    if (len > 8 && (strncmp(text, "bitcoin:", 8) == 0 || strncmp(text, "BITCOIN:", 8) == 0)) { addr += 8; }
    char *q = strchr(addr, '?');
    if (q != NULL) { *q = '\0'; }

    if (len == 0) {
        text_at(5, 20, (got < 0) ? "QR TOO LONG OR DATA LOST" : "NO QR DETECTED", ST7735_RED);
        grid_confirm("SCAN");
        return;
    }
    draw_bip84_wrapped_text(addr, 5, 15, PSBT_VIEW_LINE_CHARS, 3);
    bool base58 = single_nested() || single_legacy();
    // "NOT A 1... ADDRESS", "NOT A TB1P... ADDRESS"...: the prefix of the script
    // type (its own buffer: addr points into text)
    char why[28];
    (void)fmt(why, "NOT A %s ADDRESS", script_prefix[bip84_testnet][bip84_script]);
    bool wrong_type;
    if (base58) {
        // 3... and 1... (2... and m/n... on testnet) are compared as text with each address of ours
        char c = addr[0];
        wrong_type = strlen(addr) >= sizeof(shown_addr) ||
                     (single_legacy() ? (bip84_testnet ? (c != 'm' && c != 'n') : c != '1')
                                      : c != (bip84_testnet ? '2' : '3'));
    } else if (!segwit_addr_decode(&ver, prog, &prog_len, net_hrp(bip84_testnet), addr)) {
        text_at(5, 50, "NOT A BITCOIN ADDRESS", ST7735_RED);
        text_at(5, 60, bip84_testnet ? "(OR NOT TB1 / TESTNET)" : "(OR NOT BC1 / MAINNET)", ST7735_WHITE);
        grid_confirm("SCAN");
        return;
    } else {                                    // Multisig native: P2WSH, a 32 byte program
        wrong_type = single_taproot() ? (ver != 1 || prog_len != 32) :
                     (ver != 0 || prog_len != (bip84_multisig_mode ? 32u : 20u));
    }
    if (wrong_type) {
        text_at(5, 50, why, ST7735_YELLOW);
        text_at(5, 60, "NOT FROM THIS WALLET", ST7735_WHITE);
        grid_confirm("SCAN");
        return;
    }
    shown_addr_valid = false;                   // Not an address of ours: never shown from the cache
    (void)strcpy(shown_addr, addr);                   // At most 62 characters (checked above)
    search_scanned_address(0);
}

// ============================================================================
// Permanent settings (settings.c): changes are confirmed, then saved in flash
// ============================================================================

static uint32_t setting_pending;    // Flags to save when the user confirms

// AUTO UNLOAD in the flags, three bits.
// The field holds 7 - (option ^ IDLE_DEFAULT_OPTION), so 7 (a blank page,
// no record yet) is the factory default, 10 minutes (audit L11: the seed is
// not left loaded by mistake), and every option has its own value
#define IDLE_DEFAULT_OPTION 2u              // menu_idle[2], 10 MINUTES
static uint8_t idle_field(uint8_t option) {
    return (uint8_t)((7u - (option ^ IDLE_DEFAULT_OPTION)) << SETTING_IDLE_SHIFT);
}

static uint8_t idle_from_flags(uint8_t flags) {
    uint8_t option = (uint8_t)((7u - ((flags & SETTING_IDLE_MASK) >> SETTING_IDLE_SHIFT)) ^ IDLE_DEFAULT_OPTION);
    return (option < cIDLE_n_opt) ? option : IDLE_DEFAULT_OPTION;
}

// KEF ITERATIONS of the flags: out of range (a damaged record) is the default
static uint8_t kef_steps_from(uint32_t flags) {
    uint8_t steps = SETTING_KEF_STEPS(flags);
    return (steps >= 1 && steps <= cKEF_STEPS_MAX) ? steps : KEF_DEFAULT_STEPS;
}

// The flags with another AUTO UNLOAD option, or other KEF ITERATIONS steps; the
// rest kept. 16 bits: the KEF field is the high byte (audit IND-H2: a cast to 8
// bits here reset KEF ITERATIONS to 10,000 when AUTO UNLOAD was changed)
static uint32_t flags_with_idle(uint32_t flags, uint8_t option) {
    return (flags & ~(uint32_t)SETTING_IDLE_MASK) | idle_field(option);
}

static uint32_t flags_with_kef(uint32_t flags, uint8_t steps) {
    return (flags & ~(uint32_t)SETTING_KEF_MASK) | SETTING_KEF_FIELD(steps);
}

// The settings in use as stored flags (the bytes of a record not used keep 1)
static uint32_t settings_flags_now(void) {
    return (SETTINGS_DEFAULT & ~(SETTING_KEF_MASK | SETTING_IDLE_MASK | SETTING_DECOY_OFF | SETTING_SEEDQR_OFF |
                                 SETTING_SDWRITE_OFF | SETTING_STOPWATCH_OFF | SETTING_PREVTX_OFF)) |
           SETTING_KEF_FIELD(kef_steps) | idle_field(idle_option) | (decoy_enabled ? 0u : SETTING_DECOY_OFF) |
           (seedqr_enabled ? 0u : SETTING_SEEDQR_OFF) | (sdwrite_enabled ? 0u : SETTING_SDWRITE_OFF) |
           (stopwatch_enabled ? 0u : SETTING_STOPWATCH_OFF) | (prevtx_optional ? 0u : SETTING_PREVTX_OFF);
}

// Asks to confirm the change of the selected setting (SeedQR, SD write or decoy game)
static void ask_setting_change(void) {
    uint32_t flags = settings_flags_now();
    bool new_on;

    if (settings_pointer == cSETTINGS_PREVTX) {
        flags ^= SETTING_PREVTX_OFF;
        new_on = (flags & SETTING_PREVTX_OFF) == 0;
    } else if (settings_pointer == cSETTINGS_SEEDQR) {
        flags ^= SETTING_SEEDQR_OFF;
        new_on = (flags & SETTING_SEEDQR_OFF) == 0;
    } else if (settings_pointer == cSETTINGS_SDWRITE) {
        flags ^= SETTING_SDWRITE_OFF;
        new_on = (flags & SETTING_SDWRITE_OFF) == 0;
    } else if (settings_pointer == cSETTINGS_STOPWATCH) {
        flags ^= SETTING_STOPWATCH_OFF;
        new_on = (flags & SETTING_STOPWATCH_OFF) == 0;
    } else {
        flags ^= SETTING_DECOY_OFF;
        new_on = (flags & SETTING_DECOY_OFF) == 0;
    }
    setting_pending = flags;
    print_setting_confirm(settings_pointer, new_on, 0);
    estado = CONFIRM_SETTING;
}

// The choice of AUTO UNLOAD; a new value goes to the same confirmation
static int wait_any_key(void);
static void idle_setting_run(void) {
    int sel = idle_option;
    black_screen();
    print_titled_menu("AUTO UNLOAD", menu_idle, cIDLE_n_opt, sel);
    while (1) {
        int key = wait_any_key();
        if (key == UP_BT || key == DOWN_BT) {
            sel = (sel + ((key == UP_BT) ? cIDLE_n_opt - 1 : 1)) % cIDLE_n_opt;
            print_titled_menu("AUTO UNLOAD", menu_idle, cIDLE_n_opt, sel);
        } else if (key == OK_BT && sel != idle_option) {
            setting_pending = flags_with_idle(settings_flags_now(), (uint8_t)sel);
            black_screen();
            print_setting_confirm(cSETTINGS_IDLE, sel != 0, sel);
            estado = CONFIRM_SETTING;
            return;
        } else if (key == OK_BT || key == BACK_BT) {
            wait_back_released();       // Do not let BACK reach the state machine
            black_screen();
            print_settings_screen(settings_pointer);
            return;
        }
    }
}

// "PROCESS TIME: 49 SEC": the KEF key derivation on this device, measured at
// 49 s for 100,000 iterations (2026-12-09, XC32 v6.00 -Os + LTO; 44 s with
// v5.10 -O1)
static void kef_time_text(uint32_t iterations, char *out) {
    (void)fmt(out, "PROCESS TIME: %u SEC", (uint32_t)((iterations / 1000u * 49u + 50u) / 100u));
}

// KEF ITERATIONS (SETTINGS): count of the encrypted QR export, 10,000 to
// 300,000 in steps of 10,000 (UP / DOWN, repeating while held), with the time
// it takes and how much it slows down guessing the key. OK goes to the same
// confirmation as the other settings.
static void kef_setting_run(void) {
    char text[28];
    uint8_t steps = kef_steps;
    bool full = true;

    while (1) {
        uint32_t iterations = (uint32_t)steps * cKEF_ITER_STEP;
        if (full) {
            black_screen();
            draw_title((char *)menu_settings_kef, ST7735_LIGHTGREY);
            text_lines(5, 16, 50, "ITERATIONS:\nBRUTE FORCE PROTECTION:", ST7735_WHITE);
            full = false;
        }
        fast_itoa(iterations, text);
        (void)strcat(text, "  ");                     // Covers a longer number drawn before
        drawtext(5, 28, text, ST7735_ORANGE, ST7735_BLACK, 2);
        kef_time_text(iterations, text);
        progress_line(52, text);
        text_at(5, 78, (steps < 5) ? "LOW   " : (steps < 15) ? "MEDIUM" : "STRONG",
                 (steps < 5) ? ST7735_YELLOW : ST7735_WHITE);
        rectan(GRID_X, 105, GRID_X + 90, 125, BLACK);  // Labels are drawn without a background
        grid_labels("BACK", (steps < cKEF_STEPS_MAX) ? "+" : NULL, (steps != kef_steps) ? "SAVE" : NULL,
                    NULL, (steps > 1) ? "-" : NULL, NULL);

        int key = wait_any_key();
        if (key == UP_BT && steps < cKEF_STEPS_MAX) {
            steps++;
        } else if (key == DOWN_BT && steps > 1) {
            steps--;
        } else if (key == OK_BT && steps != kef_steps) {
            setting_pending = flags_with_kef(settings_flags_now(), (uint8_t)steps);
            black_screen();
            print_setting_confirm(cSETTINGS_KEF, true, steps);
            estado = CONFIRM_SETTING;
            return;
        } else if (key == BACK_BT) {
            wait_back_released();       // Do not let BACK reach the state machine
            black_screen();
            print_settings_screen(settings_pointer);
            return;
        }
    }
}

// ============================================================================
// SEED BACKUP: SD, SEEDQR and COMPACT SEEDQR of the seed on the words screen
// ============================================================================

static int backup_pointer = 0;      // Selected entry of the SEED BACKUP menu
static bool backup_compact;         // The QR to show is the compact one
static int qr_tile = -1;            // QR viewer: -1 whole code, else the zoomed tile (row major)
static int qr_tiles = 0;            // Tiles per side of the QR on screen
static bool qr_view_text = false;   // The viewer shows QR FROM TEXT (text in buffer), not the seed
static bool qr_from_eff = false;    // That text is an EFF PASSWORD: BACK returns to it, not to the editor
static bool qr_from_kef = false;    // That text is an encrypted seed: BACK returns to SEED BACKUP

// Is this QR text a KEF envelope for 12 or 24 words? Returns KEF_OK with the
// envelope in out; a QR of digits is a SeedQR. The sizes are checked here, so
// the key is not asked for something that could not be loaded.
static kef_status_t kef_parse_text(const char *text, int len, uint8_t *out, uint32_t cap, kef_envelope_t *env) {
    while (len > 0 && (text[len - 1] == '\r' || text[len - 1] == '\n' || text[len - 1] == ' ' || text[len - 1] == 0)) { len--; }
    bool digits = true;
    for (int i = 0; i < len && digits; i++) { digits = text[i] >= '0' && text[i] <= '9'; }
    if (len == 0 || digits) { return KEF_ERR_FORMAT; }
    uint32_t n = kef_base43_decode(text, (uint32_t)len, out, cap);
    if (n == 0) { return KEF_ERR_FORMAT; }
    kef_status_t r = kef_unwrap(out, n, env);
    if (r != KEF_OK) { return r; }
    uint32_t words = env->payload_len - KEF_IV_LEN - KEF_TAG_LEN;
    return (words == 16 || words == 24 || words == 20 || words == 28 || words == 32) ? KEF_OK : KEF_ERR_FORMAT;
}

// SEED BACKUP menu; BACK returns to the word list, so its key says LIST
static void draw_backup_menu(void) {
    print_generic_menu(menu_backup, cBACKUP_n_opt, backup_pointer);
    grid_back_list();
}

static void print_backup_menu(void) {
    black_screen();
    draw_backup_menu();
    estado = BACKUP_MENU;
}

// The encrypted seed is ready (kef_text()): show its QR or save it to a slot
static void print_kef_output_menu(void) {
    black_screen();
    print_titled_menu(KEF_TITLE, menu_kef_out, 2, kef_out_pointer);
    text_at(1, 40, "ENCRYPTED AND VERIFIED", ST7735_GREEN);
    estado = KEF_OUTPUT;
}

// Leaving that menu: the encrypted text goes, back to SEED BACKUP
static void kef_output_leave(void) {
    memzero(kef_text(), KEF_TEXT_CAP);
    kef_sd_mode = false;
    print_backup_menu();
}

// Draws the QR on screen (seed or text, whole or zoomed tile, see qr_tile)
static void redraw_qr(void) {
    if (qr_view_text) {
        qr_tiles = draw_text_qr_view((const char *)buffer, qr_tile);
        return;
    }
    BYTE *qr_buf = append_checksum(data_array_256b, 16 + size_pointer * 16);
    qr_tiles = draw_seed_qr_view(qr_buf, 16 + size_pointer * 16 + 1, backup_compact, qr_tile);
}

// Shows the QR of the seed (after its warning)
static void show_seedqr(void) {
    qr_view_text = false;
    qr_from_eff = false;
    qr_from_kef = false;
    qr_tile = -1;
    redraw_qr();
    estado = VIEW_QR;
}

// True if a text read by the QR READER is an encrypted seed (only named, never opened)
static bool kef_is_envelope(const char *text, int len) {
    uint8_t env_bytes[KEF_ENVELOPE_MAX];
    kef_envelope_t env;
    return kef_parse_text(text, len, env_bytes, sizeof(env_bytes), &env) == KEF_OK;
}

// ============================================================================
// TOOLS: QR FROM TEXT and QR READER
// ============================================================================

// True if the text is a seed: 12 to 24 BIP39 words (a multiple of 3, any
// case, separated by spaces or new lines) or the 48 / 96 digits of a SeedQR
static bool text_looks_like_seed(const char *s, size_t len) {
    bool all_digits = len > 0;
    char w[9];
    size_t wl = 0;
    int words = 0;
    bool ok = true;

    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') { all_digits = false; }
    }
    if (all_digits) { return len == 48 || len == 96; }
    for (size_t i = 0; i <= len && ok; i++) {
        char c = (i < len) ? s[i] : ' ';
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
            if (wl > 0) {
                w[wl] = '\0';
                ok = find_word_index(w) >= 0;
                words++;
                wl = 0;
            }
        } else if (wl < 8) {
            w[wl++] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
        } else {
            ok = false;                     // Longer than any BIP39 word
        }
    }
    memzero(w, sizeof(w));
    return ok && words >= 12 && words <= 24 && (words % 3) == 0;
}

// QR FROM TEXT: edits the text (kept in buffer while its QR is shown) and
// shows its QR, after a red warning if the text is a seed. CANCEL wipes the
// text and returns to TOOLS; an empty text opens the editor again.
static void text_qr_edit(void) {
    char title[25] = "QR FROM TEXT";

    do {
        editor_title_fixed = true;
        bool saved = full_text_editor(title, sizeof(title), (char *)buffer, cTEXTQR_MAX + 1, NOTE_MODE);
        editor_title_fixed = false;
        if (!saved) {
            memzero(buffer, sizeof(buffer));
            black_screen();
            print_generic_menu(menu_tools, cTOOLS_n_opt, tools_pointer);
            estado = TOOLS_MENU;
            return;
        }
    } while (buffer[0] == 0);

    qr_view_text = true;
    qr_from_eff = false;
    qr_tile = -1;
    if (text_looks_like_seed((const char *)buffer, strlen((const char *)buffer))) {
        print_text_seed_warning();
        estado = WARNING_TEXTQR;
        return;
    }
    redraw_qr();
    estado = VIEW_QR;
}

// ============================================================================
// TOOLS: EFF PASSWORD (EFF Short Wordlist 1, 4 dice per word)
// ============================================================================
// The words come only from the dice (the index is the dice number, as in the
// printed list, so it can be checked by hand); the optional digit after each
// word comes from the timer at the key press that completes the word.

static uint8_t eff_words = 6;               // Words of the password, 1..cEFF_MAX_WORDS
static bool eff_numbers = false;            // A digit after each word
static bool eff_capital = false;            // The first letter of each word in capital
static uint8_t eff_sep = 0;                 // Separator between words: index of eff_sep_char[]
static uint8_t eff_cursor = 0;              // Configuration row: 0 words, 1 numbers, 2 capital, 3 separator
static const char eff_sep_char[3] = {' ', '-', '_'};
static const char *const eff_sep_name[3] = {"SPACE", "-", "_"};
static const char *const eff_sep_key[3] = {"SPC", "-", "_"};                // The same, in a grid cell
static uint16_t eff_index[cEFF_MAX_WORDS];
static uint8_t eff_digit[cEFF_MAX_WORDS];
static uint8_t eff_done;                    // Words completed
static uint8_t eff_dice[4];                 // Dice of the current word
static uint8_t eff_ndice;
static uint8_t eff_key;                     // Selected die key, 0..5 = 1..6
static bool eff_rolling;                    // Dice screen (false: configuration)

// Wipes the words and dice (the result text belongs to the caller)
static void eff_wipe(void) {
    memzero(eff_index, sizeof(eff_index));
    memzero(eff_digit, sizeof(eff_digit));
    memzero(eff_dice, sizeof(eff_dice));
    eff_done = 0;
    eff_ndice = 0;
}

// Bits of keys_down() in the order of key_ids[] (OK, BACK, LEFT, DOWN, UP, RIGHT)
#define KEYS_ALL 0x3Fu
static const uint8_t key_ids[6] = {OK_BT, BACK_BT, LEFT_BT, DOWN_BT, UP_BT, RIGHT_BT};

// Keys of the main loop that may give a press: a key is taken once, and again
// only after it was seen released (flash audit A13, the low risk part of
// 2026-12-06: one loop instead of six copies of the same block)
static uint8_t keys_armed = KEYS_ALL;

static int poll_main_key(void) {
    uint8_t down = keys_down();
    for (int i = 0; i < 6; i++) {
        uint8_t bit = (uint8_t)(1u << i);
        if ((down & bit) && (keys_armed & bit)) {
            LED = 1;
            update_entropy_coefficients();      // Fresh coefficient bytes on each press
            delay_ms(30);
            LED = 0;
            if (!(keys_down() & bit)) { return NONE; }
            keys_armed &= (uint8_t)~bit;
            return key_ids[i];
        }
    }
    keys_armed |= (uint8_t)(~down & KEYS_ALL);    // Released keys may press again
    return NONE;
}

// Waits for one of the six keys (pressed and released) in a modal screen,
// feeding the key press entropy pool like the main loop does
static int wait_any_key(void) {
    static int last_bt = NONE;
    static uint32_t last_t;
    static bool repeating;

    if ((last_bt == UP_BT && BT5 == 0) || (last_bt == DOWN_BT && BT4 == 0)) {
        uint32_t wait = (repeating ? KEY_REPEAT_NEXT_MS : KEY_REPEAT_FIRST_MS) * (CPU_CLOCK_FREQUENCY / 2000u);
        while ((last_bt == UP_BT) ? (BT5 == 0) : (BT4 == 0)) {
            SYS_Tasks();
            if ((uint32_t)(_CP0_GET_COUNT() - last_t) >= wait) {
                last_t = _CP0_GET_COUNT();
                repeating = true;
                return last_bt;
            }
        }
    }
    repeating = false;
    led_done();                     // Waiting for the user: nothing running
    while (keys_down()) { SYS_Tasks(); }
    delay_ms(30);
    while (1) {
        app_tasks();
        uint8_t down = keys_down();
        if (down == 0) { continue; }
        int i = 0;
        while (!(down & (1u << i))) { i++; }        // The first in key_ids[] order, as before
        int bt = key_ids[i];
        delay_ms(30);
        update_entropy_coefficients();
        last_bt = bt;
        last_t = _CP0_GET_COUNT();
        return bt;
    }
}

// ============================================================================
// WALLET > CONFIG: account, single / multisig and script type
// ============================================================================
// One row each: UP / DOWN the row, LEFT / RIGHT the value (no wrap at the ends),
// SAVE applies the changes (deriving what they need, with progress), BACK leaves
// them. Multisig is segwit only; a loaded descriptor sets its script type.

#define CONFIG_ROWS 4           // ACCOUNT, MODE, SCRIPT, NETWORK

// While LEFT (RIGHT) stays held after a step: true at each repeat, the first
// after KEY_REPEAT_FIRST_MS, then every KEY_REPEAT_NEXT_MS; false once let go
static bool lr_repeat(bool right, bool first) {
    static uint32_t t, wait;
    if (first) {
        t = _CP0_GET_COUNT();
        wait = KEY_REPEAT_FIRST_MS;
    }
    while ((right ? BT6 : BT2) == 0) {
        SYS_Tasks();
        if ((uint32_t)(_CP0_GET_COUNT() - t) >= wait * (CPU_CLOCK_FREQUENCY / 2000u)) {
            t = _CP0_GET_COUNT();
            wait = KEY_REPEAT_NEXT_MS;
            return true;
        }
    }
    return false;
}

static void config_apply(uint32_t account, bool multi, uint8_t script, bool testnet);

static uint8_t config_script_min(bool multi) {
    return multi ? SCRIPT_NESTED : SCRIPT_LEGACY;
}

static uint8_t config_script_max(bool multi) {
    return multi ? SCRIPT_NATIVE : SCRIPT_TAPROOT;
}

// Derivation path of the account, "m/84'/0'/0'"
static void config_path(char *out, uint8_t script, bool multi, uint32_t account, bool testnet) {
    static const char *const purpose[4] = {"m/44'", "m/49'", "m/84'", "m/86'"};
    (void)fmt(out, "%s%s%u%s", multi ? "m/48'" : purpose[script], testnet ? "/1'/" : "/0'/", (uint32_t)account, multi ? ((script == SCRIPT_NESTED) ? "'/1'" : "'/2'") : "'");
}

// Spaces up to the 26 characters of a line (text holds 28)
static void config_pad(char *text) {
    size_t n = strlen(text);
    while (n < 26) { text[n++] = ' '; }
    text[n] = '\0';
}

static void config_draw(bool full, uint8_t row, uint32_t account, bool multi, uint8_t script, bool testnet) {
    char text[28];
    bool locked = multi && ms_wallet_sets_config(account);     // The descriptor sets the script and the network
    if (full) {
        black_screen();
        draw_title("WALLET CONFIG", ST7735_LIGHTGREY);
        text_lines(1, 14, 12, "ACCOUNT:\nMODE:", ST7735_WHITE);
    }
    text_at(1, 38, "SCRIPT:", locked ? 0x8410 : ST7735_WHITE);
    text_at(1, 50, "NETWORK:", locked ? 0x8410 : ST7735_WHITE);
    fast_itoa(account, text);
    (void)strcat(text, "  ");
    text_at(50, 14, text, (row == 0) ? ST7735_ORANGE : ST7735_WHITE);
    text_at(50, 26, multi ? "MULTI SIG " : "SINGLE SIG", (row == 1) ? ST7735_ORANGE : ST7735_WHITE);
    (void)strcpy(text, script_name[script]);
    while (strlen(text) < 13) { (void)strcat(text, " "); }
    text_at(50, 38, text, locked ? 0x8410 : (row == 2) ? ST7735_ORANGE : ST7735_WHITE);
    text_at(50, 50, testnet ? "TESTNET" : "MAINNET", locked ? 0x8410 : (row == 3) ? ST7735_ORANGE : ST7735_WHITE);

    // What the choice means; each line padded with spaces to the full width,
    // so the old text is overwritten instead of cleared first (no flicker)
    config_path(text, script, multi, account, testnet);
    config_pad(text);
    text_at(1, 64, text, ST7735_CYAN);
    (void)strcpy(text, script_prefix[testnet][script]);
    if (script == SCRIPT_NATIVE) { (void)strcat(text, " RECOMMENDED"); }
    config_pad(text);
    text_at(1, 74, text, ST7735_CYAN);
    // The descriptor lock, or what TESTNET covers (yellow: test coins only)
    (void)strcpy(text, locked ? "SET BY THE DESCRIPTOR" : testnet ? "TESTNET AND SIGNET" : "");
    config_pad(text);
    text_at(1, 86, text, locked ? ST7735_CYAN : ST7735_YELLOW);
    // Help of the row; MODE only while it shows MULTI SIG
    static const char *const help_config[] = {"ANOTHER WALLET, SAME SEED", "NO SINGLE POINT OF FAILURE",
                                              "MUST MATCH YOUR WALLET", "TEST COINS HAVE NO VALUE"};
    draw_help((row == 1 && !multi) ? NULL : help_config[row], ST7735_CYAN);

    const char *left = NULL, *right = NULL;
    if (row == 0) {
        if (account > 0) { left = "-"; }
        if (account < BIP84_ACCOUNT_MAX) { right = "+"; }
    } else if (row == 1) {
        if (multi) { left = "SING"; }
        else { right = "MULT"; }
    } else if (row == 3) {
        if (!locked) {
            if (testnet) { left = "MAIN"; }
            else { right = "TEST"; }
        }
    } else if (!locked) {
        if (script > config_script_min(multi)) { left = script_key[script - 1]; }
        if (script < config_script_max(multi)) { right = script_key[script + 1]; }
    }
    grid_rows_keys(left, right, "SAVE");
}

// LEFT / RIGHT on a row. Returns false when the value cannot move that way.
static bool config_step(uint8_t row, bool right, uint32_t *account, bool *multi, uint8_t *script, bool *testnet) {
    if (row == 3) {
        if ((*multi && ms_wallet_sets_config(*account)) || *testnet == right) { return false; }
        *testnet = right;
        return true;
    }
    if (row == 0) {
        if (right ? (*account >= BIP84_ACCOUNT_MAX) : (*account == 0)) { return false; }
        *account = right ? *account + 1 : *account - 1;
    } else if (row == 1) {
        if (*multi == right) { return false; }
        *multi = right;
        if (*script < config_script_min(*multi)) { *script = config_script_min(*multi); }
        if (*script > config_script_max(*multi)) { *script = config_script_max(*multi); }
    } else {
        if (*multi && ms_wallet_sets_config(*account)) { return false; }
        if (right ? (*script >= config_script_max(*multi)) : (*script <= config_script_min(*multi))) { return false; }
        *script = right ? *script + 1 : *script - 1;
    }
    // Back to multisig, or to the account of the descriptor: its script type
    // and network, never the ones chosen meanwhile in single sig, which it
    // would then lock (audit Neon AUD-L2)
    if (*multi && ms_wallet_sets_config(*account)) {
        *script = ms_wallet.nested ? SCRIPT_NESTED : SCRIPT_NATIVE;
        *testnet = ms_wallet.testnet;
    }
    return true;
}

static void config_run(void) {
    uint32_t account = bip84_account_index;
    bool multi = bip84_multisig_mode;
    uint8_t script = bip84_script;
    bool testnet = bip84_testnet;
    uint8_t row = 0;
    if (multi && ms_wallet_sets_config(account)) {     // What the screen shows as set by it
        script = ms_wallet.nested ? SCRIPT_NESTED : SCRIPT_NATIVE;
        testnet = ms_wallet.testnet;
    }

    config_draw(true, row, account, multi, script, testnet);
    while (1) {
        int bt = wait_any_key();
        if (bt == BACK_BT) {                    // Nothing changes
            wait_back_released();
            return;
        }
        if (bt == OK_BT) {
            while (BT_OK == 0) { SYS_Tasks(); }
            break;
        }
        if (bt == UP_BT || bt == DOWN_BT) {
            row = (uint8_t)((row + ((bt == DOWN_BT) ? 1 : CONFIG_ROWS - 1)) % CONFIG_ROWS);
        } else if (bt == LEFT_BT || bt == RIGHT_BT) {
            bool right = (bt == RIGHT_BT);
            if (config_step(row, right, &account, &multi, &script, &testnet) && row == 0) {
                bool first = true;          // The account repeats while held, like the numbers elsewhere
                while (lr_repeat(right, first)) {
                    first = false;
                    if (!config_step(row, right, &account, &multi, &script, &testnet)) { break; }
                    config_draw(false, row, account, multi, script, testnet);
                }
            }
        }
        config_draw(false, row, account, multi, script, testnet);
    }
    config_apply(account, multi, script, testnet);
}

// Applies a wallet config (CONFIG > SAVE, or a switch a PSBT or a descriptor
// asked for), deriving what it needs with progress, always to the end.
static void config_apply(uint32_t account, bool multi, uint8_t script, bool testnet) {
    // The account first, so a multisig account is derived for the new index
    if (account != bip84_account_index) { set_account_index(account); }
    if (script != bip84_script || testnet != bip84_testnet) {
        // Another script type or coin type: the single sig account derives
        // again from the kept root; the multisig one of another network when
        // it is next needed (below if in multisig mode)
        if (script != bip84_script) { bip84_extended_key_page = 0; }    // Taproot has no zpub page
        if (testnet != bip84_testnet) { ms_account_cached = false; }
        bip84_script = script;
        bip84_testnet = testnet;
        bip84_address_index[0] = bip84_address_index[1] = 0;
        shown_addr_valid = false;
        single_purpose_refresh();
    }
    // Every derivation here is from the root kept while the wallet is loaded:
    // no PBKDF2, nothing to cancel, so the pair asked for is always the one
    // set (a script of the mode, audit R3; dry run G2, SR-WAL-011)
    bip84_multisig_mode = multi;
    if (multi && !ms_account_cached) {
        black_screen();
        (void)precompute_multisig_account(false);
    }
    ms_script_refresh();                        // The multisig account of the script type
}

// Asks to switch the wallet config to the one a PSBT or a descriptor needs
// ('subject': "THIS PSBT IS FOR"): the new mode, script, account and network,
// and the account path before and after. True if SET (OK) was pressed; BACK
// changes nothing.
static bool config_switch_ask(const char *subject, uint32_t account, bool multi, uint8_t script, bool testnet) {
    char text[28];

    black_screen();
    draw_title("SWITCH WALLET CONFIG", ST7735_LIGHTGREY);
    text_at(1, 14, (char *)subject, ST7735_WHITE);
    text_at(1, 26, "MODE:", ST7735_WHITE);
    text_at(50, 26, multi ? "MULTI SIG" : "SINGLE SIG", ST7735_WHITE);
    text_at(1, 36, "SCRIPT:", ST7735_WHITE);
    text_at(50, 36, (char *)script_name[script], ST7735_WHITE);
    text_at(1, 46, "ACCOUNT:", ST7735_WHITE);
    fast_itoa(account, text);
    text_at(50, 46, text, ST7735_WHITE);
    text_at(1, 56, "NETWORK:", ST7735_WHITE);
    text_at(50, 56, testnet ? "TESTNET" : "MAINNET", testnet ? ST7735_YELLOW : ST7735_WHITE);
    (void)strcpy(text, "NOW ");
    config_path(&text[4], bip84_script, bip84_multisig_mode, bip84_account_index, bip84_testnet);
    text_at(1, 70, text, ST7735_CYAN);
    (void)strcpy(text, "NEW ");
    config_path(&text[4], script, multi, account, testnet);
    text_at(1, 80, text, ST7735_CYAN);
    grid_confirm("SET");
    int bt;
    do { bt = psbt_wait_key(); } while (bt != OK_BT && bt != BACK_BT);
    while (BT1 == 0 || BT_OK == 0) { SYS_Tasks(); }     // The key does not reach what follows
    return bt == OK_BT;
}

// ============================================================================
// TOOLS > SEED RECOVERY (recovery.c): a seed typed with one wrong word or two
// words swapped, found with an address of it. The words are typed in the
// usual word entry (main_pointer cMAIN_RECOVER, any checksum); then the
// passphrase, the address QR, the account and the address index, START, the
// search with its progress (BACK stops), and the result, loaded only with OK.
// ============================================================================

#define REC_INDEX_MAX   9999
#define REC_PBKDF2_MS   4100        // Seed PBKDF2 on this MCU (from the KEF timing, 3,700 before -Os + LTO): the estimate before FIND
#define REC_ADDRESS_MS  250         // One curve multiplication and its hashes (estimate, measured on the device)

static const char rec_title[] = "SEED RECOVERY";
static const char *const rec_branch[3] = {"UNKNOWN", "RECEIVE", "CHANGE "};
static const char *const rec_branch_key[3] = {"UNKN", "RECV", "CHNG"};

static void wait_keys_released(void);

// The PBKDF2 and address callback of the search: the LED, and BACK stops
static bool rec_progress(uint32_t done, uint32_t total) {
    (void)done;
    (void)total;
    led_busy();
    return BT1 != 0;
}

// OK or BACK, the others ignored
static int rec_ok_back(void) {
    int bt;
    do { bt = wait_any_key(); } while (bt != OK_BT && bt != BACK_BT);
    wait_keys_released();
    return bt;
}

// The account path plus the branch and index: "m/84'/0'/0'/0/5", or "/0/0-19" when not known
static void rec_path(char *out, const rec_target_t *t, uint32_t account, uint8_t branch, uint32_t index) {
    config_path(out, t->type, false, account, t->testnet);
    if (branch == 0) { (void)strcat(out, "/0/0-19"); }
    else { (void)fmt(&out[strlen(out)], "/%u/%u", (uint32_t)(branch - 1), index); }
}

// TOOLS > SEED RECOVERY: what it does, then the size of the seed
static void recovery_intro(void) {
    black_screen();
    draw_title((char *)rec_title, ST7735_LIGHTGREY);
    text_lines(1, 16, 10, "FINDS A SEED TYPED WITH\nONE WRONG WORD OR TWO\nWORDS SWAPPED, USING AN\nADDRESS OF THAT SEED.\nTYPE THE WORDS AS YOU\nHAVE THEM.", ST7735_WHITE);
    grid_confirm("NEXT");
    if (rec_ok_back() == BACK_BT) {
        black_screen();
        print_generic_menu(menu_tools, cTOOLS_n_opt, tools_pointer);
        return;
    }
    main_pointer = cMAIN_RECOVER;
    memzero(data_array_256b, sizeof(data_array_256b));
    transition_to_size();
}

// Account, branch (not known, receive, change) and index of the address
static void rec_config_draw(bool full, const char *addr, const rec_target_t *t, uint8_t row,
                            uint32_t account, uint8_t branch, uint32_t index) {
    char text[28];
    if (full) {
        black_screen();
        draw_title((char *)rec_title, ST7735_LIGHTGREY);
        draw_bip84_wrapped_text(addr, 1, 14, PSBT_VIEW_LINE_CHARS, 3);
        text_at(1, 44, (char *)script_name[t->type], ST7735_CYAN);
        if (t->testnet) { text_at(90, 44, "TESTNET", ST7735_YELLOW); }
        text_lines(1, 56, 12, "ACCOUNT:\nADDRESS:", ST7735_WHITE);
    }
    text_at(1, 80, "INDEX:", branch ? ST7735_WHITE : 0x8410);
    (void)fmt(text, "%u  ", account);
    text_at(56, 56, text, (row == 0) ? ST7735_ORANGE : ST7735_WHITE);
    text_at(56, 68, (char *)rec_branch[branch], (row == 1) ? ST7735_ORANGE : ST7735_WHITE);
    if (branch) { (void)fmt(text, "%u    ", index); }
    else { (void)strcpy(text, "0-19    "); }
    text_at(56, 80, text, !branch ? 0x8410 : (row == 2) ? ST7735_ORANGE : ST7735_WHITE);
    rec_path(text, t, account, branch, index);
    config_pad(text);
    text_at(1, 93, text, ST7735_CYAN);

    const char *left = NULL, *right = NULL;
    if (row == 1) {
        if (branch > 0) { left = rec_branch_key[branch - 1]; }
        if (branch < 2) { right = rec_branch_key[branch + 1]; }
    } else {
        uint32_t v = row ? index : account;
        if (v > 0) { left = "-"; }
        if (v < (row ? REC_INDEX_MAX : BIP84_ACCOUNT_MAX)) { right = "+"; }
    }
    grid_rows_keys(left, right, "NEXT");
}

static bool rec_config_step(uint8_t row, bool right, uint32_t *account, uint8_t *branch, uint32_t *index) {
    if (row == 1) {
        if (right ? *branch >= 2 : *branch == 0) { return false; }
        *branch = (uint8_t)(right ? *branch + 1 : *branch - 1);
        return true;
    }
    uint32_t *v = row ? index : account;
    if (right ? *v >= (row ? REC_INDEX_MAX : BIP84_ACCOUNT_MAX) : *v == 0) { return false; }
    *v = right ? *v + 1 : *v - 1;
    return true;
}

// True with NEXT, false with BACK
static bool rec_config(const char *addr, const rec_target_t *t, uint32_t *account, uint8_t *branch, uint32_t *index) {
    uint8_t row = 0;
    rec_config_draw(true, addr, t, row, *account, *branch, *index);
    while (1) {
        int bt = wait_any_key();
        uint8_t rows = *branch ? 3 : 2;
        if (bt == BACK_BT || bt == OK_BT) {
            wait_keys_released();
            return bt == OK_BT;
        }
        if (bt == UP_BT || bt == DOWN_BT) {
            row = (uint8_t)((row + ((bt == DOWN_BT) ? 1 : rows - 1)) % rows);
        } else if (bt == LEFT_BT || bt == RIGHT_BT) {
            bool right = (bt == RIGHT_BT);
            if (rec_config_step(row, right, account, branch, index) && row != 1) {
                bool first = true;          // The numbers repeat while held
                while (lr_repeat(right, first)) {
                    first = false;
                    if (!rec_config_step(row, right, account, branch, index)) { break; }
                    rec_config_draw(false, addr, t, row, *account, *branch, *index);
                }
            }
        }
        rec_config_draw(false, addr, t, row, *account, *branch, *index);
    }
}

// What will be tried and how long it may take, before it starts
static bool rec_confirm(uint8_t n, uint8_t branch) {
    char text[28];
    uint32_t checks = 1u + ((uint32_t)n * (n - 1u) / 2u + (uint32_t)n * 2047u) / ((n == 12) ? 16u : 256u);
    uint32_t per = REC_PBKDF2_MS + REC_ADDRESS_MS * (branch ? 3u : 2u + RECOVERY_SCAN_COUNT);
    black_screen();
    draw_title((char *)rec_title, ST7735_LIGHTGREY);
    text_lines(1, 16, 10, "TRIES THE WORDS AS TYPED,\nEVERY SWAP OF TWO WORDS\nAND EVERY WORD CHANGED\nFOR ANOTHER ONE", ST7735_WHITE);
    (void)fmt(text, "ABOUT %u CHECKS", checks);
    text_at(1, 62, text, ST7735_WHITE);
    (void)fmt(text, "UP TO ~%u MIN", (checks * per + 59999u) / 60000u);
    text_at(1, 72, text, ST7735_CYAN);
    text_at(1, 84, "BACK STOPS IT ANY TIME", ST7735_WHITE);
    grid_confirm("FIND");
    return rec_ok_back() == OK_BT;
}

// The search, with the phase, the word being changed, the checks, the time
// left and the bar. 1 found (cand, ent, *found), 0 not found, -1 stopped.
static int rec_search(rec_iter_t *it, const uint16_t *typed, uint16_t *cand, uint8_t ent[32], const rec_target_t *t,
                      uint32_t account, uint8_t branch, uint32_t index, uint32_t *found, uint32_t *checks) {
    static const char *const phase_name[4] = {"WORDS AS TYPED", "SWAPPED WORDS", "SIMILAR WORDS", "ANY WORD"};
    char text[28];
    uint32_t ms = 0;
    uint8_t shown = 0xFF;
    int r = 0;

    black_screen();
    draw_title((char *)rec_title, ST7735_LIGHTGREY);
    grid_labels("STOP", NULL, NULL, NULL, NULL, NULL);
    *checks = 0;
    while (r == 0 && recovery_next(it, typed, cand, ent)) {
        if (it->kind != shown) {
            shown = it->kind;
            key_progress_phase(phase_name[shown], 0);
        }
        if (it->kind == REC_TYPED) { (void)strcpy(text, "ALL WORDS"); }
        else if (it->kind == REC_SWAP) { (void)fmt(text, "WORDS %u AND %u", (uint32_t)(it->pos1 + 1), (uint32_t)(it->pos2 + 1)); }
        else { (void)fmt(text, "WORD %u OF %u", (uint32_t)(it->pos1 + 1), (uint32_t)it->n); }
        config_pad(text);
        text_at(1, 20, text, ST7735_WHITE);
        (void)fmt(text, "CHECK %u", ++*checks);
        text_at(1, 32, text, ST7735_WHITE);
        text[0] = '\0';
        if (*checks > 1) {                      // ms covers the checks done; 1 candidate in 16 (12 words) or 256 has its checksum
            uint32_t div = (it->n == 12) ? 16u : 256u;
            uint32_t rem = (it->total - it->done + div - 1u) / div + 1u;    // Expected checks left, this one included
            (void)fmt(text, "TIME LEFT ~%u MIN", ((ms / (*checks - 1u)) * rem + 59999u) / 60000u);
        }
        config_pad(text);
        text_at(1, 44, text, ST7735_CYAN);
        rectan(10, 93, 10 + (140u * it->done) / it->total, 96, ST7735_GREEN);
        uint32_t t0 = _CP0_GET_COUNT();
        r = recovery_test(cand, it->n, bip84_passphrase, t, account, branch ? branch - 1 : -1, index, rec_progress, found);
        ms += (_CP0_GET_COUNT() - t0) / CORE_TICKS_PER_MS;
    }
    wait_back_released();
    return r;
}

// The result: 1 LOAD, 0 EDIT (another account or index), -1 EXIT
static int rec_result(int r, const rec_iter_t *it, const uint16_t *typed, const uint16_t *cand, const rec_target_t *t,
                      uint32_t account, uint8_t branch, uint32_t found, uint32_t checks) {
    char text[28];
    black_screen();
    if (r == 1) {
        draw_title("SEED FOUND", ST7735_GREEN);
        if (it->kind == REC_TYPED) {
            (void)strcpy(text, "THE WORDS WERE RIGHT");
        } else if (it->kind == REC_SWAP) {
            (void)fmt(text, "WORDS %u AND %u SWAPPED", (uint32_t)(it->pos1 + 1), (uint32_t)(it->pos2 + 1));
        } else {
            (void)fmt(text, "WORD %u IS %s", (uint32_t)(it->pos1 + 1), get_word(cand[it->pos1]));
            text_at(1, 26, "NOT ", ST7735_WHITE);
            text_at(25, 26, (char *)get_word(typed[it->pos1]), ST7735_WHITE);
        }
        text_at(1, 16, text, ST7735_GREEN);
        (void)fmt(text, "ADDRESS: %s%u", (branch == 2) ? "CHANGE " : "RECEIVE ", found);
        text_at(1, 40, text, ST7735_WHITE);
        rec_path(text, t, account, branch ? branch : 1, found);
        text_at(1, 50, text, ST7735_CYAN);
        // Nothing to correct when the words typed were the right ones
        if (it->kind != REC_TYPED) { text_lines(1, 66, 10, "CORRECT YOUR BACKUP:\nLOAD SHOWS THE WORDS", ST7735_YELLOW); }
        grid_labels("EXIT", NULL, "LOAD", NULL, NULL, NULL);
    } else {
        draw_title((char *)rec_title, ST7735_LIGHTGREY);
        if (r < 0) {
            text_at(1, 16, "SEARCH STOPPED", ST7735_YELLOW);
            (void)fmt(text, "AFTER %u CHECKS", checks);
            text_at(1, 28, text, ST7735_WHITE);
        } else {
            text_at(1, 16, "NOT FOUND", ST7735_YELLOW);
            text_lines(1, 28, 10, "NO SWAP OR ONE WORD\nCHANGE GIVES IT. CHECK\nTHE ADDRESS, ACCOUNT,\nINDEX AND PASSPHRASE", ST7735_WHITE);
        }
        grid_labels("EXIT", NULL, "EDIT", NULL, NULL, NULL);
    }
    return (rec_ok_back() == BACK_BT) ? -1 : (r == 1);
}

// After the last word of SEED RECOVERY (any checksum): the rest of the flow.
// Ends on the words of the seed found (loaded, OK on the result) or in TOOLS.
static void recovery_run(void) {
    uint8_t n = (size_pointer == cSIZE_12) ? 12 : 24;
    uint16_t typed[RECOVERY_MAX_WORDS], cand[RECOVERY_MAX_WORDS];
    uint8_t ent[32];
    char text[200];                 // The scanned code (a payment URI with amount and label), the address in it
    char *addr = NULL;
    rec_target_t t;
    rec_iter_t it;
    uint32_t account = 0, index = 0, found = 0, checks = 0;
    uint8_t branch = 0, step = 0;
    bool load = false;

    (void)memset(&t, 0, sizeof(t));
    (void)memset(ent, 0, sizeof(ent));

    recovery_unpack(data_array_256b, n, typed);
    memzero(data_array_256b, sizeof(data_array_256b));
    memzero(bip84_passphrase, sizeof(bip84_passphrase));
    while (step < 4) {
        int bt;
        black_screen();
        draw_title((char *)rec_title, ST7735_LIGHTGREY);
        if (step == 0) {                        // The passphrase, if the seed has one
            text_lines(1, 16, 10, "DOES THIS SEED USE A\nBIP39 PASSPHRASE?", ST7735_WHITE);
            grid_labels("BACK", NULL, "NO", NULL, NULL, "YES");
            bt = wait_any_key();
            wait_keys_released();               // Before TOOLS or the editor sees the same press
            if (bt == BACK_BT) { break; }
            if (bt == OK_BT) {
                memzero(bip84_passphrase, sizeof(bip84_passphrase));
                step = 1;
            } else if (bt == RIGHT_BT && edit_bip39_passphrase() && bip84_passphrase[0] != '\0') {
                step = 1;
            }
        } else if (step == 1) {                 // The address: its type and network set the search
            text_lines(1, 16, 10, "SCAN AN ADDRESS OF THIS\nSEED: ITS TYPE AND\nNETWORK SET THE SEARCH", ST7735_WHITE);
            grid_scan_back();
            while (step == 1 && rec_ok_back() == OK_BT) {
                rectan(0, 50, 159, 100, ST7735_BLACK);
                text_at(1, 50, "SCANNING...", ST7735_CYAN);
                int got = qr_read_raw((uint8_t *)text, sizeof(text), false);
                int err = REC_ERR_NOT_ADDRESS;
                addr = (got > 0) ? recovery_parse_address(text, &t, &err) : NULL;
                if (addr != NULL) {
                    step = 2;
                    break;
                }
                rectan(0, 50, 159, 100, ST7735_BLACK);
                text_at(1, 50, (got == 0) ? "NO QR DETECTED" : (got < 0) ? "QR TOO LONG OR DATA LOST" :
                               (err == REC_ERR_MULTISIG) ? "MULTISIG NOT SUPPORTED" :
                               (err == REC_ERR_TYPE) ? "TYPE NOT SUPPORTED" : "NOT A BITCOIN ADDRESS", ST7735_RED);
                grid_confirm("SCAN");
            }
            if (step == 1) { step = 0; }            // BACK
        } else if (step == 2) {
            step = rec_config(addr, &t, &account, &branch, &index) ? 3 : 1;
        } else if (!rec_confirm(n, branch)) {
            step = 2;
        } else {
            recovery_iter_init(&it, n);
            int r = rec_search(&it, typed, cand, ent, &t, account, branch, index, &found, &checks);
            r = rec_result(r, &it, typed, cand, &t, account, branch, found, checks);
            if (r < 0) { break; }
            load = (r == 1);
            step = load ? 4 : 2;
        }
    }
    if (load) {                                 // The seed found, with its passphrase and wallet config
        (void)memcpy(data_array_256b, ent, (n == 12) ? 16 : 32);
        bip84_script = t.type;
        bip84_testnet = t.testnet;
        bip84_account_index = account;
        bip84_multisig_mode = false;
        main_pointer = cMAIN_LOAD;
    } else {
        memzero(bip84_passphrase, sizeof(bip84_passphrase));
        main_pointer = cMAIN_TOOLS;
    }
    memzero(typed, sizeof(typed));
    memzero(cand, sizeof(cand));
    memzero(ent, sizeof(ent));
    memzero(text, sizeof(text));
    memzero(&it, sizeof(it));
    if (load) {
        redraw_show_seed_with_offset();
        return;
    }
    black_screen();
    print_generic_menu(menu_tools, cTOOLS_n_opt, tools_pointer);
    estado = TOOLS_MENU;
}

// Digit 0..9 from the timer: its first nibble below 10
static uint8_t timer_digit(void) {
    uint16_t t = TMR1;
    for (int k = 0; k < 4; k++) {
        uint8_t d = (uint8_t)((t >> (4 * k)) & 0x0F);
        if (d < 10) { return d; }
    }
    return (uint8_t)(t % 10);
}

// Word i (and its digit), upper case for the screens or lower case as typed
static void eff_word_text(int i, bool upper, char *out) {
    char w[WORDLIST_WORD_MAX + 1] = {0};
    int n = 0;
    (void)get_eff_short_word(eff_index[i], w);
    while (w[n] != '\0') {
        out[n] = (upper && w[n] >= 'a' && w[n] <= 'z') ? (char)(w[n] - 32) : w[n];
        n++;
    }
    memzero(w, sizeof(w));
    if (eff_numbers) { out[n++] = (char)('0' + eff_digit[i]); }
    out[n] = '\0';
    if (!upper && eff_capital && out[0] >= 'a' && out[0] <= 'z') { out[0] = (char)(out[0] - 32); }
}

// The words completed, wrapped at word boundaries from y, each followed by
// the separator (a space is the gap between them)
static void eff_draw_words(int y, bool upper) {
    char w[9];
    int x = 5;
    for (int i = 0; i < eff_done; i++) {
        eff_word_text(i, upper, w);
        if (eff_sep != 0 && i + 1 < eff_done) {
            size_t n = strlen(w);
            w[n] = eff_sep_char[eff_sep];
            w[n + 1] = '\0';
        }
        int width = 6 * (int)strlen(w);
        if (x + width > 155) {
            x = 5;
            y += 10;
        }
        text_at(x, y, w, ST7735_WHITE);
        x += width + ((eff_sep == 0) ? 6 : 0);
    }
    memzero(w, sizeof(w));
}

// Configuration screen. full: the whole screen (on entry); otherwise only the
// values are drawn again, over the old ones (no flicker)
static void print_eff_config(bool full) {
    char num[12];
    if (full) {
        black_screen();
        draw_title((char *)menu_tools[cTOOLS_EFF], ST7735_LIGHTGREY);
        text_lines(1, 14, 12, "WORDS:\nNUMBERS:\n1ST LETTER CAPITAL:\nSEPARATOR:", ST7735_WHITE);
        text_at(1, 64, "4 DICE PER WORD", ST7735_CYAN);
    }
    // LEFT and RIGHT say what they do on this row; the separator keys name the one they load
    if (eff_cursor == 0) { grid_rows_keys("-", "+", "OK"); }
    else if (eff_cursor == 3) { grid_rows_keys(eff_sep_key[(eff_sep + 2u) % 3u], eff_sep_key[(eff_sep + 1u) % 3u], "OK"); }
    else { grid_rows_keys("NO", "YES", "OK"); }
    fast_itoa(eff_words, num);
    (void)strcat(num, " ");                       // Covers the second digit of 10..12
    text_at(122, 14, num, (eff_cursor == 0) ? ST7735_ORANGE : ST7735_WHITE);
    text_at(122, 26, eff_numbers ? "YES" : "NO ", (eff_cursor == 1) ? ST7735_ORANGE : ST7735_WHITE);
    text_at(122, 38, eff_capital ? "YES" : "NO ", (eff_cursor == 2) ? ST7735_ORANGE : ST7735_WHITE);
    rectan(122, 50, 159, 57, BLACK);            // The longer name drawn before
    text_at(122, 50, (char *)eff_sep_name[eff_sep], (eff_cursor == 3) ? ST7735_ORANGE : ST7735_WHITE);

    // Entropy of the result, rounded down: log2(1296) = 10.34 bits per word,
    // plus log2(10) = 3.32 per digit. Padded to cover the previous value.
    char text[26];
    (void)fmt(text, "ENTROPY: %u BITS ", (uint32_t)((uint32_t)eff_words * (eff_numbers ? 1366u : 1034u) / 100u));
    text_at(1, 76, text, ST7735_CYAN);
}

#define EFF_DRAW_FULL   0x01                // The whole screen
#define EFF_DRAW_WORDS  0x02                // Word counter and the words completed

// Dice screen. The dice line and the 1-6 keys are always drawn again over the
// old ones; the rest only when 'parts' asks for it (no flicker on each key)
static void print_eff_roll(uint8_t parts) {
    char text[28];
    if (parts & EFF_DRAW_FULL) {
        black_screen();
        draw_title((char *)menu_tools[cTOOLS_EFF], ST7735_LIGHTGREY);
        grid_keyboard_dice_hash();          // DEL, OK, LEFT / RIGHT
    }
    if (parts & (EFF_DRAW_FULL | EFF_DRAW_WORDS)) {
        rectan(0, 12, 159, 72, ST7735_BLACK);
        (void)fmt(text, "WORD %u OF %u, ROLL 4 DICE", (uint32_t)(eff_done + 1u), (uint32_t)eff_words);
        text_at(1, 12, text, ST7735_CYAN);
        eff_draw_words(24, false);         // Lower case, exactly as in the result
    }

    (void)strcpy(text, "DICE:");
    for (int k = 0; k < 4; k++) {
        char d[3] = {' ', (k < eff_ndice) ? (char)('0' + eff_dice[k]) : '_', '\0'};
        (void)strcat(text, d);
    }
    text_at(5, 76, text, ST7735_WHITE);
    for (int i = 0; i < 6; i++) {
        char k[2] = {(char)('1' + i), '\0'};
        text_at(10 + 20 * i, 90, k, (i == eff_key) ? ST7735_ORANGE : ST7735_WHITE);
    }
}

// The password exactly as it must be typed, with the separator named on top
static void print_eff_result(void) {
    char text[18];
    black_screen();
    draw_title((char *)menu_tools[cTOOLS_EFF], ST7735_LIGHTGREY);
    (void)fmt(text, "SEPARATOR: %s", eff_sep_name[eff_sep]);
    text_at(1, 12, text, ST7735_CYAN);
    eff_draw_words(26, false);

    grid_confirm("QR");
    estado = EFF_RESULT;
}

// The text of the password, the words joined by the separator, in out
// (at least cEFF_TEXT_MAX + 1 bytes)
static void eff_build_result(char *out) {
    char w[8];
    char sep[2] = {eff_sep_char[eff_sep], '\0'};
    out[0] = '\0';
    for (int i = 0; i < eff_done; i++) {
        eff_word_text(i, false, w);
        if (i > 0) { (void)strcat(out, sep); }
        (void)strcat(out, w);
    }
    memzero(w, sizeof(w));
}

typedef enum { EFF_GOING, EFF_LEFT, EFF_FINISHED } eff_step_t;

// One key on the configuration or the dice screen (shared by EFF PASSWORD in
// TOOLS and by the die key of the text editor). EFF_LEFT: BACK on the
// configuration; EFF_FINISHED: every word is complete.
static eff_step_t eff_key_press(int bt) {
    if (!eff_rolling) {
        switch (bt) {
            case OK_BT:
                eff_wipe();
                eff_key = 0;
                eff_rolling = true;
                print_eff_roll(EFF_DRAW_FULL);
                break;
            case BACK_BT:
                return EFF_LEFT;
            case UP_BT:                     // Rows, circular
            case DOWN_BT:
                eff_cursor = (uint8_t)((eff_cursor + ((bt == DOWN_BT) ? 1 : 3)) % 4);
                print_eff_config(false);
                break;
            case LEFT_BT:                   // The value of the row: RIGHT next, LEFT back
            case RIGHT_BT:
                if (eff_cursor == 0) {
                    eff_words = (uint8_t)((eff_words + ((bt == RIGHT_BT) ? 0 : cEFF_MAX_WORDS - 2)) % cEFF_MAX_WORDS + 1);
                } else if (eff_cursor == 1) {
                    eff_numbers = (bt == RIGHT_BT);
                } else if (eff_cursor == 2) {
                    eff_capital = (bt == RIGHT_BT);
                } else {
                    eff_sep = (uint8_t)((eff_sep + ((bt == RIGHT_BT) ? 1 : 2)) % 3);
                }
                print_eff_config(false);
                break;
            default:
                break;
        }
        return EFF_GOING;
    }

    uint8_t parts = 0;
    switch (bt) {
        case OK_BT:                         // One die
            eff_dice[eff_ndice++] = (uint8_t)(eff_key + 1);
            if (eff_ndice == 4) {
                parts = EFF_DRAW_WORDS;
                eff_index[eff_done] = (uint16_t)((eff_dice[0] - 1) * 216 + (eff_dice[1] - 1) * 36 +
                                                 (eff_dice[2] - 1) * 6 + (eff_dice[3] - 1));
                eff_digit[eff_done] = eff_numbers ? timer_digit() : 0;
                eff_done++;
                eff_ndice = 0;
                memzero(eff_dice, sizeof(eff_dice));
                if (eff_done == eff_words) {
                    eff_rolling = false;
                    return EFF_FINISHED;
                }
            }
            break;
        case BACK_BT:                       // DEL: the last die, else the last word
            if (eff_ndice > 0) {
                eff_ndice--;
                eff_dice[eff_ndice] = 0;
            } else if (eff_done > 0) {
                eff_done--;
                eff_index[eff_done] = 0;
                eff_digit[eff_done] = 0;
                parts = EFF_DRAW_WORDS;
            } else {
                eff_rolling = false;        // Nothing entered: back to the settings
                print_eff_config(true);
                return EFF_GOING;
            }
            break;
        case LEFT_BT:
            eff_key = (uint8_t)((eff_key + 5) % 6);
            break;
        case RIGHT_BT:
            eff_key = (uint8_t)((eff_key + 1) % 6);
            break;
        default:
            return EFF_GOING;
    }
    print_eff_roll(parts);
    return EFF_GOING;
}

static void eff_open(void) {
    eff_wipe();
    eff_cursor = 0;
    eff_rolling = false;
    print_eff_config(true);
    estado = EFF_CONFIG;
}

// Die key of the text editor: the same EFF screens, then the password goes to
// out. Returns its length, 0 if BACK left the configuration screen.
static int eff_generate(char *out) {
    eff_wipe();                             // Same screens, the state machine untouched
    eff_cursor = 0;
    eff_rolling = false;
    print_eff_config(true);
    while (1) {
        eff_step_t r = eff_key_press(wait_any_key());
        if (r == EFF_LEFT) {
            eff_wipe();
            return 0;
        }
        if (r == EFF_FINISHED) {
            eff_build_result(out);
            eff_wipe();
            return (int)strlen(out);
        }
    }
}

// QR READER: the last code read, kept in the fountain buffer while it is shown
static uint8_t *reader_data;
static uint32_t reader_cap;
static int reader_len;              // Bytes read; 0 none, -1 too long or bytes lost
static int reader_page;
static bool reader_hex;             // Not printable: shown in hexadecimal
static bool reader_passphrase;      // Opened from PASSPHRASE FROM QR: OK uses the text read
static bool reader_insert;          // Opened from the QR key of the text editor
static int reader_room;             // Insert mode: characters left in the editor
static bool reader_newlines;        // Insert mode: line breaks allowed
static int passphrase_pointer = 0;  // Selected entry of the PASSPHRASE FROM menu

static void print_passphrase_menu(void) {
    black_screen();
    print_generic_menu(menu_passphrase, cPASS_n_opt, passphrase_pointer);
    estado = PASSPHRASE_MENU;
}

// The code read can be a passphrase: printable ASCII on one line, and it fits
static bool reader_passphrase_ok(void) {
    if (reader_len <= 0 || reader_len >= (int)sizeof(bip84_passphrase)) { return false; }
    for (int i = 0; i < reader_len; i++) {
        if (reader_data[i] < 0x20 || reader_data[i] > 0x7E) { return false; }
    }
    return true;
}

static const char *reader_title(void) {
    return reader_insert ? "INSERT FROM QR" : reader_passphrase ? "PASSPHRASE FROM QR" : menu_tools[cTOOLS_READER];
}

// Insert mode: characters the text adds (a CR is dropped), -1 if it holds a
// character the editor cannot take
static int reader_insert_chars(void) {
    int n = 0;
    for (int i = 0; i < reader_len; i++) {
        uint8_t c = reader_data[i];
        if (c == '\r' && reader_newlines) { continue; }
        if ((c < 0x20 || c > 0x7E) && !(c == '\n' && reader_newlines)) { return -1; }
        n++;
    }
    return n;
}

#define READER_COLS 25
#define READER_ROWS 9

static char reader_char(int i) {
    const char *hex = hex_upper;
    if (reader_hex) { return hex[(reader_data[i / 2] >> ((i & 1) ? 0 : 4)) & 0x0F]; }
    return (reader_data[i] == '\t') ? ' ' : (char)reader_data[i];
}

// Lines of the content (wrapped at READER_COLS or at a new line); with draw,
// paints the ones of reader_page
static int reader_lines(bool draw) {
    int total = reader_hex ? 2 * reader_len : reader_len;
    int first = reader_page * READER_ROWS;
    int line = 0, rl = 0;
    char row[READER_COLS + 1];

    for (int i = 0; i <= total; i++) {
        char c = (i < total) ? reader_char(i) : '\0';
        if (i == total || c == '\n' || rl == READER_COLS) {
            if (draw && line >= first && line < first + READER_ROWS) {
                row[rl] = '\0';
                text_at(5, 24 + 9 * (line - first), row, ST7735_WHITE);
            }
            line++;
            rl = 0;
            if (i == total) { break; }
            if (c == '\n') { continue; }
        }
        if (c != '\r') { row[rl++] = c; }
    }
    return line;
}

// Content of the code read in pages (UP/DOWN), the page number at the bottom
// left, and the grid with OK doing ok_label
static void reader_draw_pages(const char *ok_label) {
    char text[24];
    int pages = (reader_lines(true) + READER_ROWS - 1) / READER_ROWS;

    if (pages > 1) {
        (void)fmt(text, "PAGE %u/%u", (uint32_t)((uint32_t)(reader_page + 1)), (uint32_t)pages);
        text_at(1, 112, text, ST7735_CYAN);
        grid_pager(ok_label);
    } else {
        grid_confirm(ok_label);
    }
}

static void print_reader_screen(void) {
    char text[32];
    const char *kind;
    uint16_t color = ST7735_CYAN;

    black_screen();
    draw_title((char *)reader_title(), ST7735_LIGHTGREY);
    if (reader_len <= 0) {
        if (reader_len < 0) {
            text_lines(5, 20, 10, "QR TOO LONG OR\nDATA LOST", ST7735_RED);
        } else if (reader_page < 0 && reader_insert) {         // Nothing scanned yet
            text_lines(5, 20, 15, "SCAN A QR CODE\nITS TEXT IS SHOWN, THEN", ST7735_WHITE);
            text_at(5, 45, "ADDED AT THE CURSOR", ST7735_WHITE);
        } else if (reader_page < 0 && reader_passphrase) {     // Nothing scanned yet
            text_lines(5, 20, 15, "SCAN THE PASSPHRASE QR\nIT IS SHOWN TO CONFIRM", ST7735_WHITE);
            text_at(5, 45, "IT BEFORE IT IS USED", ST7735_WHITE);
        } else if (reader_page < 0) {
            text_lines(5, 20, 15, "SCAN A QR CODE\nITS CONTENT IS ONLY SHOWN", ST7735_WHITE);
            text_at(5, 45, "NOTHING IS LOADED OR SAVED", ST7735_WHITE);
        } else {
            text_at(5, 20, "NO QR DETECTED", ST7735_RED);
        }
        grid_scan_back();
        return;
    }

    if (reader_insert) {                        // Shown in full, OK inserts it
        int n = reader_insert_chars();
        bool ok = !reader_hex && n > 0 && n <= reader_room;
        (void)fmt(text, "%s%u%s", ok ? "TEXT, " : "NOT INSERTED, ", (uint32_t)reader_len, reader_hex ? " BYTES" : " CHARS");
        text_at(1, 12, text, ok ? ST7735_CYAN : ST7735_RED);
        if (!ok) {
            if (reader_hex || n < 0) {
                text_at(5, 30, reader_newlines ? "NOT PLAIN TEXT" : "NOT PLAIN TEXT ON ONE",
                         ST7735_RED);
                text_at(5, 40, reader_newlines ? "(A-Z, 0-9, SYMBOLS)" : "LINE (A-Z, 0-9, SYMBOLS)",
                         ST7735_RED);
            } else {
                (void)fmt(text, "ONLY %u CHARS LEFT", (uint32_t)reader_room);
                text_at(5, 30, "DOES NOT FIT IN THE TEXT", ST7735_RED);
                text_at(5, 40, text, ST7735_RED);
            }
            grid_scan_back();
            return;
        }
        reader_draw_pages("ADD");
        return;
    }

    if (reader_passphrase) {                    // Shown in full, OK uses it
        bool ok = reader_passphrase_ok();
        (void)fmt(text, "%s%u%s", ok ? "PASSPHRASE, " : "NOT USABLE, ", (uint32_t)reader_len, reader_hex ? " BYTES" : " CHARS");
        text_at(1, 12, text, ok ? ST7735_CYAN : ST7735_RED);
        if (!ok) {
            if (reader_len >= (int)sizeof(bip84_passphrase)) {
                (void)fmt(text, "TOO LONG, MAX %u", (uint32_t)((uint32_t)(sizeof(bip84_passphrase) - 1)));
                text_at(5, 30, text, ST7735_RED);
            } else {
                text_lines(5, 30, 10, "NOT PLAIN TEXT ON ONE\nLINE (A-Z, 0-9, SYMBOLS)", ST7735_RED);
            }
            grid_scan_back();
            return;
        }
        reader_draw_pages("USE");
        draw_space_note((const char *)reader_data, reader_len);
        return;
    }

    // What it is, for information only
    char *t = (char *)reader_data;
    int ver = -1;
    uint8_t prog[40];
    size_t prog_len = 0;
    if (reader_hex && qr_bytes_unsafe(reader_data, reader_len)) {
        kind = "SCANNER CHANGES BYTES";     // Without RAW OUTPUT the bytes shown may differ
        color = ST7735_YELLOW;
    } else if (reader_hex) {
        if (compact_seedqr_len(reader_data, reader_len) > 0) {     // As LOAD takes it
            kind = "LOOKS LIKE COMPACT SEEDQR";
            color = ST7735_YELLOW;
        } else {
            kind = "BINARY, ";
        }
    } else if (text_looks_like_seed(t, (size_t)reader_len)) {
        kind = "LOOKS LIKE A SEED";
        color = ST7735_YELLOW;
    } else if (kef_is_envelope(t, reader_len)) {
        kind = "ENCRYPTED SEED (KEF)";
    } else if (strncmp(t, "UR:", 3) == 0 || strncmp(t, "ur:", 3) == 0) {
        kind = "ONE PART OF A UR CODE";
    } else if (bbqr_is_part(t, (uint32_t)reader_len)) {
        kind = "ONE PART OF A BBQR CODE";
    } else if (strncmp(t, "bitcoin:", 8) == 0 || strncmp(t, "BITCOIN:", 8) == 0) {
        kind = "BITCOIN PAYMENT URI";
    } else if (segwit_addr_decode(&ver, prog, &prog_len, "bc", t)) {
        kind = "BITCOIN ADDRESS (BC1)";
    } else if (segwit_addr_decode(&ver, prog, &prog_len, "tb", t)) {
        kind = "TESTNET ADDRESS (TB1)";
    } else {
        kind = "TEXT, ";
    }
    (void)strcpy(text, kind);
    if (kind[strlen(kind) - 1] == ' ') {            // Plain text or binary: add the size
        strcat_num(text, (uint32_t)reader_len);
        (void)strcat(text, reader_hex ? " BYTES" : " CHARS");
    }
    text_at(1, 12, text, color);
    reader_draw_pages("SCAN");
}

static int reader_pages(void) {
    return (reader_lines(false) + READER_ROWS - 1) / READER_ROWS;
}

static void reader_wipe(void) {
    if (reader_data != NULL) { memzero(reader_data, reader_cap); }
    reader_len = 0;
}

// Reads one code into reader_data and shows it
static void reader_scan(void) {
    black_screen();
    draw_title((char *)reader_title(), ST7735_LIGHTGREY);
    text_at(5, 20, "SCANNING...", ST7735_CYAN);
    reader_wipe();
    reader_len = qr_read_raw(reader_data, reader_cap, false);
    reader_hex = false;
    for (int i = 0; i < reader_len; i++) {
        uint8_t c = reader_data[i];
        if ((c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c >= 0x7F) { reader_hex = true; }
    }
    reader_page = 0;
    print_reader_screen();
}

// QR key of the text editor: scans a code, shows it in full and, on ADD,
// copies it to out (at most 'room' characters, CR dropped, line breaks only
// if 'newlines'). Reads into the last 512 bytes of the fountain buffer: the
// editor text is in buffer, and a vault keeps its list at the start of the
// fountain buffer. Returns the characters copied, 0 if BACK.
static int editor_qr_read(char *out, int room, bool newlines) {
    uint32_t size;
    uint8_t *scratch = fountain_scratch_buffer(&size);
    int n = 0;

    reader_insert = true;
    reader_room = room;
    reader_newlines = newlines;
    reader_data = scratch + size - 512;
    reader_cap = 512;
    reader_wipe();
    reader_page = -1;
    print_reader_screen();
    while (1) {
        int bt = wait_any_key();
        if (bt == OK_BT) {
            int chars = reader_insert_chars();
            if (reader_page >= 0 && !reader_hex && chars > 0 && chars <= room) {
                for (int i = 0; i < reader_len; i++) {
                    if (reader_data[i] != '\r' || !newlines) { out[n++] = (char)reader_data[i]; }
                }
                break;
            }
            reader_scan();
        } else if (bt == BACK_BT) {
            break;
        } else if (bt == UP_BT && reader_len > 0 && reader_page > 0) {
            reader_page--;
            print_reader_screen();
        } else if (bt == DOWN_BT && reader_len > 0 && reader_page < reader_pages() - 1) {
            reader_page++;
            print_reader_screen();
        }
    }
    reader_wipe();
    reader_insert = false;
    return n;
}

// Opens QR READER (or PASSPHRASE FROM QR) with nothing scanned
static void reader_open(bool for_passphrase) {
    reader_passphrase = for_passphrase;
    reader_insert = false;
    reader_data = fountain_scratch_buffer(&reader_cap);
    reader_wipe();
    reader_page = -1;
    print_reader_screen();
    estado = QR_READER;
}

// ============================================================================
// VAULT (wallet menu): entries on the seed SD card, see vault.h and
// ../docs/vault.md. A modal flow like the editor: vault_run() returns to the
// wallet menu.
// ============================================================================

// Fountain buffer while the vault is open, word aligned (vault_entry_t holds
// a uint16_t): the list, a copy of the bitmap, and the title and text (or
// packed multisig wallet) of an entry while it is written or read (buffer is
// needed for the SD I/O then). The last 512 B belong to the QR key of the
// editor (editor_qr_read()).
#define VAULT_PARK_BODY ((VAULT_TEXT_MAX + 1 > DESC_PACK_MAX) ? VAULT_TEXT_MAX + 1 : DESC_PACK_MAX)
#define VAULT_PARK_LEN  (VAULT_TITLE_MAX + 1 + VAULT_PARK_BODY)
// A DESCRIPTOR record body: next sector (2, 0 in a single record) and the
// packed wallet; a second record holds the rest of it
#define VAULT_DESC_FIRST (VAULT_BODY_MAX - 2)
#define VAULT_RAM_LEN   (VAULT_MAX_ENTRIES * sizeof(vault_entry_t) + VAULT_BITMAP_LEN + VAULT_PARK_LEN)
#define VAULT_ROWS      9           // List rows, y 13..93
#define VAULT_CANCELLED VAULT_ERR_CLOSED    // The user left with BACK: no message

static vault_entry_t *vault_list;
static uint8_t *vault_bitmap;
static char *vault_park;
static uint16_t vault_count;        // Our entries
static uint16_t vault_others;       // Marked sectors of other keys (or damaged)
static bool vault_pick;             // PASSPHRASE > FROM VAULT: list of one type, no NEW ENTRY

static void vault_new_id(uint8_t id[VAULT_ID_LEN], uint64_t *counter);     // With INITIALIZE CARD

static const char *const vault_new_options[] = {"NOTE", "LOGIN", "PASSPHRASE", "CREDIT CARD", "EFF PASSWORD",
                                                "MULTISIG DESCRIPTOR"};
#define VAULT_NEW_NOTE      0
#define VAULT_NEW_LOGIN     1
#define VAULT_NEW_PASS      2
#define VAULT_NEW_CARD      3
#define VAULT_NEW_EFF       4
#define VAULT_NEW_MULTISIG  5
#define VAULT_NEW_N         6

static void wait_keys_released(void) {
    while (keys_down()) { SYS_Tasks(); }
    delay_ms(30);
}

// "VAULT 73C5DA0A": the master fingerprint of the seed and passphrase in use
static void vault_title_text(char *out) {
    (void)strcpy(out, "VAULT ");
    u32_to_hex8(bip84_master_fingerprint, out + 6);
}

// Message with a title in its color and up to two lines; OK continues
static void vault_message(const char *title, uint16_t color, const char *l1, const char *l2) {
    black_screen();
    draw_title((char *)title, color);
    if (l1 != NULL) { text_at(5, 30, (char *)l1, ST7735_WHITE); }
    if (l2 != NULL) { text_at(5, 42, (char *)l2, ST7735_WHITE); }
    grid_OK_only();
    while (wait_any_key() != OK_BT) { }
}

// Why something failed, in plain words (rule 4)
static void vault_error(vault_status_t r) {
    if (r == VAULT_ERR_WRITE && battery_refused_write()) {
        vault_message("BATTERY TOO LOW", ST7735_RED, "REPLACE THE CELLS", "AND TRY AGAIN");
        return;
    }
    switch (r) {
        case VAULT_ERR_READ:      vault_message("SD READ ERROR", ST7735_RED, "CHECK THE CARD AND", "OPEN THE VAULT AGAIN"); break;
        case VAULT_ERR_WRITE:     vault_message("SD WRITE ERROR", ST7735_RED, "THE CARD DID NOT TAKE", "THE WRITE, CHECK IT"); break;
        case VAULT_ERR_NO_MARKER: vault_message("CARD NOT INITIALIZED", ST7735_RED, "USE SD CARD >", "INITIALIZE CARD"); break;
        case VAULT_ERR_DAMAGED:   vault_message("VAULT MAP DAMAGED", ST7735_RED, "NOTHING IS WRITTEN", "INITIALIZE ERASES SEEDS"); break;
        case VAULT_ERR_CHANGED:   vault_message("CARD CHANGED", ST7735_RED, "NOTHING WAS WRITTEN", "OPEN THE VAULT AGAIN"); break;
        case VAULT_ERR_FULL:      vault_message("VAULT FULL", ST7735_RED, "DELETE AN ENTRY", "FIRST"); break;
        case VAULT_ERR_ENTRY:
        case VAULT_ERR_NOT_OURS:  vault_message("ENTRY DAMAGED", ST7735_RED, "IT DOES NOT DECRYPT", "OR IS OUT OF RANGE"); break;
        default:                  vault_message("VAULT ERROR", ST7735_RED, NULL, NULL); break;
    }
}

// Progress while the entries are read: count above the bar
static void vault_progress(uint16_t done, uint16_t total) {
    char text[26];
    (void)fmt(text, "ENTRY %u OF %u", (uint32_t)(done + 1u), (uint32_t)total);
    progress_line(80, text);
    if (done + 1u >= total) { led_done(); } else { led_busy(); }
    if (done == 0) { rectan(9, 92, 151, 97, WHITE); }
    rectan(10, 93, 10 + (140u * (done + 1u)) / total, 96, ST7735_GREEN);
}

// A card initialized before the vault existed has a blank header sector:
// offer to write an empty vault header there (nothing else is touched)
static vault_status_t vault_create(void) {
    black_screen();
    draw_title("NO VAULT ON THIS CARD", ST7735_LIGHTGREY);
    text_lines(5, 25, 10, "THE CARD IS INITIALIZED\nBUT HAS NO VAULT YET", ST7735_WHITE);
    text_lines(5, 50, 10, "CREATE AN EMPTY VAULT?\nSEED SLOTS NOT TOUCHED", ST7735_WHITE);
    grid_labels("BACK", NULL, "MAKE", NULL, NULL, NULL);
    while (1) {
        int bt = wait_any_key();
        if (bt == BACK_BT) { return VAULT_CANCELLED; }
        if (bt == OK_BT) { break; }
    }

    // The card may have been changed while the question was on screen: it
    // must still be initialized and its header sector blank (audit IND-H14)
    SD_ready = sd_init() || sd_init();
    if (!SD_ready || !vault_io_read(cSD_MARKER_SECTOR, buffer)) { return VAULT_ERR_READ; }
    if (!vault_io_marker_valid(buffer)) { return VAULT_ERR_NO_MARKER; }
    if (!vault_io_read(VAULT_HEADER_SECTOR, buffer)) { return VAULT_ERR_READ; }
    for (int i = 0; i < 512; i++) { if (buffer[i] != 0) { return VAULT_ERR_CHANGED; } }

    uint8_t id[VAULT_ID_LEN];
    uint64_t counter;
    black_screen();
    draw_title("NO VAULT ON THIS CARD", ST7735_LIGHTGREY);
    text_at(5, 25, "WRITING THE VAULT HEADER", ST7735_CYAN);
    vault_new_id(id, &counter);
    vault_status_t r = vault_header_create(buffer, id, counter);    // Its copy, then the header
    memzero(buffer, sizeof(buffer));
    return r;
}

// Opens the vault of the card in the slot and lists our entries, with the
// progress on screen
static vault_status_t vault_load(void) {
    char title[16];
    vault_status_t r;
    bool blank = true;

    vault_close();
    vault_title_text(title);
    black_screen();
    draw_title(title, ST7735_LIGHTGREY);
    text_at(5, 25, "READING THE SD CARD...", ST7735_CYAN);
    // The card may have been changed since the last access (a PSBT card, then
    // the seed card): start it again, so its type (SDSC / SDHC addressing) is
    // the one in use. Once more if the first start fails.
    SD_ready = sd_init() || sd_init();
    if (!SD_ready || !vault_io_read(cSD_MARKER_SECTOR, buffer)) { return VAULT_ERR_READ; }
    if (!vault_io_marker_valid(buffer)) { return VAULT_ERR_NO_MARKER; }
    r = vault_open(buffer, vault_bitmap);
    for (int i = 0; i < 512; i++) { if (buffer[i] != 0) { blank = false; } }
    if (r == VAULT_ERR_DAMAGED && blank) {
        r = vault_create();
        if (r != VAULT_OK) { return r; }
        black_screen();
        draw_title(title, ST7735_LIGHTGREY);
        r = vault_open(buffer, vault_bitmap);
    }
    if (r != VAULT_OK) { return r; }

    uint16_t total = vault_bitmap_count(vault_bitmap);
    if (total > 0) { text_at(5, 70, "READING THE ENTRIES", ST7735_CYAN); }
    r = vault_scan(buffer, vault_key, vault_bitmap, vault_list, VAULT_MAX_ENTRIES,
                   &vault_count, &vault_others, vault_progress);
    return (r == VAULT_ERR_FULL) ? VAULT_OK : r;   // Over 255: the first 255 are listed, NEW says full
}

// List: titles in order, NEW ENTRY last, the counts at the bottom left.
// full: the whole screen; otherwise the rows are drawn over the old ones
static void vault_draw_list(int sel, bool full) {
    static bool grid_on_new;
    char row[VAULT_TITLE_MAX + 2];
    char text[16];
    int top = (sel >= VAULT_ROWS) ? sel - VAULT_ROWS + 1 : 0;
    bool on_new = !vault_pick && sel == vault_count;

    if (full) {
        black_screen();
        vault_title_text(text);
        draw_title(text, ST7735_LIGHTGREY);
        if (vault_count == 0) {
            (void)strcpy(text, "NO ENTRIES");
        } else {
            fast_itoa(vault_count, text);
            (void)strcat(text, (vault_count == 1) ? " ENTRY" : " ENTRIES");
        }
        text_at(1, 107, text, ST7735_CYAN);
    }
    for (int i = 0; i < VAULT_ROWS; i++) {
        int k = top + i;
        (void)memset(row, ' ', sizeof(row) - 1);
        row[sizeof(row) - 1] = '\0';
        if (k < vault_count) {
            const char *t = vault_list[k].title[0] ? vault_list[k].title : "(NO TITLE)";
            (void)memcpy(row, t, strlen(t));
        } else if (k == vault_count && !vault_pick) {
            (void)memcpy(row, "NEW ENTRY", 9);
        }
        text_at(1, 13 + 10 * i, row, (k == sel) ? ST7735_ORANGE : ST7735_WHITE);
    }
    if (full || on_new != grid_on_new) {
        rectan(GRID_X, 105, GRID_X + 90, 125, BLACK);  // Labels are drawn without a background
        if (vault_pick) { grid_labels("BACK", NULL, "VIEW", NULL, NULL, NULL); }
        else if (on_new) { grid_labels("BACK", NULL, "NEW", NULL, NULL, NULL); }
        else { grid_labels("BACK", NULL, "LOAD", "DEL", NULL, "EDIT"); }
        if (vault_count > (vault_pick ? 1 : 0)) {   // UP / DOWN only when there is somewhere to go
            print_up_arrow(106, 114, ST7735_WHITE);
            print_down_arrow(106, 123, ST7735_WHITE);
        }
        grid_on_new = on_new;
    }
}

// Reads entry k: its title to 'title', the text to buffer[0..] (NUL
// terminated, characters the screen cannot draw shown as '?')
static vault_status_t vault_read_entry(int k, char *title, uint8_t *type, uint16_t *len) {
    vault_status_t r = vault_read_record(buffer, vault_key, vault_list[k].sector);
    if (r != VAULT_OK) {
        memzero(buffer, sizeof(buffer));
        return r;
    }
    const uint8_t *pt = &buffer[VAULT_REC_DATA];
    uint8_t tl = pt[VAULT_PT_TITLE_LEN];
    uint16_t bl = (uint16_t)((pt[VAULT_PT_BODY_LEN] << 8) | pt[VAULT_PT_BODY_LEN + 1]);
    (void)memcpy(title, &pt[VAULT_PT_TITLE], tl);
    title[tl] = '\0';
    *type = pt[VAULT_PT_TYPE];
    *len = bl;
    (void)memmove(buffer, &pt[VAULT_PT_BODY], bl);
    memzero(&buffer[bl], sizeof(buffer) - bl);
    for (uint16_t i = 0; i < bl; i++) {
        if ((buffer[i] < 0x20 || buffer[i] > 0x7E) && buffer[i] != '\n') { buffer[i] = '?'; }
    }
    return VAULT_OK;
}

// Full screen QR of the text in buffer: OK zooms into a tile, the arrows move
// between tiles, BACK leaves the tile, then the QR
static void vault_qr_view(void) {
    int tile = -1;
    int tiles = draw_text_qr_view((const char *)buffer, tile);
    while (1) {
        int bt = wait_any_key();
        if (bt == BACK_BT) {
            if (tile < 0) { break; }
            tile = -1;
        } else if ((bt == OK_BT && tiles > 0) || (bt == RIGHT_BT && tile < 0 && tiles > 1)) {
            tile = (tile < 0) ? 0 : -1;             // OK, or RIGHT on the whole code, zooms
        } else if (tile >= 0 && tiles > 0) {
            int tx = tile % tiles, ty = tile / tiles, moved = tile;
            if (bt == LEFT_BT && tx > 0) { tx--; }
            else if (bt == RIGHT_BT && tx < tiles - 1) { tx++; }
            else if (bt == UP_BT && ty > 0) { ty--; }
            else if (bt == DOWN_BT && ty < tiles - 1) { ty++; }
            tile = ty * tiles + tx;
            if (tile == moved) { continue; }
        } else {
            continue;
        }
        tiles = draw_text_qr_view((const char *)buffer, tile);
    }
}

static const char *vault_type_name(uint8_t type) {
    switch (type) {
        case VAULT_TYPE_LOGIN:      return "LOGIN";
        case VAULT_TYPE_PASSPHRASE: return "PASSPHRASE";
        case VAULT_TYPE_CARD:       return "CREDIT CARD";
        case VAULT_TYPE_DESCRIPTOR: return "MULTISIG DESCRIPTOR";
        default:                    return "NOTE";
    }
}

// Starts the plaintext of a record in buffer with the parked title; the
// caller writes body_len bytes of body at the pointer returned
static uint8_t *vault_plain_begin(uint8_t type, uint16_t body_len) {
    size_t tl = strlen(vault_park);
    uint8_t *pt = &buffer[VAULT_REC_DATA];

    memzero(buffer, sizeof(buffer));
    pt[VAULT_PT_TYPE] = type;
    pt[VAULT_PT_TITLE_LEN] = (uint8_t)tl;
    (void)memcpy(&pt[VAULT_PT_TITLE], vault_park, tl);
    pt[VAULT_PT_BODY_LEN] = (uint8_t)(body_len >> 8);
    pt[VAULT_PT_BODY_LEN + 1] = (uint8_t)body_len;
    return &pt[VAULT_PT_BODY];
}

// Body of the record in buffer and its length
static uint8_t *vault_plain_body(uint16_t *len) {
    const uint8_t *pt = &buffer[VAULT_REC_DATA];
    *len = (uint16_t)((pt[VAULT_PT_BODY_LEN] << 8) | pt[VAULT_PT_BODY_LEN + 1]);
    return &buffer[VAULT_REC_DATA + VAULT_PT_BODY];
}

// LOAD of a DESCRIPTOR entry: both records into the park area, unpacked,
// then the same checks and review as IMPORT DESCRIPTOR (our key must be a
// cosigner at this account) before it becomes the active wallet. Not
// inlined: the unpacked wallet lives on the stack only during the call.
static __attribute__((noinline)) vault_status_t vault_load_descriptor(int k) {
    uint8_t *blob = (uint8_t *)vault_park + VAULT_TITLE_MAX + 1;
    uint16_t len, total;
    desc_wallet_t w;

    vault_status_t r = vault_read_record(buffer, vault_key, vault_list[k].sector);
    if (r != VAULT_OK) { goto out; }
    uint8_t parts = buffer[3] & 0x0F;
    const uint8_t *body = vault_plain_body(&len);
    uint16_t next = (uint16_t)((body[0] << 8) | body[1]);
    if (len < 2 || parts == 0 || parts > VAULT_MAX_PARTS || (parts == 2) != (next != 0)) {
        r = VAULT_ERR_ENTRY;
        goto out;
    }
    total = len - 2;
    (void)memcpy(blob, body + 2, total);
    if (parts == 2) {
        r = vault_read_record(buffer, vault_key, next);
        body = vault_plain_body(&len);
        if (r == VAULT_OK && (buffer[3] != VAULT_PART(2, 2) ||
                              buffer[VAULT_REC_DATA + VAULT_PT_TYPE] != VAULT_TYPE_DESCRIPTOR ||
                              total + len > DESC_PACK_MAX)) {
            r = VAULT_ERR_ENTRY;
        }
        if (r != VAULT_OK) { goto out; }
        (void)memcpy(blob + total, body, len);
        total += len;
    }
    memzero(buffer, sizeof(buffer));
    if (!desc_unpack(blob, total, &w)) {
        r = VAULT_ERR_ENTRY;
        goto out;
    }
    // In single sig mode, the switch to multisig (with the script and network
    // of the descriptor) is offered first; BACK leaves the mode as it is
    if (!bip84_multisig_mode && !descriptor_switch(bip84_account_index, w.nested ? SCRIPT_NESTED : SCRIPT_NATIVE,
                                                   w.testnet)) {
        r = VAULT_CANCELLED;
    } else if (precompute_multisig_account(true)) {
        descriptor_check_and_load(&w);      // Review, refusal or loaded, all on screen
    }
    r = VAULT_CANCELLED;                    // Nothing to read again
out:
    memzero(&w, sizeof(w));
    memzero(blob, DESC_PACK_MAX);
    memzero(buffer, sizeof(buffer));
    return r;
}

// Saves a checked multisig wallet as a DESCRIPTOR entry: one record, or two
// for 6-7 cosigners. No editor: the title is "MULTISIG m OF n" ("TESTNET m OF n") and 4 hex
// digits of a hash of the packed wallet, so two wallets of the same policy
// differ in the list. One confirmation with the cosigner fingerprints (ours
// in green).
static vault_status_t vault_save_descriptor(const desc_wallet_t *w, uint16_t *keep) {
    char title[VAULT_TITLE_MAX + 1];
    char text[26];
    char num[12];
    uint8_t *blob = (uint8_t *)vault_park + VAULT_TITLE_MAX + 1;
    uint32_t total = desc_pack(w, blob);
    uint8_t parts = (total <= VAULT_DESC_FIRST) ? 1 : 2;
    uint8_t hash[32];
    SHA256_CTX ctx;
    vault_status_t r;

    sha256_init(&ctx);
    sha256_update(&ctx, blob, total);
    sha256_final(&ctx, hash);
    // "TESTNET 2 OF 3 1A2B" in the list
    (void)fmt(title, "%s%u OF %u ", w->testnet ? "TESTNET " : "MULTISIG ", (uint32_t)w->threshold, (uint32_t)w->key_count);
    u16_to_hex4((uint16_t)((hash[0] << 8) | hash[1]), &title[strlen(title)]);
    title[VAULT_TITLE_MAX] = '\0';

    black_screen();
    draw_title("SAVE TO VAULT", ST7735_LIGHTGREY);
    text_at(5, 25, title, ST7735_WHITE);
    (void)fmt(text, "%s%s", w->sorted ? "SORTEDMULTI, " : "MULTI, ", (parts == 1) ? "1 SECTOR" : "2 SECTORS");
    text_at(5, 37, text, ST7735_CYAN);
    for (int i = 0; i < w->key_count; i++) {
        uint32_t fp = desc_key_fingerprint(&w->keys[i]);
        u32_to_hex8(fp, num);
        text_at(5 + (i % 2) * 54, 52 + (i / 2) * 10, num,
                 (fp == bip84_master_fingerprint) ? ST7735_GREEN : ST7735_WHITE);
    }
    grid_labels("BACK", NULL, "SAVE", NULL, NULL, NULL);
    int bt;
    do { bt = wait_any_key(); } while (bt != OK_BT && bt != BACK_BT);
    if (bt == BACK_BT) {
        r = VAULT_CANCELLED;
        goto wipe;
    }

    (void)strcpy(vault_park, title);
    black_screen();
    draw_title("SAVE TO VAULT", ST7735_LIGHTGREY);
    text_at(5, 25, "WRITING TO THE SD CARD", ST7735_CYAN);

    uint16_t sectors[VAULT_MAX_PARTS];
    uint64_t counter;
    r = vault_reserve(buffer, parts, sectors, &counter);
    if (r == VAULT_OK) {
        uint16_t first = (uint16_t)((total < VAULT_DESC_FIRST) ? total : VAULT_DESC_FIRST);
        uint8_t *body = vault_plain_begin(VAULT_TYPE_DESCRIPTOR, (uint16_t)(first + 2));
        body[0] = (parts == 2) ? (uint8_t)(sectors[1] >> 8) : 0;
        body[1] = (parts == 2) ? (uint8_t)sectors[1] : 0;
        (void)memcpy(body + 2, blob, first);
        r = vault_write_record(buffer, vault_key, sectors[0], counter, VAULT_PART(1, parts));
        if (r == VAULT_OK && parts == 2) {
            uint16_t rest = (uint16_t)(total - first);
            (void)memcpy(vault_plain_begin(VAULT_TYPE_DESCRIPTOR, rest), blob + first, rest);
            r = vault_write_record(buffer, vault_key, sectors[1], counter + 1, VAULT_PART(2, 2));
        }
    }
    if (r == VAULT_OK) { r = vault_commit(buffer, sectors, parts, NULL, 0); }
    if (r == VAULT_OK) {
        *keep = sectors[0];
        text_at(5, 40, "SAVED", ST7735_GREEN);
        delay_ms(700);
    }
wipe:
    memzero(vault_park, VAULT_PARK_LEN);
    memzero(buffer, sizeof(buffer));
    memzero(hash, sizeof(hash));
    memzero(&ctx, sizeof(ctx));
    return r;
}

// MULTISIG DESCRIPTOR > FROM QR: the same scan as IMPORT DESCRIPTOR (UR or a
// static text QR), our key checked at this account, the review with OK =
// SAVE. The active wallet is not changed. The scan uses the fountain buffer,
// so *keep asks for the list to be read again whatever happens.
static __attribute__((noinline)) vault_status_t vault_descriptor_from_qr(uint16_t *keep) {
    uint8_t *msg;
    uint32_t len;
    char text[24];
    bool is_text;
    desc_wallet_t w;
    vault_status_t r = VAULT_CANCELLED;

    *keep = 1;                              // Not a record sector: the cursor stays
    if (!precompute_multisig_account(true)) { return r; }  // Our m/48'/0'/n'/2' key, for the check
    if (!scan_descriptor_qr(&msg, &len, &is_text)) { return r; }
    if (msg == NULL) {
        psbt_sd_message("QR ERROR", "PARTS DO NOT JOIN");
        return r;
    }
    descriptor_checking_screen();
    desc_result_t d = is_text ? desc_parse((const char *)msg, len, &w) : desc_parse_cbor(msg, len, &w);
    memzero(msg, len);
    if (d != DESC_OK) {
        (void)strcpy(text, desc_error_text(d));
        psbt_sd_message("DESCRIPTOR REFUSED", text);
    } else if (descriptor_check(&w, "SAVE", false)) {
        r = vault_save_descriptor(&w, keep);
        if (*keep == 0) { *keep = 1; }
    }
    while (BT1 == 0 || BT_OK == 0) { SYS_Tasks(); }
    memzero(&w, sizeof(w));
    return r;
}

// NEW ENTRY > MULTISIG DESCRIPTOR: FROM QR, or CURRENT MS DESCRIPTOR (the
// wallet loaded by IMPORT DESCRIPTOR for this seed and account; dark gray
// and skipped when there is none)
static vault_status_t vault_new_descriptor(uint16_t *keep) {
    bool have = ms_wallet_active();
    int sel = 0;

    *keep = 0;
    black_screen();
    draw_title("MULTISIG DESCRIPTOR", ST7735_LIGHTGREY);
    while (1) {
        text_at(1, 13, "FROM QR", (sel == 0) ? ST7735_ORANGE : ST7735_WHITE);
        text_at(1, 23, "CURRENT MS DESCRIPTOR", !have ? 0x8410 : (sel == 1) ? ST7735_ORANGE : ST7735_WHITE);
        rectan(GRID_X, 105, GRID_X + 90, 125, BLACK);  // OK changes with the cursor
        grid_labels("BACK", NULL, (sel == 0) ? "SCAN" : "SAVE", NULL, NULL, NULL);
        if (have) {
            print_up_arrow(106, 114, ST7735_WHITE);
            print_down_arrow(106, 123, ST7735_WHITE);
        }
        int bt = wait_any_key();
        if (bt == BACK_BT) { return VAULT_CANCELLED; }
        if ((bt == UP_BT || bt == DOWN_BT) && have) { sel ^= 1; }
        if (bt == OK_BT) { break; }
    }
    if (sel == 0) { return vault_descriptor_from_qr(keep); }
    return vault_save_descriptor(&ms_wallet, keep);
}

// LOAD: title and text (UP / DOWN pages), OK shows the QR of title and text,
// or of the text only for a PASSPHRASE
static vault_status_t vault_view(int k) {
    char title[VAULT_TITLE_MAX + 1];
    char text[26];
    uint8_t type;
    uint16_t len;

    if (vault_list[k].type == VAULT_TYPE_DESCRIPTOR) { return vault_load_descriptor(k); }
    vault_status_t r = vault_read_entry(k, title, &type, &len);
    if (r != VAULT_OK) { return r; }
    reader_insert = false;
    reader_passphrase = false;
    reader_data = buffer;
    reader_cap = sizeof(buffer);
    reader_len = len;
    reader_hex = false;
    reader_page = 0;
    bool redraw = true;
    while (1) {
        if (redraw) {
            black_screen();
            draw_title(title, ST7735_LIGHTGREY);
            (void)fmt(text, "%s, %u CHARS", vault_type_name(type), (uint32_t)len);
            text_at(1, 12, text, ST7735_CYAN);
            reader_draw_pages("QR");
            redraw = false;
        }
        int bt = wait_any_key();
        if (bt == BACK_BT) { break; }
        if (bt == UP_BT && reader_page > 0) {
            reader_page--;
            redraw = true;
        } else if (bt == DOWN_BT && reader_page < reader_pages() - 1) {
            reader_page++;
            redraw = true;
        } else if (bt == OK_BT) {
            size_t tl = (type == VAULT_TYPE_PASSPHRASE) ? 0 : strlen(title);
            // The text alone says whether it is a seed: with the title before
            // it, the title would count as one more word (dry run F8)
            bool is_seed = text_looks_like_seed((const char *)buffer, strlen((const char *)buffer));
            if (tl > 0) {                   // Title and text, one per line
                (void)memmove(&buffer[tl + 1], buffer, len + 1u);
                (void)memcpy(buffer, title, tl);
                buffer[tl] = '\n';
            }
            // And the whole of what the QR will hold: a title that is the first
            // word of the seed, with the other words as the text
            is_seed = is_seed || text_looks_like_seed((const char *)buffer, strlen((const char *)buffer));
            bool show = true;
            if (is_seed) {
                print_text_seed_warning();
                int w;
                do { w = wait_any_key(); } while (w != OK_BT && w != BACK_BT);
                show = (w == OK_BT);
            }
            if (show) { vault_qr_view(); }
            if (tl > 0) {
                (void)memmove(buffer, &buffer[tl + 1], len + 1u);
                memzero(&buffer[len + 1u], tl + 1);
            }
            redraw = true;
        }
    }
    memzero(buffer, sizeof(buffer));
    memzero(title, sizeof(title));
    return VAULT_OK;
}

// Editor on title and buffer, confirmation, then the write: a new record in
// a free sector, and the old one ('old', 0 for a new entry) freed only after
// it. The sector written goes to *keep (0 if nothing was written).
static vault_status_t vault_edit_and_save(uint8_t type, char *title, uint16_t old, uint16_t *keep) {
    char text[26];
    vault_status_t r;

    *keep = 0;
    while (1) {
        if (!full_text_editor(title, VAULT_TITLE_MAX + 1, (char *)buffer, VAULT_TEXT_MAX + 1, NOTE_MODE)) {
            r = VAULT_CANCELLED;            // CANCEL: nothing changes
            goto wipe;
        }
        if (title[0] == '\0') {
            vault_message("TITLE NEEDED", ST7735_RED, "EVERY ENTRY NEEDS A", "TITLE FOR THE LIST");
            editor_title_first = true;
            continue;
        }
        black_screen();
        draw_title("SAVE TO VAULT", ST7735_LIGHTGREY);
        text_at(5, 25, title, ST7735_WHITE);
        (void)fmt(text, "%s, %u CHARS", vault_type_name(type), (uint32_t)((uint32_t)strlen((char *)buffer)));
        text_at(5, 37, text, ST7735_CYAN);
        text_at(5, 52, "ENCRYPTED, 1 SECTOR", ST7735_WHITE);
        if (old != 0) { text_at(5, 62, "REPLACES THE OLD VERSION", ST7735_WHITE); }
        grid_labels("EDIT", NULL, "SAVE", NULL, NULL, NULL);
        int bt;
        do { bt = wait_any_key(); } while (bt != OK_BT && bt != BACK_BT);
        if (bt == OK_BT) { break; }
    }

    // buffer does the SD I/O from now on: the text waits in the fountain buffer
    (void)strcpy(vault_park, title);
    (void)strcpy(vault_park + VAULT_TITLE_MAX + 1, (char *)buffer);
    memzero(buffer, sizeof(buffer));
    black_screen();
    draw_title("SAVE TO VAULT", ST7735_LIGHTGREY);
    text_at(5, 25, "WRITING TO THE SD CARD", ST7735_CYAN);

    uint16_t sector;
    uint64_t counter;
    r = vault_reserve(buffer, 1, &sector, &counter);
    if (r == VAULT_OK) {
        const char *body = vault_park + VAULT_TITLE_MAX + 1;
        uint16_t bl = (uint16_t)strlen(body);
        (void)memcpy(vault_plain_begin(type, bl), body, bl);
        r = vault_write_record(buffer, vault_key, sector, counter, VAULT_PART_SINGLE);
    }
    if (r == VAULT_OK) { r = vault_commit(buffer, &sector, 1, (old != 0) ? &old : NULL, (old != 0) ? 1 : 0); }
    if (r == VAULT_OK) {
        *keep = sector;
        text_at(5, 40, "SAVED", ST7735_GREEN);
        delay_ms(700);
    }
wipe:
    memzero(vault_park, VAULT_PARK_LEN);
    memzero(buffer, sizeof(buffer));
    memzero(title, VAULT_TITLE_MAX + 1);
    return r;
}

// NEW ENTRY: the template, then the editor (cursor on the title)
static vault_status_t vault_new_entry(uint16_t *keep) {
    char title[VAULT_TITLE_MAX + 1] = "";
    uint8_t type = VAULT_TYPE_NOTE;
    int sel = 0;

    *keep = 0;
    if (vault_count >= VAULT_MAX_ENTRIES) { return VAULT_ERR_FULL; }
    black_screen();
    print_titled_menu("NEW ENTRY", vault_new_options, VAULT_NEW_N, sel);
    while (1) {
        int bt = wait_any_key();
        if (bt == BACK_BT) { return VAULT_CANCELLED; }
        if (bt == OK_BT) { break; }
        if (bt == UP_BT || bt == DOWN_BT) {
            sel = (sel + ((bt == DOWN_BT) ? 1 : VAULT_NEW_N - 1)) % VAULT_NEW_N;
            print_titled_menu("NEW ENTRY", vault_new_options, VAULT_NEW_N, sel);
        }
    }

    memzero(buffer, sizeof(buffer));
    editor_title_first = true;
    switch (sel) {
        case VAULT_NEW_LOGIN:
            type = VAULT_TYPE_LOGIN;
            (void)strcpy((char *)buffer, "SITE: \nUSER: \nPASSWORD: ");
            break;
        case VAULT_NEW_PASS:
            type = VAULT_TYPE_PASSPHRASE;   // Title preset, cursor in the text
            (void)strcpy(title, "PASSPHRASE");
            editor_title_first = false;
            break;
        case VAULT_NEW_CARD:
            type = VAULT_TYPE_CARD;
            (void)strcpy((char *)buffer, "NAME: \nNUMBER: \nEXPIRY: \nCVV: \nPIN: ");
            break;
        case VAULT_NEW_EFF: {
            char pw[cEFF_TEXT_MAX + 1];
            type = VAULT_TYPE_LOGIN;
            int n = eff_generate(pw);
            if (n > 0) {
                (void)strcpy((char *)buffer, "PASSWORD: ");
                (void)strcat((char *)buffer, pw);
            }
            memzero(pw, sizeof(pw));
            if (n == 0) {
                editor_title_first = false;
                return VAULT_CANCELLED;
            }
            break;
        }
        case VAULT_NEW_MULTISIG:
            editor_title_first = false;
            return vault_new_descriptor(keep);
        default:
            break;
    }
    return vault_edit_and_save(type, title, 0, keep);
}

// EDIT: the editor with the current title and text, saved as a new version
static vault_status_t vault_edit_entry(int k, uint16_t *keep) {
    char title[VAULT_TITLE_MAX + 1];
    uint8_t type;
    uint16_t len;

    *keep = 0;
    vault_status_t r = vault_read_entry(k, title, &type, &len);
    if (r != VAULT_OK) { return r; }
    if (type == VAULT_TYPE_DESCRIPTOR || len > VAULT_TEXT_MAX) {
        memzero(buffer, sizeof(buffer));
        memzero(title, sizeof(title));
        vault_message("NOT EDITABLE", ST7735_YELLOW, (type == VAULT_TYPE_DESCRIPTOR) ? "DESCRIPTORS ARE NOT" :
                      "TEXT LONGER THAN THE", (type == VAULT_TYPE_DESCRIPTOR) ? "EDITED, IMPORT AGAIN" : "EDITOR TAKES");
        return VAULT_CANCELLED;
    }
    return vault_edit_and_save(type, title, vault_list[k].sector, keep);
}

// DEL: red confirmation, then the record is freed and overwritten (*keep
// becomes non zero once something was written)
static vault_status_t vault_delete_entry(int k, uint16_t *keep) {
    black_screen();
    draw_title("DELETE ENTRY", ST7735_RED);
    text_at(5, 25, vault_list[k].title, ST7735_WHITE);
    text_lines(5, 40, 10, "IT IS OVERWRITTEN ON\nTHE CARD", ST7735_WHITE);
    text_at(5, 65, "IT CANNOT BE UNDONE", ST7735_RED);
    grid_labels("BACK", NULL, "DEL", NULL, NULL, NULL);
    int bt;
    do { bt = wait_any_key(); } while (bt != OK_BT && bt != BACK_BT);
    *keep = 0;
    if (bt == BACK_BT) { return VAULT_CANCELLED; }

    uint16_t sectors[VAULT_MAX_PARTS] = {vault_list[k].sector, 0};
    uint8_t n = 1;
    text_at(5, 80, "ERASING...", ST7735_CYAN);
    if (vault_list[k].type == VAULT_TYPE_DESCRIPTOR &&
        vault_read_record(buffer, vault_key, sectors[0]) == VAULT_OK && (buffer[3] & 0x0F) == 2) {
        uint16_t len;
        const uint8_t *body = vault_plain_body(&len);
        sectors[1] = (uint16_t)((body[0] << 8) | body[1]);
        n = 2;                              // The second record goes too
    }
    memzero(buffer, sizeof(buffer));
    vault_status_t r = vault_delete(buffer, sectors, n);
    *keep = 1;                              // Not a record sector: the cursor stays
    return r;
}

// Places the vault data in the fountain buffer; false (said on screen) if
// the wallet keys, and so vault_key, are not derived
static bool vault_setup(void) {
    uint32_t size;
    uint8_t *base = fountain_scratch_buffer(&size);
    uint32_t pad = (4u - ((uintptr_t)base & 3u)) & 3u;

    if (!bip84_account_cached || size < pad + VAULT_RAM_LEN + 512u) {
        vault_message("VAULT ERROR", ST7735_RED, "THE WALLET KEYS ARE", "NOT LOADED");
        wait_keys_released();
        return false;
    }
    base += pad;
    vault_list = (vault_entry_t *)base;
    vault_bitmap = base + VAULT_MAX_ENTRIES * sizeof(vault_entry_t);
    vault_park = (char *)vault_bitmap + VAULT_BITMAP_LEN;
    memzero(base, VAULT_RAM_LEN);
    return true;
}

// Wipes everything the vault showed or read
static void vault_teardown(void) {
    memzero(vault_list, VAULT_RAM_LEN);
    memzero(buffer, sizeof(buffer));
    vault_close();
    vault_pick = false;
    wait_keys_released();
}

// One PASSPHRASE entry shown in full; OK ("USE") makes it the passphrase if
// it is printable ASCII on one line and fits. True if it was used.
static bool vault_use_passphrase(int k) {
    char title[VAULT_TITLE_MAX + 1];
    char text[26];
    uint8_t type;
    uint16_t len;
    bool used = false;

    vault_status_t r = vault_read_entry(k, title, &type, &len);
    if (r != VAULT_OK) {
        vault_error(r);
        return false;
    }
    reader_insert = false;
    reader_passphrase = false;
    reader_data = buffer;
    reader_cap = sizeof(buffer);
    reader_len = len;
    reader_hex = false;
    reader_page = 0;
    bool ok = reader_passphrase_ok();
    bool redraw = true;
    while (1) {
        if (redraw) {
            black_screen();
            draw_title(title, ST7735_LIGHTGREY);
            (void)fmt(text, "%s%u CHARS", ok ? "PASSPHRASE, " : "NOT USABLE, ", (uint32_t)len);
            text_at(1, 12, text, ok ? ST7735_CYAN : ST7735_RED);
            if (ok) {
                reader_draw_pages("USE");
                draw_space_note((const char *)buffer, (int)len);
            } else {
                text_at(5, 30, (len == 0) ? "THE ENTRY IS EMPTY" :
                         (len >= (int)sizeof(bip84_passphrase)) ? "TOO LONG FOR A" : "NOT PLAIN TEXT ON ONE",
                         ST7735_RED);
                if (len > 0) { text_at(5, 40, (len >= (int)sizeof(bip84_passphrase)) ? "PASSPHRASE" :
                                      "LINE (A-Z, 0-9, SYMBOLS)", ST7735_RED); }
                grid_back_only();
            }
            redraw = false;
        }
        int bt = wait_any_key();
        if (bt == BACK_BT) { break; }
        if (bt == OK_BT && ok) {
            memzero(bip84_passphrase, sizeof(bip84_passphrase));
            (void)memcpy(bip84_passphrase, buffer, len);
            used = true;
            break;
        }
        if (ok && bt == UP_BT && reader_page > 0) {
            reader_page--;
            redraw = true;
        } else if (ok && bt == DOWN_BT && reader_page < reader_pages() - 1) {
            reader_page++;
            redraw = true;
        }
    }
    memzero(buffer, sizeof(buffer));
    memzero(title, sizeof(title));
    return used;
}

// The vault of the seed and passphrase on screen, listing only its entries
// of 'type' (PASSPHRASE > FROM VAULT, IMPORT DESCRIPTOR > FROM VAULT). 'use'
// gets the entry chosen and returns true to leave the list; BACK leaves it
// too. 'none_*' explain an empty list. True if 'use' returned true.
static bool vault_pick_type(uint8_t type, const char *none_title, const char *none_l1, const char *none_l2,
                            bool (*use)(int k)) {
    bool used = false;
    int sel = 0;

    if (!vault_setup()) { return false; }
    vault_status_t r = vault_load();
    if (r == VAULT_OK) {
        uint16_t n = 0;
        for (uint16_t i = 0; i < vault_count; i++) {
            if (vault_list[i].type == type) { vault_list[n++] = vault_list[i]; }
        }
        vault_count = n;
        vault_pick = true;
        if (n == 0) { vault_message(none_title, ST7735_YELLOW, none_l1, none_l2); }
        while (n > 0 && !used) {
            vault_draw_list(sel, true);
            int bt;
            while (1) {
                bt = wait_any_key();
                if ((bt == UP_BT || bt == DOWN_BT) && n > 1) {
                    sel = (sel + ((bt == DOWN_BT) ? 1 : n - 1)) % n;
                    vault_draw_list(sel, false);
                } else if (bt == OK_BT || bt == BACK_BT) {
                    break;
                }
            }
            if (bt == BACK_BT) { break; }
            used = use(sel);
        }
    } else if (r != VAULT_CANCELLED) {
        vault_error(r);
    }
    vault_teardown();
    return used;
}

// PASSPHRASE > FROM VAULT. True if an entry became the passphrase (the caller
// derives the keys again).
static bool vault_pick_passphrase(void) {
    return vault_pick_type(VAULT_TYPE_PASSPHRASE, "NO PASSPHRASE ENTRIES", "SAVE ONE WITH VAULT >",
                      "NEW ENTRY > PASSPHRASE", vault_use_passphrase);
}

// One DESCRIPTOR entry: the checks and review of IMPORT DESCRIPTOR; leaves the
// list once a wallet is loaded (BACK in the review returns to it)
static bool vault_use_descriptor(int k) {
    uint8_t loads = ms_wallet_loads;
    vault_status_t r = vault_load_descriptor(k);
    if (r != VAULT_OK && r != VAULT_CANCELLED) { vault_error(r); }
    return ms_wallet_loads != loads;
}

// IMPORT DESCRIPTOR > FROM VAULT. True if a wallet was loaded.
static bool vault_pick_descriptor(void) {
    return vault_pick_type(VAULT_TYPE_DESCRIPTOR, "NO DESCRIPTOR ENTRIES", "SAVE ONE WITH VAULT >",
                      "NEW ENTRY > MULTISIG", vault_use_descriptor);
}

// VAULT in the wallet menu. The keys are already derived (vault_key, with
// the wallet keys); everything the vault showed is wiped on the way out.
static void vault_run(void) {
    vault_status_t r;
    int sel = 0;

    if (!vault_setup()) { return; }
    r = vault_load();
    while (r == VAULT_OK) {
        vault_draw_list(sel, true);
        uint16_t keep = 0;
        bool reload = false;
        while (r == VAULT_OK && !reload) {
            int bt = wait_any_key();
            int n = vault_count + 1;
            bool on_entry = sel < vault_count;
            if (bt == BACK_BT) { goto done; }
            if ((bt == UP_BT || bt == DOWN_BT) && n > 1) {
                sel = (sel + ((bt == DOWN_BT) ? 1 : n - 1)) % n;
                vault_draw_list(sel, false);
                continue;
            }
            if (bt == OK_BT && !on_entry) {
                r = vault_new_entry(&keep);
            } else if (bt == OK_BT) {
                r = vault_view(sel);
            } else if (bt == LEFT_BT && on_entry) {
                r = vault_delete_entry(sel, &keep);
            } else if (bt == RIGHT_BT && on_entry) {
                r = vault_edit_entry(sel, &keep);
            } else {
                continue;
            }
            if (r == VAULT_CANCELLED) { r = VAULT_OK; }
            // Something was written (or a write failed half way): read the list again
            reload = (r == VAULT_OK && keep != 0) || r == VAULT_ERR_WRITE;
            if (r != VAULT_OK) {
                vault_error(r);
                if (r != VAULT_ERR_WRITE && r != VAULT_ERR_FULL && r != VAULT_ERR_ENTRY &&
                    r != VAULT_ERR_NOT_OURS) { goto done; }     // Card changed, unreadable...: leave
                r = VAULT_OK;
            }
            if (!reload) { vault_draw_list(sel, true); }
        }
        r = vault_load();
        if (keep != 0) {                    // Cursor on the entry just saved
            for (int i = 0; i < vault_count; i++) { if (vault_list[i].sector == keep) { sel = i; } }
        }
        if (sel > vault_count) { sel = vault_count; }
    }
    if (r != VAULT_OK && r != VAULT_CANCELLED) { vault_error(r); }
done:
    vault_teardown();
}

// ============================================================================
// WALLET > DERIVE: BIP85 child seed (CHILD_CONFIG), BIP85 passwords and the
// Nostr keys of NIP-06, all from the BIP32 root of the seed and passphrase
// on screen (the root is not kept: each one derives it again, BACK cancels)
// ============================================================================

static const char *const menu_derive[] = {"BIP85 CHILD SEED", "BIP85 PASSWORD", "NOSTR KEYS"};
static const char *const help_derive[] = {"USE CASE E.G.: HOT WALLET", "PASSWORDS FROM YOUR SEED", "NOSTR IDENTITY FROM SEED"};
#define cDERIVE_CHILD       0
#define cDERIVE_PASSWORD    1
#define cDERIVE_NOSTR       2
#define cDERIVE_n_opt       3

static uint8_t pwd_format = BIP85_PWD_BASE64;   // Kept for the session, like the BIP85 size and index
static uint8_t pwd_len = 21;                    // The length Coldcard and Krux use by default
static uint32_t pwd_index = 0;
static uint8_t pwd_cursor = 0;                  // 0 format, 1 length, 2 index

// "DERIVING FROM THE KEY ON SCREEN" and the seed PBKDF2 (BACK cancels it).
// seed_only: the root of the seed without the passphrase loaded, never kept
// as the wallet root (the KEF ID)
static bool derive_root_screen(const char *title, HDNode *root, bool seed_only) {
    black_screen();
    draw_title((char *)title, ST7735_LIGHTGREY);
    text_lines(5, 25, 10, "DERIVING FROM THE KEY\nON SCREEN", ST7735_CYAN);
    grid_back_only();
    bool ok = (seed_only && bip84_passphrase[0] != '\0') ? derive_root_pbkdf2(root, true, "")
                                                         : derive_root_with_progress(root, true);
    if (!ok) { memzero(root, sizeof(*root)); }
    wait_keys_released();
    return ok;
}

// "FROM FINGERPRINT xxxxxxxx", green when it is the wallet loaded now
static void draw_derived_from(int y, uint32_t fp) {
    char text[26];
    (void)strcpy(text, "FROM FINGERPRINT ");
    u32_to_hex8(fp, &text[17]);
    text_at(1, y, text, (fp == bip84_master_fingerprint) ? ST7735_GREEN : ST7735_WHITE);
}

// A secret in groups of 4 characters, 5 groups per line, to type it by hand
static void draw_grouped(const char *s, int y) {
    char line[26];
    int n = 0, groups = 0;
    for (const char *p = s; *p; p++) {
        line[n++] = *p;
        if (((p - s) % 4) == 3 && p[1] != '\0') {
            if (++groups == 5) {
                line[n] = '\0';
                text_at(5, y, line, ST7735_WHITE);
                y += 10;
                n = groups = 0;
            } else {
                line[n++] = ' ';
            }
        }
    }
    line[n] = '\0';
    if (n > 0) { text_at(5, y, line, ST7735_WHITE); }
    memzero(line, sizeof(line));
}

// The text in buffer as a zoomable QR, then wiped
static void derive_show_qr(const char *text) {
    memzero(buffer, sizeof(buffer));
    (void)strcpy((char *)buffer, text);
    vault_qr_view();
    memzero(buffer, sizeof(buffer));
}

// Rows FORMAT, LENGTH and INDEX: 'full' draws the whole screen, otherwise
// only the values, the bits and the keys change (no flicker)
static void print_password_config(bool full) {
    char text[26];
    int bits = (pwd_format == BIP85_PWD_BASE64) ? pwd_len * 6 : pwd_len * 641 / 100;
    if (bits > 512) { bits = 512; }             // BIP85 gives 64 bytes of entropy, whatever the length

    if (full) {
        black_screen();
        draw_title((char *)menu_derive[cDERIVE_PASSWORD], ST7735_LIGHTGREY);
        text_lines(1, 13, 25, "FORMAT:\nLENGTH:\nINDEX:", ST7735_WHITE);
        // What makes it come back
        text_lines(1, 107, 10, "SAME SEED,\nSAME INDEX", ST7735_CYAN);
    }
    text_at(10, 23, (pwd_format == BIP85_PWD_BASE64) ? "BASE64" : "BASE85",
             (pwd_cursor == 0) ? ST7735_ORANGE : ST7735_WHITE);
    fast_itoa(pwd_len, text);
    (void)strcat(text, " ");                      // Clears a digit left by a longer value
    text_at(10, 48, text, (pwd_cursor == 1) ? ST7735_ORANGE : ST7735_WHITE);
    fast_itoa(pwd_index, text);
    while (strlen(text) < 10) { (void)strcat(text, " "); }
    text_at(10, 73, text, (pwd_cursor == 2) ? ST7735_ORANGE : ST7735_WHITE);
    (void)fmt(text, "ABOUT %u BITS ", (uint32_t)bits);
    text_at(1, 88, text, ST7735_CYAN);

    const char *left = NULL, *right = NULL;
    if (pwd_cursor == 0) {
        if (pwd_format == BIP85_PWD_BASE64) { right = "B85"; }
        else { left = "B64"; }
    } else if (pwd_cursor == 1) {
        uint8_t lo = (pwd_format == BIP85_PWD_BASE64) ? BIP85_PWD64_MIN : BIP85_PWD85_MIN;
        uint8_t hi = (pwd_format == BIP85_PWD_BASE64) ? BIP85_PWD64_MAX : BIP85_PWD85_MAX;
        if (pwd_len > lo) { left = "-"; }
        if (pwd_len < hi) { right = "+"; }
    } else {
        if (pwd_index > 0) { left = "-"; }
        if (pwd_index < 0x7FFFFFFFu) { right = "+"; }
    }
    grid_rows_keys(left, right, "OK");
}

// The password derived: format, length and index, the fingerprint it comes
// from, the password in groups of 4; OK shows its QR
static void bip85_password_show(void) {
    char pwd[BIP85_PWD64_MAX + 1];
    char text[40];
    HDNode root;

    if (!derive_root_screen(menu_derive[cDERIVE_PASSWORD], &root, false)) { return; }
    key_progress_phase("2/2 BIP85 PASSWORD", 4);
    bool ok = bip85_password(root.private_key, root.chain_code, pwd_format, pwd_len, pwd_index, pwd,
                             key_progress_step);
    uint32_t fp = hdnode_fingerprint(&root);
    memzero(&root, sizeof(root));
    if (!ok) { return; }                        // Lengths are kept in range by the screen

    while (1) {
        black_screen();
        draw_title((char *)menu_derive[cDERIVE_PASSWORD], ST7735_LIGHTGREY);
        (void)fmt(text, "%s%u CHARS, IDX %u", (pwd_format == BIP85_PWD_BASE64) ? "BASE64, " : "BASE85, ", (uint32_t)pwd_len, (uint32_t)pwd_index);
        text_at(1, 12, text, ST7735_CYAN);
        draw_derived_from(22, fp);
        draw_grouped(pwd, 36);
        text_lines(1, 92, 15, "A SECRET: QR ONLY TO\nYOUR OWN", ST7735_YELLOW);
        text_at(1, 117, "DEVICES", ST7735_YELLOW);
        grid_confirm("QR");
        int bt;
        do { bt = wait_any_key(); } while (bt != OK_BT && bt != BACK_BT);
        if (bt == BACK_BT) { break; }
        derive_show_qr(pwd);
    }
    memzero(pwd, sizeof(pwd));
    wait_keys_released();
}

// LEFT / RIGHT on the row of the cursor. False when the value cannot move.
static bool password_step(bool right) {
    uint8_t lo = (pwd_format == BIP85_PWD_BASE64) ? BIP85_PWD64_MIN : BIP85_PWD85_MIN;
    uint8_t hi = (pwd_format == BIP85_PWD_BASE64) ? BIP85_PWD64_MAX : BIP85_PWD85_MAX;
    if (pwd_cursor == 0) {
        uint8_t want = right ? BIP85_PWD_BASE85 : BIP85_PWD_BASE64;
        if (pwd_format == want) { return false; }
        pwd_format = want;
        lo = (pwd_format == BIP85_PWD_BASE64) ? BIP85_PWD64_MIN : BIP85_PWD85_MIN;
        hi = (pwd_format == BIP85_PWD_BASE64) ? BIP85_PWD64_MAX : BIP85_PWD85_MAX;
        if (pwd_len < lo) { pwd_len = lo; }
        if (pwd_len > hi) { pwd_len = hi; }
    } else if (pwd_cursor == 1) {
        if (right ? pwd_len >= hi : pwd_len <= lo) { return false; }
        pwd_len = right ? pwd_len + 1 : pwd_len - 1;
    } else {
        if (right ? pwd_index >= 0x7FFFFFFFu : pwd_index == 0) { return false; }
        pwd_index = right ? pwd_index + 1 : pwd_index - 1;
    }
    return true;
}

// BIP85 PASSWORD: format, length and index (UP / DOWN the row, LEFT / RIGHT
// the value, repeating while held on the numbers), OK derives it, BACK
// returns to DERIVE
static void bip85_password_run(void) {
    print_password_config(true);
    while (1) {
        int bt = wait_any_key();
        if (bt == BACK_BT) { return; }
        if (bt == OK_BT) {
            bip85_password_show();
            print_password_config(true);
            continue;
        }
        if (bt == UP_BT || bt == DOWN_BT) {
            pwd_cursor = (uint8_t)((pwd_cursor + ((bt == DOWN_BT) ? 1 : 2)) % 3);
        } else if (bt == LEFT_BT || bt == RIGHT_BT) {
            bool right = (bt == RIGHT_BT);
            if (password_step(right) && pwd_cursor != 0) {
                // Length and index repeat while held, as the account in CONFIG
                uint32_t t = _CP0_GET_COUNT(), wait = KEY_REPEAT_FIRST_MS;
                while ((right ? BT6 : BT2) == 0) {
                    SYS_Tasks();
                    if ((uint32_t)(_CP0_GET_COUNT() - t) < wait * (CPU_CLOCK_FREQUENCY / 2000u)) { continue; }
                    t = _CP0_GET_COUNT();
                    wait = KEY_REPEAT_NEXT_MS;
                    if (!password_step(right)) { break; }
                    print_password_config(false);
                }
            }
        }
        print_password_config(false);
    }
}

// The nsec gives control of the Nostr identity: a yellow warning, once a session
static bool nostr_nsec_warning(void) {
    black_screen();
    draw_title("NOSTR NSEC", ST7735_LIGHTGREY);
    text_lines(1, 18, 12, "THE NSEC IS YOUR NOSTR\nIDENTITY: WHOEVER SEES\nIT CAN POST AS YOU", ST7735_YELLOW);
    text_lines(1, 58, 12, "SHOW IT ONLY TO A\nNOSTR APP YOU TRUST", ST7735_YELLOW);
    grid_confirm("SHOW");
    int bt;
    do { bt = wait_any_key(); } while (bt != OK_BT && bt != BACK_BT);
    return bt == OK_BT;
}

// NOSTR KEYS: m/44'/1237'/account'/0/0 (NIP-06, the account of the wallet
// menu). The npub first; RIGHT shows the nsec after its warning, LEFT goes
// back to the npub, OK shows the QR of the one on screen.
static void nostr_keys_run(void) {
    char text[NOSTR_BECH32_LEN + 1];
    char path[26];
    HDNode node;

    if (!derive_root_screen(menu_derive[cDERIVE_NOSTR], &node, false)) { return; }
    key_progress_phase("2/2 NOSTR KEY", 6);
    uint32_t fp = hdnode_fingerprint(&node);    // A curve multiplication too: inside the phase
    key_progress_step();
    // Every step checked: a key that failed is never shown (audit IND-L2)
    bool derived = hdnode_private_ckd(&node, 0x80000000u | NOSTR_ACCOUNT_PURPOSE);
    key_progress_step();
    derived = derived && hdnode_private_ckd(&node, 0x80000000u | NOSTR_COIN_TYPE);
    key_progress_step();
    derived = derived && hdnode_private_ckd(&node, 0x80000000u | bip84_account_index);
    key_progress_step();
    derived = derived && hdnode_private_ckd(&node, 0);
    key_progress_step();
    derived = derived && hdnode_private_ckd(&node, 0) && hdnode_fill_public_key(&node) == 0;
    key_progress_step();
    if (!derived) {
        memzero(&node, sizeof(node));
        psbt_sd_message((char *)menu_derive[cDERIVE_NOSTR], "DERIVATION FAILED");
        return;
    }

    (void)fmt(path, "m/44'/1237'/%u'/0/0", (uint32_t)bip84_account_index);
    bool nsec = false;
    while (1) {
        bool ok = nostr_bech32(nsec ? "nsec" : "npub", nsec ? node.private_key : node.public_key + 1, text);
        black_screen();
        draw_title(nsec ? "NOSTR NSEC" : "NOSTR NPUB", ST7735_LIGHTGREY);
        text_at(1, 12, path, ST7735_CYAN);
        draw_derived_from(22, fp);
        if (ok) { draw_bip84_wrapped_text(text, 5, 37, PSBT_VIEW_LINE_CHARS - 1, 3); }
        if (nsec) {
            text_lines(1, 72, 10, "PRIVATE KEY: KEEP IT\nSECRET", ST7735_RED);
            grid_labels("BACK", NULL, "QR", "NPUB", NULL, NULL);
        } else {
            text_lines(1, 72, 10, "PUBLIC KEY: SAFE TO\nSHARE", ST7735_CYAN);
            grid_labels("BACK", NULL, "QR", NULL, NULL, "NSEC");
        }
        int bt = wait_any_key();
        if (bt == BACK_BT) { break; }
        if (bt == OK_BT && ok) {
            derive_show_qr(text);
        } else if (bt == RIGHT_BT && !nsec) {
            nsec = warned_nsec || nostr_nsec_warning();     // Once in a session
            warned_nsec = nsec;
        } else if (bt == LEFT_BT && nsec) {
            nsec = false;
        }
    }
    memzero(text, sizeof(text));
    memzero(&node, sizeof(node));
    wait_keys_released();
}

// The DERIVE submenu. True: BIP85 CHILD SEED was chosen (the caller opens
// CHILD_CONFIG); false: BACK, back to the wallet menu.
static bool derive_menu_run(void) {
    static int sel = 0;
    while (1) {
        black_screen();
        print_titled_menu("DERIVE", menu_derive, cDERIVE_n_opt, sel);
        draw_help(help_derive[sel], ST7735_CYAN);
        int bt;
        while (1) {
            bt = wait_any_key();
            if (bt == UP_BT || bt == DOWN_BT) {
                sel = (sel + ((bt == DOWN_BT) ? 1 : cDERIVE_n_opt - 1)) % cDERIVE_n_opt;
                print_titled_menu("DERIVE", menu_derive, cDERIVE_n_opt, sel);
                draw_help(help_derive[sel], ST7735_CYAN);
            } else if (bt == OK_BT || bt == BACK_BT) {
                break;
            }
        }
        if (bt == BACK_BT) {
            wait_keys_released();
            return false;
        }
        if (sel == cDERIVE_CHILD) {
            wait_keys_released();
            return true;
        }
        if (sel == cDERIVE_PASSWORD) { bip85_password_run(); }
        else { nostr_keys_run(); }
    }
}

// ============================================================================
// VERIFY TRANSCRIPT: the user checks the paper copy of a new seed, word by
// word, before it is loaded (and from SEED BACKUP at any time)
// ============================================================================

#define VERIFY_CHOICES  4
#define VERIFY_SPREAD   12          // Wrong choices come from this many words around the right one
#define VERIFY_LIST     0           // BACK, or a wrong word: back to the word list
#define VERIFY_OK       1           // Every word matched
#define VERIFY_SKIPPED  2           // SKIP AND LOAD (only before a load)

// Short tag of the entropy on screen: the transcript of that seed was checked
// (or skipped), so LOAD does not ask again. Wiped with the seed.
static void transcript_tag_now(uint8_t tag[8]) {
    uint8_t hash[32];
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data_array_256b, 16 + size_pointer * 16);
    sha256_final(&ctx, hash);
    (void)memcpy(tag, hash, 8);
    memzero(hash, sizeof(hash));
    memzero(&ctx, sizeof(ctx));
}

// True if LOAD must first ask for the transcript: a seed just created with
// CREATE, not checked or skipped yet
static bool transcript_pending(void) {
    uint8_t tag[8];
    if (main_pointer != cMAIN_create && !xor_from_create) { return false; }   // New seeds only
    transcript_tag_now(tag);
    bool pending = memcmp(tag, transcript_tag, sizeof(tag)) != 0;
    memzero(tag, sizeof(tag));
    return pending;
}

static void transcript_mark_done(void) {
    transcript_tag_now(transcript_tag);
}

static void share_loaded_mark(uint8_t id) {
    share_loaded_id = id;
    if (id != 0) { transcript_tag_now(share_loaded_tag); }
}

// Index (0..2047) of word w of the seed: 11 bits of entropy + checksum
static uint16_t seed_word_index(const BYTE *cbuf, int w) {
    uint16_t v = 0;
    for (int b = w * 11; b < w * 11 + 11; b++) { v = (uint16_t)((v << 1) | ((cbuf[b / 8] >> (7 - (b % 8))) & 1u)); }
    return v;
}

// Not a secret: only spreads the wrong choices and the order on screen
static uint32_t verify_rand(uint32_t *state) {
    *state = *state * 1103515245u + 12345u + (uint32_t)TMR1;
    return *state >> 8;
}

// The choices for one word: the right one and VERIFY_CHOICES - 1 words close
// to it in the alphabetical list (they share its first letters, so a word
// copied wrongly is the one picked), in a random order. Returns where the
// right one is.
static int verify_choices(uint16_t right, uint16_t *choice, uint32_t *rnd) {
    int at = (int)(verify_rand(rnd) % VERIFY_CHOICES);
    for (int i = 0; i < VERIFY_CHOICES; i++) {
        if (i == at) {
            choice[i] = right;
            continue;
        }
        bool fresh;
        do {
            int lo = (right < VERIFY_SPREAD) ? 0 : right - VERIFY_SPREAD;
            int hi = (right > 2047 - VERIFY_SPREAD) ? 2047 : right + VERIFY_SPREAD;
            choice[i] = (uint16_t)(lo + (int)(verify_rand(rnd) % (uint32_t)(hi - lo + 1)));
            fresh = choice[i] != right;     // Also differs from the right one placed later
            for (int j = 0; j < i && fresh; j++) { fresh = choice[j] != choice[i]; }
        } while (!fresh);
    }
    return at;
}

static void draw_verify_word(int word, int words, const uint16_t *choice, int sel, bool skip_row) {
    char text[26];
    (void)fmt(text, "WORD %u OF %u  ", (uint32_t)((uint32_t)word + 1u), (uint32_t)words);
    text_at(1, 13, text, ST7735_CYAN);
    for (int i = 0; i < VERIFY_CHOICES; i++) {
        char row[12];
        const char *w = get_word(choice[i]);
        (void)memset(row, ' ', sizeof(row) - 1);
        row[sizeof(row) - 1] = '\0';
        (void)memcpy(row, w, strlen(w));
        text_at(5, 28 + 11 * i, (sel == i) ? ">" : " ", ST7735_ORANGE);
        text_at(17, 28 + 11 * i, row, (sel == i) ? ST7735_ORANGE : ST7735_WHITE);
    }
    if (skip_row) {
        text_at(5, 82, (sel == VERIFY_CHOICES) ? ">" : " ", ST7735_ORANGE);
        text_at(17, 82, "SKIP AND LOAD", ST7735_RED);
    }
    rectan(GRID_X, 105, GRID_X + 90, 125, BLACK);  // Labels and arrows change with the cursor
    grid_labels("BACK", NULL, (sel == VERIFY_CHOICES) ? "SKIP" : "PICK", NULL, NULL, NULL);
    if (sel > 0) { print_up_arrow(106, 114, ST7735_WHITE); }       // Only where they move the cursor
    if (sel < VERIFY_CHOICES - (skip_row ? 0 : 1)) { print_down_arrow(106, 123, ST7735_WHITE); }
}

// Every word in order, four choices each. before_load: a new seed about to be
// loaded, so a red SKIP AND LOAD row is offered below the words. BACK cancels;
// a wrong word says which one and returns to the list, so the whole paper copy
// is checked again.
static int transcript_verify(bool before_load) {
    int words = 12 + 12 * size_pointer;
    BYTE *cbuf = append_checksum(data_array_256b, 16 + size_pointer * 16);
    uint32_t rnd = _CP0_GET_COUNT();
    uint16_t choice[VERIFY_CHOICES];
    int result = VERIFY_OK;
    int rows = VERIFY_CHOICES + (before_load ? 1 : 0);

    for (int w = 0; w < words && result == VERIFY_OK; w++) {
        uint16_t right = seed_word_index(cbuf, w);
        int at = verify_choices(right, choice, &rnd);
        int sel = 0;
        black_screen();
        draw_title("VERIFY TRANSCRIPT", ST7735_LIGHTGREY);
        draw_verify_word(w, words, choice, sel, before_load);
        while (1) {
            int bt = wait_any_key();
            if ((bt == UP_BT && sel > 0) || (bt == DOWN_BT && sel < rows - 1)) {
                sel += (bt == DOWN_BT) ? 1 : -1;    // No wrap: SKIP is reached only going down
                draw_verify_word(w, words, choice, sel, before_load);
            } else if (bt == BACK_BT) {
                result = VERIFY_LIST;
                break;
            } else if (bt == OK_BT) {
                if (sel == VERIFY_CHOICES) {
                    result = VERIFY_SKIPPED;
                } else if (sel != at) {
                    char text[26];
                    (void)fmt(text, "WORD %u DOES NOT MATCH", (uint32_t)((uint32_t)w + 1u));
                    black_screen();
                    draw_title(text, ST7735_RED);
                    text_lines(5, 25, 10, "CHECK YOUR WHOLE PAPER\nCOPY AGAINST THE LIST\nAND VERIFY IT AGAIN", ST7735_WHITE);
                    grid_labels(NULL, NULL, "LIST", NULL, NULL, NULL);
                    while (wait_any_key() != OK_BT) { }
                    result = VERIFY_LIST;
                }
                break;
            }
        }
    }
    memzero(choice, sizeof(choice));
    rnd = 0;
    if (result == VERIFY_OK) {
        char text[26];
        (void)fmt(text, "ALL %u WORDS MATCH", (uint32_t)words);
        black_screen();
        draw_title("TRANSCRIPT VERIFIED", ST7735_GREEN);
        text_at(5, 25, text, ST7735_WHITE);
        grid_labels(NULL, NULL, before_load ? "LOAD" : "OK", NULL, NULL, NULL);
        while (wait_any_key() != OK_BT) { }
    }
    wait_keys_released();
    return result;
}

// WALLET on the words of a Shamir share, one of the split on screen or one read
// from a slot with its ID: every share is a valid seed with a wallet of its own,
// which is not the one that was split (audit OP-10). False: back to the words.
// Words typed or read by QR do not say that they are a share.
static bool share_wallet_ok(void) {
    char text[26];
    uint8_t id = screen_share_id();
    if (id == 0 && share_loaded_id != 0) {
        uint8_t tag[8];
        transcript_tag_now(tag);
        if (memcmp(tag, share_loaded_tag, sizeof(tag)) == 0) { id = share_loaded_id; }
        memzero(tag, sizeof(tag));
    }
    if (id == 0) { return true; }
    (void)fmt(text, "SHAMIR SHARE, ID %u", (uint32_t)id);
    black_screen();
    draw_title("THIS IS A SHARE", ST7735_YELLOW);
    text_at(5, 20, "NOT YOUR SEED", ST7735_YELLOW);
    text_at(5, 35, text, ST7735_CYAN);
    text_lines(5, 50, 10, "IT OPENS ANOTHER WALLET.\nTO GET YOUR SEED BACK:\nSHAMIR, MERGE SHARES", ST7735_WHITE);
    grid_confirm("NEXT");

    int key;
    while ((key = wait_any_key()) != OK_BT && key != BACK_BT) { }
    wait_keys_released();
    return key == OK_BT;
}

// LOAD on the words screen: a seed just created asks for its transcript
// first (SKIP AND LOAD is offered), then the wallet keys are derived
static void show_seed_load(void) {
    if (!share_wallet_ok()) {
        redraw_show_seed_with_offset();
        return;
    }
    if (transcript_pending()) {
        if (transcript_verify(true) == VERIFY_LIST) {
            redraw_show_seed_with_offset();
            return;
        }
        transcript_mark_done();             // Verified or skipped: LOAD does not ask again
    }
    if (!load_wallet_keys()) {              // Cancelled: back to the words
        redraw_show_seed_with_offset();
        return;
    }
    bip84_address_index[0] = bip84_address_index[1] = 0;
    bip84_extended_key_page = 0;
    black_screen();
    print_bip84_menu();
}

// Total sectors of the card (starting it if needed), 0 if it cannot be read
static uint32_t sd_card_sectors(void) {
    uint32_t sectors = 0;
    for (int retries = 0; retries < 3; retries++) {
        if (!SD_ready) { SD_ready = sd_init(); }
        if (SD_ready) { sectors = sd_get_sector_count(); }
        if (sectors > 0) { break; }
        SD_ready = false;
        delay_ms(100);
    }
    return sectors;
}

// Marker of an initialized card, in the last sector of the first 1 MB:
// "SEEDMATE", format version, and the complement of the sum of those 9 bytes.
// Older firmware never writes there; seeds are written only if it is valid.
void sd_marker_build(uint8_t *b) {
    uint8_t sum = 0;
    memzero(b, 512);
    (void)memcpy(b, "SEEDMATE", 8);
    b[8] = cSD_FORMAT_VERSION;
    for (int i = 0; i < 9; i++) { sum += b[i]; }
    b[9] = (uint8_t)~sum;
}

static bool sd_marker_valid(const uint8_t *b) {
    uint8_t sum = 0;
    for (int i = 0; i < 9; i++) { sum += b[i]; }
    return memcmp(b, "SEEDMATE", 8) == 0 && b[8] == cSD_FORMAT_VERSION && b[9] == (uint8_t)~sum;
}

// SD access for the vault format (vault.c has no SD code of its own)
bool vault_io_read(uint32_t sector, uint8_t buf[512]) {
    return sd_read_block(sector, buf);
}

bool vault_io_write(uint32_t sector, const uint8_t buf[512]) {
    return sd_write_block(sector, buf);
}

bool vault_io_marker_valid(const uint8_t buf[512]) {
    return sd_marker_valid(buf);
}

// 0: the card is initialized, 1: no valid marker, 2: the card cannot be read
static int sd_marker_state(void) {
    bool ok;
    if (!sd_read_block(cSD_MARKER_SECTOR, buffer)) {
        sd_init();
        if (!sd_read_block(cSD_MARKER_SECTOR, buffer)) { return 2; }
    }
    ok = sd_marker_valid(buffer);
    memzero(buffer, sizeof(buffer));
    return ok ? 0 : 1;
}

// Why ERASE SECTOR may not zero a slot of the card in the slot now, or NULL.
// A card without the marker may be a seed card of older firmware, whose slots
// can still be erased, but not one whose sector 0 is a boot sector or a
// partition table (0x55 0xAA at its end): that is a file card, which the erase
// would damage (audit Neon AUD-M2, 2026-12-17)
static const char *sd_erase_refusal(void) {
    int marker = sd_marker_state();
    if (marker == 0) { return NULL; }
    if (marker == 2 || !sd_read_block(0, buffer)) { return "READ ERROR"; }
    bool file_card = buffer[510] == 0x55u && buffer[511] == 0xAAu;
    memzero(buffer, sizeof(buffer));
    return file_card ? "NOT A SEED CARD" : NULL;
}

// New vault_id and first write_counter for INITIALIZE CARD: SHA256 of the key
// press jitter pool (the same one the Shamir coefficients use), both timers
// and the text "VAULT". Both are written in clear on the card, so the pool is
// cleared afterwards, as expand_sss_coefficients() does: no later Shamir split
// reuses what it hashed.
static void vault_new_id(uint8_t id[VAULT_ID_LEN], uint64_t *counter) {
    SHA256_CTX ctx;
    uint8_t hash[32];
    uint32_t t[2] = {TMR1, _CP0_GET_COUNT()};

    sha256_init(&ctx);
    sha256_update(&ctx, sss_entropy_pool, 32);
    sha256_update(&ctx, (const BYTE *)t, sizeof(t));
    sha256_update(&ctx, (const BYTE *)"VAULT", 5);
    sha256_final(&ctx, hash);
    (void)memcpy(id, hash, VAULT_ID_LEN);
    *counter = 0;
    for (int i = 0; i < 8; i++) { *counter = (*counter << 8) | hash[VAULT_ID_LEN + i]; }
    *counter >>= 1;                                     // Top bit clear: never wraps
    memzero(hash, sizeof(hash));
    memzero(&ctx, sizeof(ctx));
    memzero(sss_entropy_pool, sizeof(sss_entropy_pool));
}

// INITIALIZE CARD: zeroes the first 1 MB (sectors 0..2046: seed slots, vault and
// any file system), writes and checks the empty vault header (new vault_id)
// and then the marker, showing each step.
// Returns false and the sector that failed if the card refuses a write.
static bool sd_initialize_card(uint32_t *bad_sector) {
    char label[24];
    const uint32_t total = cSD_MARKER_SECTOR + 1;

    memzero(buffer, sizeof(buffer));
    for (uint32_t sector = 0; sector < cSD_MARKER_SECTOR; sector++) {
        SYS_Tasks();                                    // Keep the MCU tasks running
        if ((sector % 64) == 0) {
            psbt_count_label("SECTOR ", sector, total, label);
            psbt_progress_step(label, NULL, "ERASING THE FIRST 1 MB", sector, total);
        }
        if (!sd_write_block(sector, buffer)) {
            *bad_sector = sector;
            return false;
        }
    }
    psbt_count_label("SECTOR ", VAULT_HEADER_SECTOR, total, label);
    psbt_progress_step(label, NULL, "WRITING THE VAULT HEADER", cSD_MARKER_SECTOR, total);
    uint8_t vault_id[VAULT_ID_LEN];
    uint64_t first_counter;
    vault_new_id(vault_id, &first_counter);
    bool ok = vault_header_create(buffer, vault_id, first_counter) == VAULT_OK;    // Its copy, then the header
    memzero(buffer, sizeof(buffer));
    if (!ok) {
        *bad_sector = VAULT_HEADER_SECTOR;
        return false;
    }
    psbt_count_label("SECTOR ", cSD_MARKER_SECTOR, total, label);
    psbt_progress_step(label, NULL, "WRITING THE MARKER", cSD_MARKER_SECTOR, total);
    sd_marker_build(buffer);
    if (!sd_write_block(cSD_MARKER_SECTOR, buffer)) {
        *bad_sector = cSD_MARKER_SECTOR;
        return false;
    }
    psbt_progress_step(label, NULL, "VERIFYING THE MARKER", cSD_MARKER_SECTOR, total);
    memzero(buffer, sizeof(buffer));
    if (!sd_read_block(cSD_MARKER_SECTOR, buffer) || !sd_marker_valid(buffer)) {
        *bad_sector = cSD_MARKER_SECTOR;
        memzero(buffer, sizeof(buffer));
        return false;
    }
    memzero(buffer, sizeof(buffer));
    return true;
}

// True if the sector in buffer holds a valid seed slot (checksum as written
// by sd_write_seed())
static bool sd_slot_in_use(void) {
    if (sd_sector_is_kef(buffer)) { return true; }
    uint8_t sum = 1;
    for (int i = 0; i < 32; i++) { sum += buffer[i]; }
    return sum == buffer[cSD_CHECKSUM_ADDR];
}

// Stricter, for counting over any sector: also a known size and every other
// byte zero, as this firmware and the first one write a seed. A sector of
// files passes the one byte checksum alone once in 256.
bool sd_sector_is_seed(void) {
    if (sd_sector_is_kef(buffer)) { return true; }
    if (!sd_slot_in_use() || buffer[cSD_SIZE_ADDR] >= cSIZE_n_opt) { return false; }
    for (int i = 16 + 16 * buffer[cSD_SIZE_ADDR]; i < 512; i++) {
        if (i == cSD_ID_ADDR && sd_slot_share_id(buffer) != 0) { continue; }   // A share with its ID
        if (i != cSD_CHECKSUM_ADDR && i != cSD_SIZE_ADDR && i != cSD_XOR_ADDR && buffer[i] != 0) { return false; }
    }
    return true;
}

// Seeds in the first 1 MB (sectors 0..2046, where every seed slot lives),
// counted with the progress on screen under 'title', so INITIALIZE CARD and
// WIPE ALL CARD can say what they erase (a card of the first Seedmate is not
// erased by surprise). -1 if the card cannot be read.
static int sd_count_seeds(const char *title) {
    char label[24];
    const uint32_t total = cSD_MARKER_SECTOR;
    int count = 0;

    psbt_progress_begin(title);
    for (uint32_t sector = 0; sector < total; sector++) {
        if ((sector % 64) == 0) {
            psbt_count_label("SECTOR ", sector, total, label);
            psbt_progress_step(label, NULL, "LOOKING FOR SEEDS", sector, total);
        }
        if (!sd_read_block(sector, buffer) && !(sd_init() && sd_read_block(sector, buffer))) {
            memzero(buffer, sizeof(buffer));
            return -1;
        }
        if (sd_sector_is_seed()) { count++; }
    }
    psbt_progress_step(NULL, NULL, "DONE", total, total);
    memzero(buffer, sizeof(buffer));
    return count;
}

// Records in use in the vault of the card, for the same two warnings (audit
// OP-13): its map is read without any key. 0: no vault, or an empty one; -1: a
// vault whose map cannot be read, so what it holds is not known
static int vault_records_found(void) {
    int n = 0;
    vault_status_t r = vault_open(buffer, NULL);            // Leaves the header in buffer
    if (r == VAULT_OK) { n = (int)vault_bitmap_count(&buffer[VAULT_HDR_BITMAP]); }
    else if (memcmp(buffer, "SMVAULT", 7) == 0) { n = -1; } // Its copy, damaged too
    vault_close();
    memzero(buffer, sizeof(buffer));
    return n;
}

// Screen of an operation on the whole card that BACK stops (WIPE ALL CARD and
// FORMAT FILES CARD): its title, what it does, the empty bar and STOP
static void card_work_screen(int entry, const char *what) {
    black_screen();
    draw_title((char *)menu_erase[entry], ST7735_RED);
    text_at(5, 25, what, ST7735_CYAN);
    rectan(9, 92, 151, 97, WHITE);
    grid_labels("STOP", NULL, NULL, NULL, NULL, NULL);
}

static bool format_step(uint32_t done, uint32_t total) {
    char line[28];
    SYS_Tasks();
    led_busy();                             // Also keeps AUTO UNLOAD away
    (void)fmt(line, "SECTOR %u OF %u", done, total);
    progress_line(40, line);
    rectan(10, 93, 10 + 140u * done / total, 96, ST7735_GREEN);
    return BT1 != 0;                        // STOP
}

// The sectors of the card in the slot if FORMAT FILES CARD may erase it, or 0
// with the reason on screen: a card with the marker, a seed (one of the first
// Seedmate has no marker) or a vault goes through WIPE ALL CARD first
static uint32_t format_card_check(void) {
    uint32_t sectors = sd_card_sectors();
    int marker = (sectors == 0) ? 2 : sd_marker_state();
    int seeds = (marker == 1) ? sd_count_seeds(menu_erase[cERASE_FORMAT]) : 0;
    if (marker == 2 || seeds < 0) {
        psbt_sd_message("SD READ ERROR", "CHECK THE SD CARD");
    } else if (marker == 0 || seeds > 0 || vault_records_found() != 0) {
        psbt_sd_message((marker == 0) ? "THIS IS A SEED CARD" : (seeds > 0) ? "THIS CARD HAS SEEDS" :
                        "THIS CARD HAS A VAULT", "USE WIPE ALL CARD FIRST");
    } else if (sectors < SD_FORMAT_MIN_SECTORS) {
        psbt_sd_message("CARD TOO SMALL", "IT NEEDS 512 MB");
    } else {
        return sectors;
    }
    return 0;
}

// FORMAT FILES CARD: FAT32, so a card over 32 GB, which comes in exFAT, works
// with the device without a computer (sd_files_format())
static void format_files_card(void) {
    uint32_t sectors = format_card_check();
    if (sectors == 0) { return; }
    print_sd_format_warning(sectors / 2048u);
    int bt;
    do { bt = psbt_wait_key(); } while (bt != OK_BT && bt != BACK_BT);
    if (bt == BACK_BT) { return; }
    // The card may have been changed while the question was on screen
    uint32_t now = format_card_check();
    if (now == 0) { return; }
    if (now != sectors) {
        psbt_sd_message("CARD CHANGED", "NOTHING WAS WRITTEN");
        return;
    }
    card_work_screen(cERASE_FORMAT, "FORMATTING");
    sd_format_t r = sd_files_format(sectors, _CP0_GET_COUNT(), buffer, format_step);
    if (r != SD_FORMAT_OK) {
        psbt_sd_message((r == SD_FORMAT_STOPPED) ? "FORMAT STOPPED" :
                        battery_refused_write() ? "BATTERY TOO LOW" : "FORMAT FAILED", "NOT USABLE: FORMAT AGAIN");
        return;
    }
    black_screen();
    draw_title("CARD FORMATTED", ST7735_GREEN);
    text_lines(5, 25, 10, "READY FOR FILES (FAT32)\nPSBTS, DESCRIPTORS AND\nFIRMWARE UPDATES", ST7735_WHITE);
    grid_OK_only();
    while (psbt_wait_key() != OK_BT) { }
}

// CLONE SEED CARD (sd_clone.c does the copying): the progress of each step
void sd_clone_progress(const char *step, uint32_t done, uint32_t total) {
    if (done == 0) { psbt_progress_begin(menu_erase[cERASE_CLONE]); }
    if ((done % 16u) == 0 || done >= total) { psbt_progress_step(NULL, NULL, step, done, total); }
    else { led_busy(); }
}

// The card in the slot, started again: it may have just been put in
static uint32_t clone_card_sectors(void) {
    SD_ready = false;
    return sd_card_sectors();
}

// Asks for the original or the copy, with what was wrong with the last card.
// Once the copy has begun BACK asks first: a copy left half done is no use.
// False: the user stops
static bool clone_ask_card(bool copy, bool started, uint32_t pass, uint32_t passes, const char *why) {
    char line[28];
    while (1) {
        black_screen();
        draw_title((char *)menu_erase[cERASE_CLONE], ST7735_LIGHTGREY);
        (void)fmt(line, "PASS %u OF %u", pass, passes);
        text_at(5, 16, line, ST7735_CYAN);
        text_lines(5, 32, 10, !copy ? "PUT IN THE ORIGINAL CARD" : started ? "PUT IN THE COPY" :
                   "TAKE THE CARD OUT AND\nPUT IN THE NEW ONE", ST7735_WHITE);
        if (why != NULL) { text_at(5, 62, why, ST7735_RED); }
        grid_labels(started ? "STOP" : "BACK", NULL, "NEXT", NULL, NULL, NULL);
        int bt;
        do { bt = psbt_wait_key(); } while (bt != OK_BT && bt != BACK_BT);
        if (bt == OK_BT) { return true; }
        if (!started) { return false; }
        black_screen();
        draw_title("STOP THE COPY?", ST7735_RED);
        text_lines(5, 25, 10, "THE COPY IS NOT FINISHED\nAND CANNOT GO ON LATER", ST7735_WHITE);
        grid_labels("BACK", NULL, "STOP", NULL, NULL, NULL);
        do { bt = psbt_wait_key(); } while (bt != OK_BT && bt != BACK_BT);
        if (bt == OK_BT) { return false; }
    }
}

// Why the card in the slot cannot become the copy, or NULL with its sectors. An
// initialized card is taken when it is empty; the original never is
static const char *clone_target_refusal(uint32_t *sectors) {
    *sectors = clone_card_sectors();
    if (*sectors == 0) { return "SD READ ERROR"; }
    if (*sectors <= cSD_MARKER_SECTOR) { return "CARD TOO SMALL"; }
    int seeds = sd_count_seeds(menu_erase[cERASE_CLONE]);
    if (seeds < 0) { return "SD READ ERROR"; }
    if (seeds > 0) { return "THIS CARD HAS SEEDS"; }
    return (vault_records_found() != 0) ? "THIS CARD HAS A VAULT" : NULL;
}

// The new card, checked, confirmed in red and checked again, then marked as an
// unfinished copy. NULL: done; otherwise why not ("" when the user said no)
static const char *clone_take_target(const sd_clone_t *c) {
    uint32_t sectors, now;
    const char *why = clone_target_refusal(&sectors);
    if (why != NULL) { return why; }
    print_clone_target_warning(sectors / 2048u);
    int bt;
    do { bt = psbt_wait_key(); } while (bt != OK_BT && bt != BACK_BT);
    if (bt == BACK_BT) { return ""; }
    why = clone_target_refusal(&now);               // It may have been changed meanwhile
    if (why != NULL) { return why; }
    if (now != sectors) { return "CARD CHANGED"; }
    if (sd_clone_mark(c) == SD_CLONE_OK) { return NULL; }
    return battery_refused_write() ? "BATTERY TOO LOW" : "SD WRITE ERROR";
}

typedef enum { CLONE_DONE, CLONE_REFUSED, CLONE_CANCELLED, CLONE_STOPPED, CLONE_FAILED } clone_end_t;

// The passes: the original, the copy, the original... Every failure of a card is
// named and the card asked for again, so a bad contact does not lose the copy
static clone_end_t clone_passes(sd_clone_t *c) {
    const uint32_t passes = c->with_vault ? c->passes_all : c->passes_seeds;
    bool started = false;
    for (uint32_t pass = 1; ; pass++) {
        const char *why = NULL;
        sd_clone_result_t r = SD_CLONE_READ;
        while (r != SD_CLONE_OK) {                  // The original (the first time it is still in the slot)
            if ((pass > 1 || why != NULL) && !clone_ask_card(false, started, pass, passes, why)) {
                return started ? CLONE_STOPPED : CLONE_CANCELLED;
            }
            r = (clone_card_sectors() != 0) ? sd_clone_load(c) : SD_CLONE_READ;
            why = (r == SD_CLONE_OTHER) ? "NOT THE ORIGINAL CARD" : "SD READ ERROR";
        }
        why = NULL;
        r = SD_CLONE_READ;
        while (r != SD_CLONE_OK) {                  // The copy
            if (!clone_ask_card(true, started, pass, passes, why)) { return started ? CLONE_STOPPED : CLONE_CANCELLED; }
            r = SD_CLONE_READ;
            if (!started) {
                why = clone_take_target(c);
                if (why != NULL) {
                    if (why[0] == '\0') { why = NULL; }
                    continue;
                }
                started = true;
            } else if (clone_card_sectors() == 0) {
                why = "SD READ ERROR";
                continue;
            } else if (!sd_clone_is_copy(c)) {
                why = "NOT THE COPY";
                continue;
            } else { /* The copy: goes on */ }
            r = sd_clone_write(c);
            if (r == SD_CLONE_OK && c->from == SD_CLONE_END) {
                r = sd_clone_finish(c);
                if (r == SD_CLONE_OK) { return CLONE_DONE; }
                if (r == SD_CLONE_OTHER) { return CLONE_FAILED; }
            }
            why = battery_refused_write() ? "BATTERY TOO LOW" : "SD WRITE ERROR";
        }
    }
}

// Scan of the original and what to copy, then the passes
static clone_end_t clone_run(sd_clone_t *c, uint32_t size) {
    if (clone_card_sectors() == 0 || sd_clone_scan(c, size) != SD_CLONE_OK) {
        psbt_sd_message("SD READ ERROR", "CHECK THE SD CARD");
        return CLONE_REFUSED;
    }
    if (c->unfinished) {
        psbt_sd_message("UNFINISHED COPY", "CLONE THE ORIGINAL CARD");
        return CLONE_REFUSED;
    }
    if (c->seeds == 0 && c->records == 0) {
        psbt_sd_message("NOTHING TO COPY", c->map_damaged ? "VAULT MAP DAMAGED" : "NO SEEDS OR VAULT ENTRIES");
        return CLONE_REFUSED;
    }
    if (c->plain > 0 && !sdwrite_enabled) {         // The copy is a write of unencrypted seeds (SR-BAK-004)
        print_blocked("UNENCRYPTED SD SAVE OFF", "SETTINGS TURNS IT ON;", "THIS CARD HAS SUCH SEEDS");
        psbt_wait_key();
        return CLONE_REFUSED;
    }
    const bool choice = c->seeds > 0 && c->records > 0;
    print_clone_found(c->seeds, c->records, c->damaged, c->map_damaged, choice);
    int bt;
    do {
        draw_clone_choice(choice, c->with_vault, 2u * (c->with_vault ? c->passes_all : c->passes_seeds) - 1u);
        bt = psbt_wait_key();
        if (bt == BACK_BT) { return CLONE_REFUSED; }
        if (choice && bt != OK_BT) { c->with_vault = !c->with_vault; }
    } while (bt != OK_BT);
    uint64_t counter;
    vault_new_id(c->id, &counter);
    c->counter[0] = (uint32_t)(counter >> 32);
    c->counter[1] = (uint32_t)counter;
    return clone_passes(c);
}

// CLONE SEED CARD: a second card with the same seeds and vault. The sectors of
// each pass are in the part buffer of the QR decoder, wiped at the end (and by
// session_wipe() when AUTO UNLOAD leaves from one of the waits)
static void clone_seed_card(void) {
    uint32_t size;
    char line[28];
    sd_clone_t *c = (sd_clone_t *)(void *)fountain_large_buffer(&size);
    clone_end_t end = clone_run(c, size);
    uint32_t seeds = c->seeds, records = c->with_vault ? c->records : 0u;
    memzero(c, size);
    memzero(buffer, sizeof(buffer));
    if (end == CLONE_CANCELLED) { psbt_sd_message("CLONE CANCELLED", "NO SEEDS WERE WRITTEN"); }
    if (end == CLONE_STOPPED || end == CLONE_FAILED) {
        black_screen();
        draw_title((end == CLONE_STOPPED) ? "COPY NOT FINISHED" : "THE COPY IS WRONG", ST7735_RED);
        text_lines(5, 25, 10, "DO NOT USE THAT CARD:\nINITIALIZE OR WIPE IT", ST7735_WHITE);
        text_at(5, 55, "IT MAY HOLD SEEDS", ST7735_YELLOW);
        grid_OK_back();
        psbt_wait_key();
    }
    if (end != CLONE_DONE) { return; }
    black_screen();
    draw_title("CARD CLONED", ST7735_GREEN);
    (void)fmt(line, "SEEDS: %u", seeds);
    text_at(5, 20, line, ST7735_WHITE);
    (void)fmt(line, "VAULT RECORDS: %u", records);
    text_at(5, 30, line, ST7735_WHITE);
    text_at(5, 45, "COPY READ AND COMPARED", ST7735_GREEN);
    grid_OK_only();
    while (psbt_wait_key() != OK_BT) { }
}

// The share ID of the seed on screen: the words of a Shamir split are share
// selected_share_id; anything else is not a share (0)
static uint8_t screen_share_id(void) {
    return (main_pointer == cMAIN_SSS && sss_pointer == cSPLIT) ? selected_share_id : 0;
}

// Writes the seed on screen to a sector and shows the result beside its slot (list row).
// The entropy is XORed with a timer byte: obfuscation, not encryption.
static void sd_write_seed(uint32_t sector, int row) {
    uint8_t id = screen_share_id();
    sd_seed_encode(buffer, data_array_256b, size_pointer, (uint8_t)TMR1);
    buffer[cSD_ID_ADDR] = sd_share_id_code(id);
    // Read back and decoded again, as the KEF slot is (audit IND-M13): the
    // success is the entropy found on the card, not only an accepted write
    bool ok = sd_write_block(sector, buffer);
    memzero(buffer, sizeof(buffer));
    if (ok) {
        BYTE back[32];
        int n = 16 + 16 * size_pointer;
        ok = sd_read_block(sector, buffer) && sd_seed_decode(buffer, back) == size_pointer &&
             memcmp(back, data_array_256b, (size_t)n) == 0 && sd_slot_share_id(buffer) == id;
        memzero(back, sizeof(back));
    }
    if (ok) {
        slot_row_text(row, "WRITE SUCCESS", ST7735_GREEN);
    } else {
        slot_row_text(row, sd_row_error("WRITE ERROR"), ST7735_RED);
    }
    memzero(buffer, sizeof(buffer));
}

// Writes the encrypted seed text (kef_text()) to a slot, reads it back and
// compares, and shows the result beside its slot (list row)
static void sd_write_kef(uint32_t sector, int row) {
    const char *text = kef_text();
    size_t len = strlen(text);
    bool ok = len > 0 && len <= SD_KEF_TEXT_MAX;

    memzero(buffer, sizeof(buffer));
    (void)memcpy(buffer, SD_KEF_MAGIC, SD_KEF_MAGIC_LEN);
    buffer[12] = SD_KEF_VERSION;
    buffer[13] = (uint8_t)(len >> 8);
    buffer[14] = (uint8_t)len;
    buffer[SD_KEF_ID_AT] = sd_share_id_code(screen_share_id());
    if (ok) { (void)memcpy(&buffer[SD_KEF_TEXT_AT], text, len); }
    ok = ok && sd_write_block(sector, buffer);
    ok = ok && sd_read_block(sector, buffer) && sd_sector_is_kef(buffer) &&
         memcmp(&buffer[SD_KEF_TEXT_AT], text, len) == 0 && sd_slot_share_id(buffer) == screen_share_id();
    slot_row_text(row, ok ? "WRITE SUCCESS" : sd_row_error("WRITE ERROR"), ok ? ST7735_GREEN : ST7735_RED);
    memzero(buffer, sizeof(buffer));
}

// Applies the selected obfuscation to the loaded entropy (same for every input)
static void apply_obfuscation(void) {
    int n = 16 + size_pointer * 16;
    if (obfuscation_pointer == cOBFUS_NOT) {
        not_operator(data_array_256b, n);
    } else if (obfuscation_pointer == cOBFUS_BYTE_SWAP) {
        byte_swap_pairs(data_array_256b, n);
    } else if (obfuscation_pointer == cOBFUS_SHIFT) {
        for (int i = 0; i < obfus_amount; i++) {
            if (obfus_dir_op == 0) { shift_left(data_array_256b, n); }
            else { shift_right(data_array_256b, n); }
        }
    } else if (obfuscation_pointer == cOBFUS_ADD) {
        addsub_11bit_groups(n, obfus_amount, obfus_dir_op);
    } else if (obfuscation_pointer == cOBFUS_1WORD_XOR) {
        apply_1word_xor(obfus_xor_word_idx, size_pointer);
    }
}

// "READY TO SCAN" with the BACK / SCAN grid, and which input is expected
// when the function needs several (XOR seeds, Shamir shares)
static void show_qr_ready(int sss_k) {
    char line[24];

    draw_title("READY TO SCAN", ST7735_CYAN);
    line[0] = '\0';
    if (main_pointer == cMAIN_XOR) {
        (void)fmt(line, "SEED %u OF %u", (uint32_t)(xor_merge_words_available + 1), (uint32_t)((uint32_t)xor_pointer + 2));
    } else if (main_pointer == cMAIN_SSS && sss_pointer == cMERGE) {
        (void)fmt(line, "SHARE ID %u (%u OF %u)", (uint32_t)selected_share_id, (uint32_t)(shares_loaded + 1), (uint32_t)sss_k);
    }
    if (line[0] != '\0') { text_at(10, 22, line, ST7735_CYAN); }
    grid_scan_back();
}

// Puts the selected share of the split on screen (the words come from
// data_array_256b) and notes whether the last one was reached
static void split_select_share(uint8_t **shares) {
    (void)memcpy(data_array_256b, shares[selected_share_id - 1u], 32);
    if (split_state != SPLIT_ALL_SHOWN) { split_state = (selected_share_id >= split_n) ? SPLIT_ALL_SHOWN : SPLIT_OPEN; }
}

// Every place that holds the seed or something derived from it. The shares
// are locals of main(). transition_to_main() wipes the keys and the passphrase.
static void session_wipe(uint8_t **shares, uint8_t **shares_input, uint8_t *sss_result, size_t len) {
    memzero(data_array_256b, sizeof(data_array_256b));
    memzero(triple_backup_256b, sizeof(triple_backup_256b));
    memzero(xor_merge_word1, sizeof(xor_merge_word1));
    memzero(xor_merge_word2, sizeof(xor_merge_word2));
    memzero(xor_merge_word3, sizeof(xor_merge_word3));
    for (int i = 0; i < 5; i++) { memzero(coefficient_buffers[i], BYTES_PER_COEFF); }
    memzero(psbt_source_name, sizeof(psbt_source_name));    // The last file opened: it can name the payment
    for (int i = 0; i < cN_MAX; i++) { memzero(shares[i], len); }
    split_state = SPLIT_NONE;
    multi_input_wipe(shares_input, sss_result, len);
    memzero(derive_child, sizeof(derive_child));
    memzero(card_sequence, sizeof(card_sequence));
    memzero(current_beams, sizeof(current_beams));      // Also cleared after each use (audit A1)
    memzero(next_beams, sizeof(next_beams));
    memzero(dice_string_buf, sizeof(dice_string_buf));
    (void)append_checksum(data_array_256b, 32);     // Its static copy, now zeros
    memzero(buffer, sizeof(buffer));
    memzero(scan_rx_ring, sizeof(scan_rx_ring));    // The last QR read
    sd_files_unmount();                             // The last sector read through FatFs
    memzero(eff_index, sizeof(eff_index));
    memzero(eff_digit, sizeof(eff_digit));
    memzero(eff_dice, sizeof(eff_dice));
    memzero(dice_two_bits, sizeof(dice_two_bits));
    memzero(&stopwatch_ctx, sizeof(stopwatch_ctx));
    memzero(card_history_start_bits, sizeof(card_history_start_bits));  // Which bits each card gave (IND-M11)
    memzero(card_history_bit_len, sizeof(card_history_bit_len));
    uint32_t cap;
    uint8_t *scratch = fountain_large_buffer(&cap);  // The whole block, mixed frames too (IND-M11)
    memzero(scratch, cap);
}

// Stack measurement: the free stack holds STACK_FILL, painted at power-on
// and again by every stack_wipe(); the deepest word that lost it is the
// peak. A frame that never writes its lowest bytes (an unused buffer) can
// hide a few of them. The peak since power-on is kept in stack_peak.
extern char _splim[], _stack[];
#define STACK_FILL 0x5EED57ACu
static uint32_t stack_peak;

static volatile uint32_t *stack_floor(void) {
    return (volatile uint32_t *)(((uintptr_t)_splim + 3u) & ~3u);
}

// Bytes used at the deepest point since the last paint, kept in stack_peak
uint32_t stack_peak_bytes(void) {
    volatile uint32_t *p = stack_floor();
    while (p < (volatile uint32_t *)_stack && *p == STACK_FILL) { p++; }
    uint32_t used = (uint32_t)((uintptr_t)_stack - (uintptr_t)p);
    if (used > stack_peak) { stack_peak = used; }
    return stack_peak;
}

// Stack guard (audit R2): the lowest stack word is painted at power-on and by
// every stack_wipe(), and nothing but a stack that grew past its limit writes
// it. Checked in app_tasks() (every wait for a key) and led_busy() (every
// progress step), so not at the moment of the overflow but at the next of
// these: below the limit is .bss (there is no heap since 2026-12-12). RAM can no longer
// be trusted, so the device stops and says so.
//
// The three stops, this one, tc_fault_handler() and cpu_error_stop(), first wipe the
// secrets, since AUTO UNLOAD does not run there (audit of 2026-12-22, SR-RES-002,
// SR-REL-002, SR-REL-004): the whole
// RAM from its start to the top of the stack, the frame of the caller too (which never
// returns and must keep nothing in it), so no pointer or flag that may be wrong is
// trusted. The screen needs no variable. The last 24 bytes hold the flags shared with
// the bootloader and no secret.
#ifndef RAM_START                           // The simulator has its own
#define RAM_START 0x80000000u
#endif
static inline __attribute__((always_inline)) void ram_wipe(void) {
    (void)__builtin_disable_interrupts();   // The one of the scanner writes in RAM
    for (volatile uint32_t *p = (volatile uint32_t *)RAM_START; p < (volatile uint32_t *)_stack; p++) { *p = 0; }
}

static __attribute__((noinline, noreturn)) void stopped_screen(const char *title, const char *cause) {
    black_screen();
    draw_title((char *)title, ST7735_RED);
    text_at(5, 30, cause, ST7735_RED);
    text_at(5, 45, "TURN THE DEVICE OFF", ST7735_WHITE);
    text_at(5, 60, "SECRETS WIPED", ST7735_GREEN);
    while (1) { SYS_Tasks(); }
}

static __attribute__((noinline, noreturn)) void stack_stop(void) {
    ram_wipe();
    stopped_screen("STACK OVERFLOW", "MEMORY MAY BE DAMAGED");
}

// trezor-crypto calls this when a check that cannot fail does (consteq loop
// completion in the AES-GCM tag check): a fault injection or broken hardware.
// Nothing is trusted any more, so the device wipes the RAM, stops and says so.
__attribute__((noinline)) void tc_fault_handler(const char *msg) {
    (void)msg;
    ram_wipe();
    stopped_screen("FAULT DETECTED", "A CRYPTO CHECK FAILED");
}

// An exception of the processor that is not an unreadable settings page (flash the
// ECC cannot correct, a wrong pointer, a division by zero, a glitch), called by
// _general_exception_handler() of settings.c. The line is for a report to support:
// the cause (ExcCode, 7: a data bus error) and where in the program it was.
__attribute__((noinline)) void cpu_error_stop(void) {
    char text[26];
    ram_wipe();
    (void)fmt(text, "CPU ERROR %u AT ", ((uint32_t)_CP0_GET_CAUSE() >> 2) & 0x1Fu);
    u32_to_hex8((uint32_t)_CP0_GET_EPC(), &text[strlen(text)]);
    stopped_screen("DEVICE ERROR", text);
}

static __attribute__((noinline)) void stack_check(void) {
    if (*stack_floor() != STACK_FILL) { stack_stop(); }
}

uint32_t stack_size_bytes(void) {
    return (uint32_t)((uintptr_t)_stack - (uintptr_t)stack_floor());
}

// Fills the stack below the caller with STACK_FILL: it also wipes what the
// frames of a flow that was left never wiped themselves
static __attribute__((noinline)) void stack_paint(void) {
    volatile uint32_t *p = stack_floor();
    volatile uint32_t *end = (volatile uint32_t *)__builtin_frame_address(0) - 8;
    while (p < end) { *p++ = STACK_FILL; }
}

static __attribute__((noinline)) void stack_wipe(void) {
    (void)stack_peak_bytes();               // Before the paint resets it
    stack_paint();
}

// AUTO UNLOAD fired: the flow that was on screen is gone (longjmp). Wipes it
// all, resets what the flows leave set while they run, and says what happened.
static void idle_recover(uint8_t **shares, uint8_t **shares_input, uint8_t *sss_result, size_t len) {
    idle_hold = false;
    estado = MAIN;                          // The timer stops
    stack_wipe();
    session_wipe(shares, shares_input, sss_result, len);
    sign_menu_descriptor = false;
    psbt_inspect_only = false;
    editor_title_fixed = false;
    editor_title_first = false;
    reader_insert = false;
    reader_passphrase = false;
    derive_from_wallet = false;
    xor_from_create = false;
    qr_view_text = false;
    qr_from_eff = false;
    qr_from_kef = false;
    kef_sd_mode = false;
    editor_review_title = NULL;
    capturing_xor_word = false;
    bip84_qr_return_to_menu = false;
    bip84_qr_return_to_info = false;
    vault_pick = false;                     // A vault pick list left by the jump (audit A6)
    vault_close();
    main_pointer = cMAIN_LOAD;              // Back to the main menu, not to OPSEC
    secrets_wipe();                         // The keys too, before the screen says so (audit IND-H1)
}

// What AUTO UNLOAD did, shown only once everything is wiped: option, the time
// that ran out, and split, the split that was open (split_now() before the wipe)
static void idle_notice(uint8_t option, uint8_t split) {
    black_screen();
    draw_title("AUTO UNLOAD", ST7735_LIGHTGREY);
    text_at(5, 30, "NO KEY PRESSED FOR", ST7735_WHITE);
    text_at(5, 40, (char*)menu_idle[option], ST7735_WHITE);
    text_at(5, 58, "SEED AND KEYS WIPED", ST7735_GREEN);
    if (split != SPLIT_NONE) {              // The shares of two splits do not mix (audit OP-02)
        text_lines(5, 76, 10, (split == SPLIT_OPEN) ? "SPLIT NOT FINISHED\nDISCARD THE SHARES COPIED" :
                                                      "DID YOU COPY EVERY SHARE?\nIF NOT, DISCARD THEM ALL", ST7735_YELLOW);
    }
    grid_OK_only();
    while (wait_any_key() != OK_BT) { }
    while (BT_OK == 0) { SYS_Tasks(); }         // Do not let OK reach the main menu
}

// ============================================================================
// Encrypted seed QR (KEF, compatible with Krux; see kef.h and docs/kef.md)
// ============================================================================

#define KEF_SECRET_MAX      200         // Characters of the key, as Krux
#define KEF_ID_TEXT_MAX     20

// The key of the QR, in the editor. False if it was cancelled.
static bool kef_ask_key(char *key) {
    while (1) {
        char title[25] = "KEY:";
        editor_review_title = "CHECK THE KEY";
        bool saved = full_text_editor(title, sizeof(title), key, KEF_SECRET_MAX + 1, PASSPHRASE_MODE);
        editor_review_title = NULL;
        if (!saved) { return false; }
        if (key[0] != '\0') { return true; }
        black_screen();
        draw_title(KEF_TITLE, ST7735_LIGHTGREY);
        text_at(5, 40, "A KEY IS NEEDED", ST7735_RED);
        grid_OK_only();
        while (wait_any_key() != OK_BT) { }
    }
}

// PBKDF2 with its progress screen; BACK cancels
static bool kef_derive_screen(const char *key, const uint8_t *id, uint32_t id_len, uint32_t iterations, uint8_t *out) {
    char text[24];

    black_screen();
    draw_title(KEF_TITLE, ST7735_LIGHTGREY);
    fast_itoa(iterations, text);
    (void)strcat(text, " ITERATIONS");
    text_at(5, 30, text, ST7735_CYAN);
    grid_back_only();
    key_progress_phase("DERIVING THE KEY", 0);
    bool ok = kef_derive_key((const uint8_t *)key, (uint32_t)strlen(key), id, id_len, iterations, out,
                             pbkdf2_progress_cancellable);
    led_done();
    wait_keys_released();
    return ok;
}

// Unique per seal, not secret: the key press pool, two timers and a counter
static void kef_new_iv(uint8_t iv[KEF_IV_LEN]) {
    static uint32_t counter = 0;
    uint32_t mixed[3] = {TMR1, _CP0_GET_COUNT(), counter++};
    uint8_t digest[SHA256_BLOCK_SIZE];
    SHA256_CTX ctx;

    sha256_init(&ctx);
    sha256_update(&ctx, sss_entropy_pool, sizeof(sss_entropy_pool));
    sha256_update(&ctx, (const BYTE *)mixed, sizeof(mixed));
    sha256_update(&ctx, (const BYTE *)"KEF IV", 6);
    sha256_final(&ctx, digest);
    (void)memcpy(iv, digest, KEF_IV_LEN);
    memzero(digest, sizeof(digest));        // Wiped at once (F-012), though the IV is public
    memzero(&ctx, sizeof(ctx));
}

static void kef_message(const char *line1, const char *line2) {
    black_screen();
    draw_title(KEF_TITLE, ST7735_RED);
    text_at(5, 40, (char *)line1, ST7735_RED);
    if (line2 != NULL) { text_at(5, 52, (char *)line2, ST7735_WHITE); }
    grid_OK_only();
    while (wait_any_key() != OK_BT) { }
    wait_keys_released();
}

// Encrypts the seed on screen into buffer, as the text of a QR or an SD slot.
// False: nothing to show (cancelled, or the reason was already on screen).
static __attribute__((noinline)) bool kef_export_run(void) {
    char key[KEF_SECRET_MAX + 1] = {0};
    char id[KEF_ID_TEXT_MAX + 1] = {0};
    uint8_t derived[KEF_KEY_SIZE], iv[KEF_IV_LEN], back[KEF_PLAIN_MAX];
    uint8_t env_bytes[1 + KEF_ID_TEXT_MAX + 4 + KEF_IV_LEN + KEF_PLAIN_MAX + KEF_TAG_LEN];
    char line[28];
    uint32_t plain_len = 16u + (uint32_t)size_pointer * 16u, env_len = 0, back_len = 0;
    bool done = false;
    HDNode root;

    black_screen();
    draw_title(KEF_TITLE, ST7735_LIGHTGREY);
    text_at(5, 18, "READ BY SEEDMATE AND KRUX", ST7735_WHITE);
    text_lines(5, 34, 10, "AS STRONG AS ITS KEY:\nUSE A LONG RANDOM ONE", ST7735_YELLOW);
    text_lines(5, 58, 14, "LOSE KEY = BACKUP USELESS\nPASSPHRASE NOT INCLUDED", ST7735_YELLOW);
    grid_confirm("NEXT");
    int bt;
    do {
        bt = wait_any_key();
    } while (bt != OK_BT && bt != BACK_BT);
    wait_keys_released();
    if (bt == BACK_BT) { return false; }

    // The ID, which is also the salt, is the fingerprint in lower case, as
    // Krux, but always of the seed alone, which is what the envelope holds:
    // with the passphrase loaded it would say that one exists and let it be
    // tested against the ID (audit Neon AUD-M3, decided by the user on
    // 2026-12-17; Krux takes the wallet loaded, passphrase included)
    if (!derive_root_screen(KEF_TITLE, &root, true)) { return false; }
    uint32_t fp = hdnode_fingerprint(&root);
    memzero(&root, sizeof(root));
    for (int i = 0; i < 8; i++) { id[i] = hex_lower[(fp >> (28 - 4 * i)) & 0xF]; }

    if (!kef_ask_key(key)) { goto wipe; }

    // The KEF ITERATIONS setting plus, as Krux, up to 10% more: the count is not
    // a round number, so the same key and ID seldom derive the same AES key. It
    // can repeat; what must not is the IV, which is new in every envelope
    uint32_t base = (uint32_t)kef_steps * cKEF_ITER_STEP;
    uint32_t iterations = base + TMR1 % (base / 10u);

    black_screen();
    draw_title("ENCRYPT THE SEED?", ST7735_LIGHTGREY);
    (void)fmt(line, "SEED: %u WORDS", (uint32_t)((size_pointer == cSIZE_12) ? 12 : 24));
    text_at(5, 20, line, ST7735_WHITE);
    (void)fmt(line, "ID: %s", id);
    text_at(5, 32, line, ST7735_WHITE);
    text_at(5, 42, "FINGERPRINT LEFT VISIBLE", ST7735_YELLOW);
    (void)fmt(line, "ITERATIONS: %u", (uint32_t)iterations);
    text_at(5, 56, line, ST7735_WHITE);
    grid_confirm("ENCR");
    do {
        bt = wait_any_key();
    } while (bt != OK_BT && bt != BACK_BT);
    wait_keys_released();
    if (bt == BACK_BT) { goto wipe; }

    if (!kef_derive_screen(key, (const uint8_t *)id, (uint32_t)strlen(id), iterations, derived)) { goto wipe; }

    kef_new_iv(iv);
    text_at(10, 82, "ENCRYPTING AND VERIFYING", ST7735_CYAN);
    {
        kef_envelope_t env;
        kef_status_t r = kef_seal_v20(derived, (const uint8_t *)id, (uint32_t)strlen(id), iterations, iv,
                                      data_array_256b, plain_len, env_bytes, sizeof(env_bytes), &env_len);
        if (r == KEF_OK) { r = kef_unwrap(env_bytes, env_len, &env); }
        if (r == KEF_OK) { r = kef_open(derived, &env, back, &back_len); }     // Opens what was written
        if (r != KEF_OK || back_len != plain_len || memcmp(back, data_array_256b, plain_len) != 0) {
            kef_message("ENCRYPTION FAILED", "NOTHING WAS SAVED");
            goto wipe;
        }
    }
    (void)memset(buffer, 0, sizeof(buffer));
    {
        uint32_t text_len = kef_base43_encode(env_bytes, env_len, (char *)buffer, sizeof(buffer) - 1);
        if (text_len == 0) {
            kef_message("QR TEXT TOO LONG", NULL);
            goto wipe;
        }
        buffer[text_len] = 0;
    }
    done = true;

wipe:
    memzero(key, sizeof(key));
    memzero(derived, sizeof(derived));
    memzero(back, sizeof(back));
    return done;
}

// Every seed read from a QR (or an encrypted SD slot) comes here first.Not KEF: the normal seed checks
// go on. KEF_LOAD_OK: the seed is in data_array_256b and size_pointer is set.
static __attribute__((noinline)) kef_load_t kef_load_from_qr(const char *text, int len) {
    kef_envelope_t env;
    char key[KEF_SECRET_MAX + 1] = {0};
    char line[28];
    uint8_t derived[KEF_KEY_SIZE], plain[KEF_PLAIN_MAX];
    uint32_t plain_len = 0;
    kef_load_t result = KEF_LOAD_CANCELLED;

    (void)memset(buffer, 0, sizeof(buffer));
    kef_status_t parsed = kef_parse_text(text, len, buffer, KEF_ENVELOPE_MAX, &env);
    if (parsed != KEF_OK) {
        (void)memset(buffer, 0, sizeof(buffer));
        return KEF_LOAD_NOT_KEF;
    }
    uint32_t bytes = env.payload_len - KEF_IV_LEN - KEF_TAG_LEN;
    if (bytes != 16 && bytes != 32) {
        kef_message("15/18/21 WORDS", "NOT SUPPORTED");
        (void)memset(buffer, 0, sizeof(buffer));
        return KEF_LOAD_CANCELLED;
    }

    black_screen();
    draw_title(KEF_TITLE, ST7735_LIGHTGREY);
    (void)strcpy(line, "ID: ");
    {
        uint8_t n = (env.id_len > KEF_ID_TEXT_MAX) ? KEF_ID_TEXT_MAX : env.id_len;
        for (uint8_t i = 0; i < n; i++) {
            line[4 + i] = (env.id[i] >= 0x20 && env.id[i] <= 0x7E) ? (char)env.id[i] : '.';
        }
        line[4 + n] = '\0';
    }
    text_at(5, 20, line, ST7735_WHITE);
    (void)fmt(line, "ITERATIONS: %u", (uint32_t)env.iterations);
    text_at(5, 32, line, ST7735_WHITE);
    kef_time_text(env.iterations, line);
    text_at(5, 44, line, ST7735_CYAN);
    grid_confirm("KEY");
    int bt;
    do {
        bt = wait_any_key();
    } while (bt != OK_BT && bt != BACK_BT);
    wait_keys_released();
    if (bt == BACK_BT) { goto done; }

    while (1) {
        if (!kef_ask_key(key)) { goto done; }
        if (!kef_derive_screen(key, env.id, env.id_len, env.iterations, derived)) { goto done; }
        kef_status_t r = kef_open(derived, &env, plain, &plain_len);
        memzero(derived, sizeof(derived));
        if (r == KEF_OK && (plain_len == 16 || plain_len == 32)) { break; }
        black_screen();
        draw_title("NOT DECRYPTED", ST7735_RED);
        text_at(5, 40, "WRONG KEY OR DAMAGED DATA", ST7735_RED);
        grid_confirm("KEY");
        do {
            bt = wait_any_key();
        } while (bt != OK_BT && bt != BACK_BT);
        wait_keys_released();
        if (bt == BACK_BT) { goto done; }
    }

    (void)memset(data_array_256b, 0, 36);
    (void)memcpy(data_array_256b, plain, plain_len);
    size_pointer = (plain_len == 16) ? cSIZE_12 : cSIZE_24;
    result = KEF_LOAD_OK;
    black_screen();

done:
    memzero(key, sizeof(key));
    memzero(derived, sizeof(derived));
    memzero(plain, sizeof(plain));
    (void)memset(buffer, 0, sizeof(buffer));
    return result;
}

// POKER CARDS: how to draw them, before the entry screen (audit L4: a card
// drawn without putting it back is not independent of the others). False:
// BACK, to the size menu.
static bool card_intro(void) {
    black_screen();
    draw_title((char *)menu_create[cSEED_cards], ST7735_LIGHTGREY);
    text_at(1, 16, "AFTER EACH CARD:", ST7735_WHITE);
    text_lines(1, 26, 10, "PUT IT BACK IN THE DECK\nAND SHUFFLE WELL", ST7735_YELLOW);
    text_lines(1, 54, 10, "ENTER RANK, THEN SUIT:\ntc = TEN OF CLUBS", ST7735_WHITE);
    text_lines(1, 78, 10, "RANK a 2-9 t j q k\nSUIT c d h s", ST7735_CYAN);
    grid_confirm("NEXT");
    int bt;
    do { bt = wait_any_key(); } while (bt != OK_BT && bt != BACK_BT);
    wait_keys_released();
    return bt == OK_BT;
}

// The slot list of SEED BACKUP > SD, if the card is initialized
static void open_sd_slots(int sd_block) {
    if (battery_blocked()) {
        estado = BACKUP_BLOCKED;
        return;
    }
    int marker = sd_marker_state();
    if (marker != 0) {
        print_blocked(marker == 1 ? "CARD NOT INITIALIZED" : "SD READ ERROR",
                      marker == 1 ? "USE SD CARD >" : "CHECK THE SD CARD",
                      marker == 1 ? "INITIALIZE CARD" : "AND TRY AGAIN");
        estado = BACKUP_BLOCKED;
        return;
    }
    if (SD_page > cSD_WRITE_LAST_PAGE) { SD_page = 0; }
    black_screen();
    sel_sd_block_screen_wr(sd_block);
    estado = SEL_SD_BLOCK_WR;
}

int main ( void ){
    stack_paint();                          // Stack measurement (stack_peak_bytes())
    /* Initialize all modules */
    SYS_Initialize ( NULL );
    battery_init();                         // Band gap and ADC for the battery voltage
    {
        uint32_t saved = settings_load();   // Permanent settings; no record = factory defaults
        prevtx_optional = (saved & SETTING_PREVTX_OFF) == 0;
        decoy_enabled = (saved & SETTING_DECOY_OFF) == 0;
        stopwatch_enabled = (saved & SETTING_STOPWATCH_OFF) == 0;
        seedqr_enabled = (saved & SETTING_SEEDQR_OFF) == 0;
        sdwrite_enabled = (saved & SETTING_SDWRITE_OFF) == 0;
        idle_option = idle_from_flags((uint8_t)saved);
        kef_steps = kef_steps_from(saved);
    }
    R_LCD=1;
    LED_LCD =0;                             // Dark until the display is black: it shows white while it is set up
    A0_LCD=0;
    LED = 0;
        // --- SPI1 Configuration (TFT LCD) ---
        SPI1CON = 0x10000120; // Off, Master Mode, 8-bit
        SPI1CON = 0x10008120; // On (ON = 1)
        SPI1BRG = 1;          // Fast speed for the display

        // --- SPI3 Configuration (SD Card) ---
        SPI3CON = 0x10000120; // Off, Master Mode, 8-bit
        SPI3CON = 0x10008120; // On (ON = 1)
        SPI3BRG = 0x0004;     // SLOW speed for initialization (sd_init)
    SD_CS =1;

    LCDinit1();
    black_screen();
    LCDinit2();
    black_screen();
    LED_LCD =1;

#if DECOY_SNAKE
    // Decoy: the device is a snake game unless OK + RIGHT are held at power-on
    if (decoy_enabled && (BT_OK != 0 || BT6 != 0)) { snake_run(); }     // Never returns
#endif

    if (settings_were_reset()) {            // See settings.h
        while (BT_OK == 0 || BT6 == 0) { SYS_Tasks(); }     // The keys that skip the decoy are not read here
        draw_title("SETTINGS RESET", ST7735_YELLOW);
        text_lines(5, 25, 10, "THEY WERE DAMAGED, AS A\nPOWER CUT CAN DO. NOW\nTHE FACTORY SETTINGS\nARE IN USE.", ST7735_WHITE);
        grid_OK_only();
        while (wait_any_key() != OK_BT) { }
        wait_back_released();
        while (BT_OK == 0) { app_tasks(); }     // Do not let OK reach the start screen
        black_screen();
    }

    print_logo();       // Animated logo, prompt and version (start screen: no grid)
    // The logo tells that the decoy was skipped: its keys are let go before one opens the menu
    while (BT_OK == 0 || BT6 == 0) { SYS_Tasks(); }

    PULSED_BT_t pulsed_bt = NONE;

    // Initialize the SD card only once at startup.
    SD_ready = sd_init();


    tmr1_init();



    
    
    // ==========================================
    // --- UART2 FRAME CONFIGURATION ---
    // ==========================================
    U2MODE = 0x0000; // Clear register first

    // 1. Data bits and Parity (PDSEL)
    // 0 = 8-bit data, no parity
    U2MODEbits.PDSEL = 0; 

    // 2. Stop bits (STSEL)
    // 0 = 1 Stop bit
    U2MODEbits.STSEL = 0; 

    // 3. Flow Control (UEN)
    // 0 = TX and RX pins are enabled and used; CTS and RTS pins are controlled by port latches (Flow control disabled)
    U2MODEbits.UEN = 0;

    // 4. Baud rate
    //U2BRG = 155; // 9600 bps at 24 MHz (Change to 51 if your clock is 8 MHz)
    //U2BRG = 77; // 19200 bps at 24 MHz (Standard mode BRGH=0)
    U2BRG = 12; // 115200 bps at 24 MHz (Standard mode BRGH=0)

    // 5. Enable module and pins
    U2STAbits.UTXEN = 1; // Enable TX
    U2STAbits.URXEN = 1; // Enable RX
    U2MODEbits.ON = 1;   // Turn on UART2


    int repeat_bt = NONE;               // UP / DOWN held: see the key repeat below
    uint32_t repeat_t = 0, repeat_wait = 0;

int SSS_N = 9;
    int sel_K_N = 0;
    int SDblock_pointer = 0;
    int selinput_pointer = 0;
    
    uint32_t wipe_total_sectors = 0;
    uint32_t wipe_mb_total = 0;

    uint16_t time_now ;

    //BYTE checksum_SD =0;

    int lt_idx = 0; // Letter index

    char word[32] = {0};                        // secrets_wipe() wipes both
    char result[32]; // Search result preview
    const char* found = NULL;
    bool found_bool = false;

    word[0] = '\0';

    char word_number_text[12];

    enum { LEN = 32 };                  // A constant, so the share buffers are not sized at run time (MISRA 18.8)

    uint8_t SSS_result[LEN];

    const uint8_t *coeffs[cK_MAX-1] = { c0, c1, c2, c3, c4 }; // Maximum polynomial degree 6
    uint8_t sh1[LEN], sh2[LEN], sh3[LEN], sh4[LEN], sh5[LEN], sh6[LEN], sh7[LEN], sh8[LEN], sh9[LEN];
    uint8_t *shares[cN_MAX] = {sh1, sh2, sh3, sh4, sh5, sh6, sh7, sh8, sh9};

    // Buffers used while reconstructing shares.
    uint8_t *shares_input[cN_MAX] = {sh1, sh2, sh3, sh4, sh5, sh6, sh7, sh8, sh9};
    uint8_t share_indices[cK_MAX] = { 1, 2,0,0,0,0 };
    wipe_shares = shares;                       // For secrets_wipe()
    wipe_shares_input = shares_input;
    wipe_sss_result = SSS_result;
    wipe_word = word;
    wipe_result = result;

    if (setjmp(idle_jump) != 0) {               // AUTO UNLOAD, from any wait of any flow
        uint8_t unload_option = idle_option_now(), unload_split = split_now();      // Before the wipe
        idle_recover(shares, shares_input, SSS_result, LEN);
        memzero(word, sizeof(word));
        memzero(result, sizeof(result));
        idle_notice(unload_option, unload_split);   // Says "SEED AND KEYS WIPED" only now (audit IND-H1)
        // Locals changed after setjmp() are indeterminate after longjmp() (C11
        // 7.13.2.1): every one gets its start value again (audit A7)
        repeat_t = repeat_wait = 0;
        SSS_N = 9;
        split_n = 9;
        sel_K_N = 0;
        SDblock_pointer = 0;
        selinput_pointer = 0;
        wipe_total_sectors = wipe_mb_total = 0;
        lt_idx = 0;
        found = NULL;
        found_bool = false;
        transition_to_main();
        pulsed_bt = NONE;
        repeat_bt = NONE;
        keys_armed = KEYS_ALL;
    }
    idle_jump_set = true;

    while ( true )
    {
        /* Maintain state machines of all polled MPLAB Harmony modules. */
        app_tasks();

        // Button pressing logic: one key press per pass (poll_main_key())
        {
            int key = poll_main_key();
            if (key != NONE) { pulsed_bt = key; }
        }
        // UP / DOWN held down repeat (lists, numbers): first after 500 ms, then
        // every 120 ms. Never where an arrow enters entropy (coins and dice,
        // stopwatch, cards, dice string), never OK, BACK, LEFT or RIGHT.
        if (pulsed_bt == UP_BT || pulsed_bt == DOWN_BT) {
            repeat_bt = pulsed_bt;
            repeat_t = _CP0_GET_COUNT();
            repeat_wait = KEY_REPEAT_FIRST_MS;
        } else if (pulsed_bt == NONE && repeat_bt != NONE) {
            bool held = (repeat_bt == UP_BT) ? (BT5 == 0) : (BT4 == 0);
            bool entropy_screen = estado == ROLL_DICE1 || estado == TMR_INPUT || estado == CARD_INPUT ||
                                  estado == DICE_STRING_INPUT;
            if (!held || entropy_screen) {
                repeat_bt = NONE;
            } else if ((uint32_t)(_CP0_GET_COUNT() - repeat_t) >= repeat_wait * (CPU_CLOCK_FREQUENCY / 2000u)) {
                pulsed_bt = repeat_bt;
                repeat_t = _CP0_GET_COUNT();
                repeat_wait = KEY_REPEAT_NEXT_MS;
            }
        }
        // End button pressing logic


        // STATE MACHINE
        switch (estado) {

            case INIT:
                switch (pulsed_bt) {
                    case OK_BT:
                    case BACK_BT:
                    case UP_BT:
                    case DOWN_BT:
                    case LEFT_BT:
                    case RIGHT_BT:


                        
                        
                        
                        
                        transition_to_main();
                        break;
                    default:
                        break;
                }
                break;

            case MAIN:
                switch (pulsed_bt) {
                    case OK_BT:
                        main_pointer = main_menu_ids[main_sel];
                        if (main_pointer == cMAIN_OPSEC) {
                            black_screen();
                            print_generic_menu(menu_opsec, cOPSEC_n_opt, opsec_pointer);
                            estado = OPSEC_MENU;
                        } else if (main_pointer == cMAIN_TOOLS) {
                            black_screen();
                            print_generic_menu(menu_tools, cTOOLS_n_opt, tools_pointer);
                            estado = TOOLS_MENU;
                        } else {
                            estado = MAIN_RUN;
                        }
                        break;
                    case BACK_BT:
                        break;
                    case UP_BT:                        
                        if (main_sel > 0) {
                            main_sel--;
                        } else {
                            main_sel = cMAIN_n_opt - 1;     // From the top, wrap to the last entry (SETTINGS)
                        }
                        main_screen(main_sel); // <--- Updated
                        break;
                    case DOWN_BT:                        
                        if (main_sel < (cMAIN_n_opt-1)) {
                            main_sel++;
                        } else {
                            main_sel = 0;                   // From the bottom, wrap to the first entry
                        }
                        main_screen(main_sel); // <--- Updated
                        break;

                    case LEFT_BT:
                        break;
                    case RIGHT_BT:
                        break;
                    default:
                        break;
                }
                break;
            case MAIN_RUN:                  // The function chosen in the main menu or in OPSEC
                black_screen();
                if (main_pointer==cMAIN_create){// Create new seed
                    transition_to_create_seed();
                } else if (main_pointer==cMAIN_LOAD ){// Load seed words
                    transition_to_input(selinput_pointer);
                } else if (main_pointer == cMAIN_BIP85) { // BIP85 child seed
                    derive_from_wallet = false;
                    
                    print_child_config_screen();
                    estado = CHILD_CONFIG;
                } else if (main_pointer==cMAIN_XOR){// XOR
                    xor_from_create = false;
                    print_xor_menu();
                    estado = SEL_XOR;
                } else if (main_pointer==cMAIN_OBFUS){// Obfuscation
                    transition_to_obfus();
                } else if (main_pointer==cMAIN_MNEM2CARD){// Convert to Cards
                    transition_to_input(selinput_pointer);
                } else if (main_pointer==cMAIN_SSS){// Shamir
                   
                    print_generic_menu(menu_sss, cSSS_n_opt, sss_pointer);
                    estado = SEL_SSS;
                } else if (main_pointer==cMAIN_ERASESD){// Erase SD
                    print_generic_menu(menu_erase, cERASE_n_opt, erase_pointer);
                    estado = SEL_ERASE_MODE;
                } else if (main_pointer==cMAIN_QR){// Resources menu
                   
                    print_generic_menu(menu_resource, cRESOURCE_n_opt, resource_pointer);
                    estado = RESOURCE_MENU;
                } else if (main_pointer == cMAIN_SETTINGS) {
                    if (settings_pointer >= cSETTINGS_SEED_FIRST) { settings_pointer = cSETTINGS_SEED; }    // Left from the submenu
                    print_settings_screen(settings_pointer);
                    estado = SEL_SETTINGS;                        
                }
                break;
            case OPSEC_MENU:
                switch (pulsed_bt) {
                    case OK_BT: {
                        uint8_t id = opsec_menu_ids[opsec_pointer];
                        int kind = format_kind(id);
                        if (kind >= 0 && (warned_format & (1u << kind)) == 0) {
                            print_format_warning((uint8_t)kind);
                            estado = WARNING_FORMAT;
                            break;
                        }
                        main_pointer = id;
                        estado = MAIN_RUN;
                        break;
                    }
                    case BACK_BT:
                        main_pointer = cMAIN_OPSEC;
                        transition_to_main();
                        break;
                    case UP_BT:
                        if (opsec_pointer > 0) { opsec_pointer--; }
                        print_generic_menu(menu_opsec, cOPSEC_n_opt, opsec_pointer);
                        break;
                    case DOWN_BT:
                        if (opsec_pointer < (cOPSEC_n_opt - 1)) { opsec_pointer++; }
                        print_generic_menu(menu_opsec, cOPSEC_n_opt, opsec_pointer);
                        break;
                    default:
                        break;
                }
                break;
            case TOOLS_MENU:
                switch (pulsed_bt) {
                    case OK_BT:
                        if (tools_pointer == cTOOLS_READER) {
                            reader_open(false);
                        } else if (tools_pointer == cTOOLS_TEXTQR) {
                            memzero(buffer, sizeof(buffer));
                            text_qr_edit();
                        } else if (tools_pointer == cTOOLS_EFF) {
                            eff_open();
                        } else if (tools_pointer == cTOOLS_RECOVER) {
                            recovery_intro();
                        } else if (tools_pointer == cTOOLS_PSBT) {
                            psbt_inspect_only = true;
                            sign_menu_descriptor = false;
                            black_screen();
                            print_sign_menu();
                        }
                        break;
                    case BACK_BT:
                        main_pointer = cMAIN_TOOLS;
                        transition_to_main();
                        break;
                    case UP_BT:
                        if (tools_pointer > 0) { tools_pointer--; }
                        print_generic_menu(menu_tools, cTOOLS_n_opt, tools_pointer);
                        break;
                    case DOWN_BT:
                        if (tools_pointer < (cTOOLS_n_opt - 1)) { tools_pointer++; }
                        print_generic_menu(menu_tools, cTOOLS_n_opt, tools_pointer);
                        break;
                    default:
                        break;
                }
                break;
            case CHILD_CONFIG:
                switch (pulsed_bt) {
                    case OK_BT:
                        if (derive_from_wallet) {
                            derive_child_seed();
                        } else {
                            transition_to_input(selinput_pointer);
                        }
                        break;
                    case BACK_BT:
                        if (derive_from_wallet) {
                            derive_from_wallet = false;
                            black_screen();
                            print_bip84_menu();
                        } else {
                            transition_to_main();
                        }
                        break;
                    case UP_BT:
                        if (bip85_cursor == 0) {
                            bip85_size = cSIZE_12;
                        } else if (bip85_index < BIP85_INDEX_MAX) {
                            bip85_index++;
                        }
                        print_child_config_screen();
                        break;
                    case DOWN_BT:
                        if (bip85_cursor == 0) {
                            bip85_size = cSIZE_24;
                        } else {
                            if (bip85_index > 0) {
                                bip85_index--;
                            }
                        }
                        print_child_config_screen();
                        break;
                    case LEFT_BT:
                        bip85_cursor = 0;
                        print_child_config_screen();
                        break;
                    case RIGHT_BT:
                        bip85_cursor = 1;
                        print_child_config_screen();
                        break;
                    default:
                        break;
                }
                break;
            case RESOURCE_MENU:
                switch (pulsed_bt) {
                    case OK_BT:
                        black_screen();
                        white_screen();
                        if (resource_pointer == cRESOURCE_manual) {
                            draw_url_qr("https://www.seedmate.net/lynx_um.html");
                        } else if (resource_pointer == cRESOURCE_backup) {
                            draw_url_qr("https://seedmate.github.io/Seedmate_HTML_backup/");
                        } else if (resource_pointer == cRESOURCE_dice_test) {
                            draw_url_qr("https://seedmate.github.io/Dice_tester/");
                        } else if (resource_pointer == cRESOURCE_wordlist) {
                            draw_url_qr("https://seedmate.net/Printable%20BIP39%20wordlist.pdf");   
                        } else if (resource_pointer == cRESOURCE_BINlist) {
                            draw_url_qr("https://www.seedmate.net/Binary_BIP39_wordlist.pdf");
                        } else if (resource_pointer == cRESOURCE_security) {
                            draw_url_qr("https://www.seedmate.net/security.html");
                        }
                        print_camera(2, 65, cSAFE);
                        estado = RESOURCE_QR_VIEW;
                        print_left_arrow_black(5, 123);
                        break;
                    case BACK_BT:
                        transition_to_main();
                        break;
                    case UP_BT:
                        if (resource_pointer > 0) {
                            resource_pointer--;
                        }
                        print_generic_menu(menu_resource, cRESOURCE_n_opt, resource_pointer);
                        break;
                    case DOWN_BT:
                        if (resource_pointer < (cRESOURCE_n_opt - 1)) {
                            resource_pointer++;
                        }
                        print_generic_menu(menu_resource, cRESOURCE_n_opt, resource_pointer);
                        break;
                    default:
                        break;
                }
                break;
            case RESOURCE_QR_VIEW:
                switch (pulsed_bt) {
                    case OK_BT:
                        break;
                    case BACK_BT:
                        black_screen();
                        print_generic_menu(menu_resource, cRESOURCE_n_opt, resource_pointer);
                        estado = RESOURCE_MENU;
                        break;
                    default:
                        break;
                }
                break;
            case CREATE_SEED:        /////  SCREEN     2   /////////////
                switch (pulsed_bt) {
                    case OK_BT:
                        if (seed_pointer == cSEED_mix) {     // MIX ENTROPY: the XOR flow
                            main_pointer = cMAIN_XOR;
                            xor_from_create = true;
                            black_screen();
                            print_xor_menu();
                            estado = SEL_XOR;
                        } else if (seed_pointer == cSEED_triple) {
                            transition_to_input(selinput_pointer);
                            size_pointer = cSIZE_24;
                            entropy_bits = cENTROPY_BITS24W;
                        } else if (seed_pointer == cSEED_dice) {
                            black_screen();
                            print_generic_menu(menu_dice, cDICE_MODE_n_opt, dice_mode_pointer);
                            estado = SEL_DICE_MODE;
                        } else {
                            transition_to_size();
                        }
                        break;
                    case BACK_BT:
                        transition_to_main();
                        break;
                    case UP_BT:
                        if (create_pos(seed_pointer) > 0) { seed_pointer = create_id(create_pos(seed_pointer) - 1); }
                        draw_create_menu();
                        break;
                    case DOWN_BT:
                        if (create_pos(seed_pointer) < create_menu_count() - 1) {
                            seed_pointer = create_id(create_pos(seed_pointer) + 1);
                        }
                        draw_create_menu();
                        break;
                    case LEFT_BT:
                        break;
                    case RIGHT_BT:
                        break;
                    default:
                        break;
                }
                break;
            case SEL_DICE_MODE:
                switch (pulsed_bt) {
                    case OK_BT:
                        if (dice_mode_pointer == 0) { // Raw entropy bits
                            transition_to_size();
                        } else { // String hash
                            black_screen();
                            print_generic_menu(menu_hash, cHASH_MODE_n_opt, hash_mode_pointer);
                            estado = SEL_HASH_MODE;
                        }
                        break;
                    case BACK_BT:
                        transition_to_create_seed();
                        break;
                    case UP_BT:
                        if (dice_mode_pointer > 0) { dice_mode_pointer--; }
                        print_generic_menu(menu_dice, cDICE_MODE_n_opt, dice_mode_pointer);
                        break;
                    case DOWN_BT:
                        if (dice_mode_pointer < (cDICE_MODE_n_opt - 1)) { dice_mode_pointer++; }
                        print_generic_menu(menu_dice, cDICE_MODE_n_opt, dice_mode_pointer);
                        break;
                    default:
                        break;
                }
                break;
            case SEL_HASH_MODE:
                switch (pulsed_bt) {
                    case OK_BT:
                        transition_to_size();                        
                        break;
                    case BACK_BT:
                        black_screen();
                        print_generic_menu(menu_dice, cDICE_MODE_n_opt, dice_mode_pointer);
                        estado = SEL_DICE_MODE;
                        break;
                    case UP_BT:
                        if (hash_mode_pointer > 0) { hash_mode_pointer--; }
                        print_generic_menu(menu_hash, cHASH_MODE_n_opt, hash_mode_pointer);
                        break;
                    case DOWN_BT:
                        if (hash_mode_pointer < (cHASH_MODE_n_opt - 1)) { hash_mode_pointer++; }
                        print_generic_menu(menu_hash, cHASH_MODE_n_opt, hash_mode_pointer);
                        break;
                    default:
                        break;
                }
                break;
            case SEL_OBFUS:
                switch (pulsed_bt) {
                    case OK_BT:
                        if (obfuscation_pointer == cOBFUS_HOWTO) {
                            black_screen();
                            white_screen();
                            draw_url_qr("https://seedmate.net/obfuscation.html"); 
                            print_camera(2, 65, cSAFE);
                            print_left_arrow_black(5, 123);
                            estado = OBFUS_QR_VIEW;
                        } else if (obfuscation_pointer == cOBFUS_NOT ||
                                   obfuscation_pointer == cOBFUS_BYTE_SWAP) { // No parameters
                            transition_to_input(selinput_pointer);
                        } else if (obfuscation_pointer == cOBFUS_1WORD_XOR) {
                            black_screen();
                            capturing_xor_word = true; // Hijack WRITE_WORD mode
                            estado = WRITE_WORD;
                            word_number = 1;
                            lt_idx = 0;
                            clear_string(word);
                            found = refresh_word_input_preview(word, result, sizeof(result), &found_bool);
                            print_word_number_top(word_number, word_number_text);
                            print_previous_confirmed_word(word_number, word_number_text);
                            print_keyboard_with_validation(lt_idx, found_bool, word);
                        } else { // Shift or Add/Sub
                            black_screen();
                            obfus_cursor = 0;
                            print_obfus_config_screen();
                            estado = OBFUS_CONFIG;
                        }
                        break;
                    case BACK_BT:
                        transition_to_main();
                        break;
                    case UP_BT:
                        if (obfuscation_pointer > 0) {
                            obfuscation_pointer--;
                        }
                        print_generic_menu(menu_obfus, cOBFUS_n_opt, obfuscation_pointer);
                        break;
                    case DOWN_BT:
                        if (obfuscation_pointer < (cOBFUS_n_opt-1)) {
                            obfuscation_pointer++;
                        }
                        print_generic_menu(menu_obfus, cOBFUS_n_opt, obfuscation_pointer);
                        break;
                    case LEFT_BT:
                    case RIGHT_BT:
                        break;
                    default:
                        break;
                }
                break;
            case OBFUS_CONFIG:
                switch (pulsed_bt) {
                    case OK_BT:
                        transition_to_input(selinput_pointer);
                        break;
                    case BACK_BT:
                        transition_to_obfus();
                        break;
                    case LEFT_BT:
                        obfus_cursor = 0;
                        print_obfus_config_screen();
                        break;
                    case RIGHT_BT:
                        obfus_cursor = 1;
                        print_obfus_config_screen();
                        break;
                    case UP_BT:
                        if (obfus_cursor == 0) {
                            obfus_dir_op = !obfus_dir_op;
                        } else {
                            obfus_amount++;
                        }
                        print_obfus_config_screen();
                        break;
                    case DOWN_BT:
                        if (obfus_cursor == 0) {
                            obfus_dir_op = !obfus_dir_op;
                        } else {
                            if (obfus_amount > 1) {
                                obfus_amount--;
                            }
                        }
                        print_obfus_config_screen();
                        break;
                    default:
                        break;
                }
                break;
            case SEL_ERASE_MODE:
                switch (pulsed_bt) {
                    case OK_BT:
                        if (battery_blocked()) {
                            estado = END_MODE;
                        } else if (erase_pointer == cERASE_SECTOR) {
                            transition_to_sd_block(SDblock_pointer);
                        } else if (erase_pointer == cERASE_FORMAT || erase_pointer == cERASE_CLONE) {
                            if (erase_pointer == cERASE_FORMAT) { format_files_card(); } else { clone_seed_card(); }
                            black_screen();
                            print_generic_menu(menu_erase, cERASE_n_opt, erase_pointer);
                        } else {                            // INITIALIZE CARD or WIPE ALL CARD
                            black_screen();
                            wipe_total_sectors = sd_card_sectors();
                            if (wipe_total_sectors == 0) {
                                print_blocked("SD CAPACITY ERROR", "CHECK THE SD CARD", "AND TRY AGAIN");
                                estado = END_MODE;
                            } else if (erase_pointer == cERASE_INIT) {
                                if (wipe_total_sectors <= cSD_MARKER_SECTOR) {
                                    print_blocked("CARD TOO SMALL", "IT NEEDS AT LEAST 1 MB", "");
                                    estado = END_MODE;
                                } else {
                                    int seeds = sd_count_seeds(menu_erase[cERASE_INIT]);    // Said on the warning
                                    if (seeds < 0) {
                                        print_blocked("SD READ ERROR", "CHECK THE SD CARD", "AND TRY AGAIN");
                                        estado = END_MODE;
                                    } else {
                                        print_sd_init_warning((uint32_t)seeds, vault_records_found());
                                        estado = CONFIRM_INIT_SD;
                                    }
                                }
                            } else {
                                wipe_mb_total = wipe_total_sectors / 2048;
                                // Seeds in the first 1 MB (a card under 1 MB has no room for slots to count)
                                int seeds = (wipe_total_sectors > cSD_MARKER_SECTOR) ?
                                            sd_count_seeds(menu_erase[cERASE_WIPE]) : 0;
                                if (seeds < 0) {
                                    print_blocked("SD READ ERROR", "CHECK THE SD CARD", "AND TRY AGAIN");
                                    estado = END_MODE;
                                } else {
                                    print_sd_wipe_warning(wipe_mb_total, (uint32_t)seeds,
                                                          (wipe_total_sectors > cSD_MARKER_SECTOR) ? vault_records_found() : 0);
                                    estado = CONFIRM_WIPE_SD;
                                }
                            }
                        }
                        break;
                    case BACK_BT:
                        transition_to_main();
                        break;
                    case UP_BT:
                        if (erase_pointer > 0) { erase_pointer--; }
                        print_generic_menu(menu_erase, cERASE_n_opt, erase_pointer);
                        break;
                    case DOWN_BT:
                        if (erase_pointer < (cERASE_n_opt - 1)) { erase_pointer++; }
                        print_generic_menu(menu_erase, cERASE_n_opt, erase_pointer);
                        break;
                    default:
                        break;
                }
                break;

            case CONFIRM_WIPE_SD:
                switch (pulsed_bt) {
                    case OK_BT:
                        estado = PROCESS_WIPE_SD;       // It draws its own screen
                        break;
                    case BACK_BT:
                        // Cancel and return to erase menu
                        black_screen();
                        print_generic_menu(menu_erase, cERASE_n_opt, erase_pointer);
                        estado = SEL_ERASE_MODE;
                        break;
                    default:
                        break;
                }
                break;

            case CONFIRM_UNLOAD:
                if (pulsed_bt == OK_BT) {
                    session_wipe(shares, shares_input, SSS_result, LEN);
                    stack_wipe();                   // What the flows left below main()
                    black_screen();
                    text_at(5, 50, "SEED UNLOADED", ST7735_GREEN);
                    delay_ms(800);
                    main_pointer = cMAIN_LOAD;      // Back to the main menu, not to OPSEC
                    transition_to_main();           // Passphrase, wallet keys, multisig wallet
                    pulsed_bt = NONE;
                } else if (pulsed_bt == BACK_BT) {
                    if (unload_from_menu) {
                        black_screen();
                        print_bip84_menu();
                    } else {
                        redraw_show_seed_with_offset();
                    }
                }
                break;
            case CONFIRM_INIT_SD:
                switch (pulsed_bt) {
                    case OK_BT:
                        psbt_progress_begin("INITIALIZING CARD");
                        psbt_progress_step(NULL, NULL, "STARTING", 0, 1);
                        estado = PROCESS_INIT_SD;
                        break;
                    case BACK_BT:
                        black_screen();
                        print_generic_menu(menu_erase, cERASE_n_opt, erase_pointer);
                        estado = SEL_ERASE_MODE;
                        break;
                    default:
                        break;
                }
                break;

            case PROCESS_INIT_SD: {
                uint32_t bad_sector = 0;
                if (sd_initialize_card(&bad_sector)) {
                    print_sd_initialized();
                } else {
                    char where[20];
                    (void)strcpy(where, "SECTOR ");
                    fast_itoa(bad_sector, &where[7]);
                    print_blocked("INITIALIZE FAILED", battery_refused_write() ? "BATTERY TOO LOW AT" : "WRITE ERROR AT", where);
                }
                pulsed_bt = NONE;                       // Do not skip the result screen
                estado = END_MODE;
                break;
            }

            case PROCESS_WIPE_SD: {
                // 0xAA in every sector from sector 0 (alternating bits, nothing for
                // the card to compress): the seeds, the vault and the marker (the
                // first 1 MB) go in the first seconds, the rest can take hours, so
                // BACK stops it and says where
                char line[32];
                uint32_t sector = 0, step = wipe_total_sectors / 140u + 1u;
                bool write_error = false;
                card_work_screen(cERASE_WIPE, "WRITING EVERY SECTOR");
                (void)memset(buffer, 0xAA, sizeof(buffer));
                for (; sector < wipe_total_sectors && BT1 != 0; sector++) {
                    SYS_Tasks();
                    led_busy();                     // Also keeps AUTO UNLOAD away
                    if (!sd_write_block(sector, buffer)) {
                        write_error = true;
                        break;
                    }
                    if ((sector % 1000u) == 0) {    // About every 0.5 MB
                        (void)u16_to_str(sector / 2048u, line);
                        (void)strcat(line, " / ");
                        strcat_num(line, wipe_mb_total);
                        (void)strcat(line, " MB");
                        progress_line(40, line);
                        rectan(10, 93, 10 + sector / step, 96, ST7735_GREEN);
                    }
                }
                led_done();
                memzero(buffer, sizeof(buffer));
                if (sector < wipe_total_sectors) {      // The count where it stopped, as the line under it
                    (void)fmt(line, "%u / %u MB", (uint32_t)(sector / 2048u), (uint32_t)wipe_mb_total);
                    progress_line(40, line);
                }
                if (write_error && battery_refused_write()) {
                    // Two lines: one would not fit with the 5 digits of a card of 10 GB or more
                    text_at(5, 60, "BATTERY TOO LOW", ST7735_RED);
                    (void)fmt(line, "STOPPED AT %u MB", (uint32_t)(sector / 2048u));
                    text_at(5, 70, line, ST7735_RED);
                    if (sector <= cSD_MARKER_SECTOR) { text_at(5, 80, "SEEDS MAY REMAIN", ST7735_YELLOW); }
                } else if (write_error) {
                    text_at(5, 60, "PHYSICAL WRITE ERROR", ST7735_RED);
                } else if (sector < wipe_total_sectors) {
                    wait_back_released();   // STOP released before the result
                    (void)fmt(line, "WIPE STOPPED AT %u MB", (uint32_t)(sector / 2048u));
                    text_at(5, 60, line, ST7735_RED);
                    if (sector <= cSD_MARKER_SECTOR) { text_at(5, 70, "SEEDS MAY REMAIN", ST7735_YELLOW); }
                } else {
                    rectan(10, 93, 150, 96, ST7735_GREEN);
                    (void)fmt(line, "%u / %u MB", (uint32_t)wipe_mb_total, (uint32_t)wipe_mb_total);     // The count ends at the whole card
                    progress_line(40, line);
                    text_at(5, 60, "WIPE FINISHED", ST7735_GREEN);
                    // Every sector the card shows was overwritten, but its flash
                    // controller may keep old copies out of reach (audit IND-M13)
                    text_lines(5, 70, 10, "FLASH MAY KEEP OLD COPIES\nDESTROY IT TO BE SURE", ST7735_YELLOW);
                }
                rectan(63, 105, 153, 125, BLACK);   // STOP gives way to OK
                print_cursor_grid();
                print_ok();
                pulsed_bt = NONE;
                estado = END_MODE;
                break;
            }

            case SEL_SIZE:        /////  SCREEN     2   /////////////
                switch (pulsed_bt) {
                    case OK_BT:
                        if (size_pointer==cSIZE_12){// 12 words
                            entropy_bits = cENTROPY_BITS12W;
                        }   else {
                            entropy_bits = cENTROPY_BITS24W;
                        }
                        if (main_pointer==cMAIN_XOR) { // First XOR input from the keyboard
                            if (selinput_pointer==cKEYBOARD)	{
                                black_screen();
                                estado = WRITE_WORD;
                                word_number=1;
                                clear_string(word);
                                found = refresh_word_input_preview(word, result, sizeof(result), &found_bool);
                                print_word_number_top(word_number, word_number_text);
                                print_previous_confirmed_word(word_number, word_number_text);
                                print_keyboard_with_validation(lt_idx, found_bool, word);
                            }else{// SD
                                black_screen();
                                estado = SEL_SD_BLOCK_XOR;
                                sel_sd_block_screen_generic(SDblock_pointer);
                            }
                        }else if ((main_pointer==cMAIN_SSS) & (sss_pointer==cMERGE)){
                            black_screen();
                            print_sel_share_screen(selected_share_id);
                            estado = SEL_SHARE;
                            break;

                        } else if (main_pointer==cMAIN_LOAD || main_pointer==cMAIN_OBFUS || main_pointer==cMAIN_SSS || main_pointer==cMAIN_BIP85 || main_pointer==cMAIN_MNEM2CARD || main_pointer==cMAIN_RECOVER){// Check seed or obfuscate/SSS
                            black_screen();
                            estado = WRITE_WORD;
                            word_number=1;
                            clear_string(word);
                            found = refresh_word_input_preview(word, result, sizeof(result), &found_bool);
                            print_word_number_top(word_number, word_number_text);
                            print_previous_confirmed_word(word_number, word_number_text);
                            print_keyboard_with_validation(lt_idx, found_bool, word);
                        } else if (seed_pointer==cSEED_dice && dice_mode_pointer == 1){ // String hash
                            black_screen();
                            dice_string_buf[0] = '\0';
                            dice_input_idx = 0;
                            estado = DICE_STRING_INPUT;
                            int target = (size_pointer == cSIZE_12) ? c12_rolls : c24_rolls;
                            init_dice_string_input_screen(dice_input_idx, dice_string_buf, target);
                        } else if (seed_pointer==cSEED_dice || seed_pointer==cSEED_coin){// Roll dice or coins
                            black_screen();
                            bit_count_dice = 0;     // Before the screen: it draws the words of the count (dry run H3)
                            print_diceroll_screen(size_pointer, seed_pointer);
                            estado = ROLL_DICE1;
                            dice_history_clear();
                        } else if (seed_pointer==cSEED_word){// Word pick
                            if (!word_pick_intro()) {
                                transition_to_size();
                                break;
                            }
                            black_screen();
                            estado = WRITE_WORD;
                            word_number=1;
                            clear_string(word);
                            found = refresh_word_input_preview(word, result, sizeof(result), &found_bool);
                            print_word_number_top(word_number, word_number_text);
                            print_previous_confirmed_word(word_number, word_number_text);
                            print_keyboard_with_validation(lt_idx, found_bool, word);
                        }   else if (seed_pointer==cSEED_timer){// Stopwatch test only
                            sha256_init(&stopwatch_ctx);
                            sha256_update(&stopwatch_ctx, (const BYTE *)"SEEDMATE STOPWATCH", 18);
                            memzero(data_array_256b, sizeof(data_array_256b));
                            black_screen();
                            estado = TMR_INPUT;
                            dice_x_pointer = 0;
                            dice_y_pointer = 25;
                            bit_count_dice = 0;
                            print_TMR_screen(size_pointer);
                        }   else if (seed_pointer==cSEED_cards){
                            if (!card_intro()) {            // BACK: the size menu again
                                transition_to_size();
                                break;
                            }
                            reset_card_entropy_mode();
                            estado = CARD_INPUT;
							black_screen();
                            print_card_input_screen();
                        }
                        break;
                    case BACK_BT:
                        if (main_pointer==cMAIN_OBFUS) {
                            transition_to_obfus();
                        } else if (main_pointer == cMAIN_RECOVER) {     // SEED RECOVERY: back to TOOLS
                            main_pointer = cMAIN_TOOLS;
                            black_screen();
                            print_generic_menu(menu_tools, cTOOLS_n_opt, tools_pointer);
                            estado = TOOLS_MENU;
                        } else if (main_pointer==cMAIN_XOR || main_pointer==cMAIN_LOAD || main_pointer==cMAIN_SSS || main_pointer==cMAIN_BIP85 || main_pointer==cMAIN_MNEM2CARD){
                            transition_to_input(selinput_pointer);
                        } else {
                            if (seed_pointer == cSEED_dice) {
                                if (dice_mode_pointer == 1) { // String Hash back
                                    black_screen();
                                    print_generic_menu(menu_hash, cHASH_MODE_n_opt, hash_mode_pointer);
                                    estado = SEL_HASH_MODE;
                                } else { // Raw back
                                    black_screen();
                                    print_generic_menu(menu_dice, cDICE_MODE_n_opt, dice_mode_pointer);
                                    estado = SEL_DICE_MODE;
                                }
                            } else {
                                transition_to_create_seed();
                            }
                        }
                        break;
                    case UP_BT:
                        if (size_pointer > 0) {
                            size_pointer--;
                        }
                        print_generic_menu(menu_size, cSIZE_n_opt, size_pointer);
                        break;
                    case DOWN_BT:
                        if (size_pointer < (cSIZE_n_opt-1)) {
                            size_pointer++;
                        }
                        print_generic_menu(menu_size, cSIZE_n_opt, size_pointer);
                        break;
                    case LEFT_BT:
                        break;
                    case RIGHT_BT:
                        break;
                    default:
                        break;
                }
                break;
            case SEL_XOR:
                switch (pulsed_bt) {
                    case OK_BT:
                        multi_input_wipe(shares_input, SSS_result, LEN);
                        transition_to_input(selinput_pointer);
                        break;
                    case BACK_BT:
                        if (xor_from_create) {          // MIX ENTROPY: back to CREATE
                            xor_from_create = false;
                            main_pointer = cMAIN_create;
                            transition_to_create_seed();
                        } else {
                            transition_to_main();       // SEED WORD XOR: back to OPSEC
                        }
                        break;
                    case UP_BT:
                        if (xor_pointer > 0) {
                            xor_pointer--;
                        }
                        print_xor_menu();
                        break;
                    case DOWN_BT:
                        if (xor_pointer < (cXOR_n_opt-1)) {
                            xor_pointer++;
                        }
                        print_xor_menu();
                        break;
                    case LEFT_BT:
                        break;
                    case RIGHT_BT:
                        break;
                    default:
                        break;
                }
                break;
            case SEL_SD_BLOCK:
                switch (pulsed_bt) {
                    case OK_BT:
                        if (main_pointer==cMAIN_ERASESD) { // Erase
                            // Only the seed slots 2..200 (sectors 1..199, SR-SD-003): never
                            // sector 0 (the legacy slot 1, or the boot sector of a file card
                            // put in by mistake), the vault or the card marker
                            if (SDblock_pointer + SD_page * cSDBLOCK_n_opt == 0 ||
                                SDblock_pointer + SD_page * cSDBLOCK_n_opt >= cSD_WRITE_LAST_SLOT) {
                                slot_row_text(SDblock_pointer, "NOT A SEED", ST7735_RED);
                                break;
                            }
                            {
                                const char *refusal = sd_erase_refusal();      // Said before the question
                                if (refusal != NULL) {
                                    slot_row_text(SDblock_pointer, refusal, ST7735_RED);
                                    break;
                                }
                            }
                            // Asked first (rule 4): the slot is erased in CONFIRM_SD_OVERWRITE
                            print_slot_in_use(SDblock_pointer + SD_page * cSDBLOCK_n_opt + 1, true);
                            estado = CONFIRM_SD_OVERWRITE;
                            break;

                        }else{ // Read
                            int sd_status = load_and_verify_sd_slot(SDblock_pointer + SD_page * cSDBLOCK_n_opt);
                            if (sd_status == 3) {               // Encrypted slot, key not given
                                black_screen();
                                sel_sd_block_screen_generic(SDblock_pointer);
                                break;
                            }
                            if (sd_status == 0) {
                                if (main_pointer == cMAIN_create && seed_pointer == cSEED_triple) {
                                    if (size_pointer != cSIZE_24) {
                                        slot_row_text(SDblock_pointer, "WRONG SIZE", ST7735_RED);
                                        break;
                                    }
                                    slot_row_text(SDblock_pointer, LOAD_OK, ST7735_GREEN);
                                    black_screen();
                                    estado = PROCESS_TRIPLE;
                                    break;
                                } else if (main_pointer==cMAIN_SSS){
                                    slot_row_text(SDblock_pointer, LOAD_OK, ST7735_GREEN);
                                    black_screen();
                                    expand_sss_coefficients();
                                    sss_split_kofm(data_array_256b /* c0 */,
                                        coeffs, SSS_K /* k threshold */,
                                        LEN,
                                        cN_MAX /* total shares */, // Always kept at max capacity
                                        shares);
                                    split_select_share(shares);

                                }else if (main_pointer==cMAIN_OBFUS) {
                                    slot_row_text(SDblock_pointer, LOAD_OK, ST7735_GREEN);
                                    black_screen();
                                    apply_obfuscation();
                                }else if (main_pointer==cMAIN_BIP85) {
                                    slot_row_text(SDblock_pointer, LOAD_OK, ST7735_GREEN);
                                    black_screen();
                                    text_lines(30, 30, 15, "COMPUTING CHILD\nMNEMONIC...", ST7735_CYAN);
                                    estado = PROCESS_BIP85;
                                    break;
                                }else if (main_pointer==cMAIN_MNEM2CARD) {
                                    slot_row_text(SDblock_pointer, LOAD_OK, ST7735_GREEN);
                                    black_screen();
                                    calculate_card_encoding();
                                    estado = SHOW_CARD_ENCODING;
                                    print_card_encoding_screen();
                                    break;
                                }
                                redraw_show_seed_with_offset();
                            } else if (sd_status == 2) {
                                slot_row_text(SDblock_pointer, "NO SEED", ST7735_RED);
                                break;
                            } else {
                                black_screen();
                                text_at(10, 30, "SD ERROR", ST7735_RED);
                                grid_OK_back();
                                estado = END_MODE;
                                break;
                            }
                            break;
                        }

                    case BACK_BT:
                        if (main_pointer==cMAIN_OBFUS || main_pointer==cMAIN_XOR || main_pointer==cMAIN_LOAD || main_pointer==cMAIN_SSS || main_pointer==cMAIN_BIP85 || main_pointer==cMAIN_MNEM2CARD || (main_pointer == cMAIN_create && seed_pointer == cSEED_triple)){
                            transition_to_input(selinput_pointer);
                        }else if (main_pointer==cMAIN_ERASESD) { // Back to the SD CARD menu
                            black_screen();
                            print_generic_menu(menu_erase, cERASE_n_opt, erase_pointer);
                            estado = SEL_ERASE_MODE;
                        }else {
                            transition_to_main();
                        }
                        break;
                   case UP_BT:
                        if ((SDblock_pointer == 0) & (SD_page >0)){// Page down and point to slot 8
                            black_screen();
                            SDblock_pointer=cSDBLOCK_n_opt-1;
                            SD_page--;
                            sel_sd_block_screen_generic(SDblock_pointer);

                        }else if (SDblock_pointer > 0) {
                            SDblock_pointer--;
                            sel_sd_block_screen_generic(SDblock_pointer);

                        }
                        break;
                    case DOWN_BT:
                        if (SDblock_pointer == (cSDBLOCK_n_opt-1) && SD_page < cSD_WRITE_LAST_PAGE) {
                            black_screen();
                            SDblock_pointer=0;
                            SD_page++;      // Never past slot 200 (audit IND-L1)
                        }else if(SDblock_pointer < (cSDBLOCK_n_opt-1)){
                            SDblock_pointer++;
                        }

                        sel_sd_block_screen_generic(SDblock_pointer);

                        break;
                    case LEFT_BT:
                        if (SD_page > 0) {
                            SD_page--;
                            black_screen();
                            sel_sd_block_screen_generic(SDblock_pointer);
                        }
                        break;
                    case RIGHT_BT:
                        if (SD_page < cSD_WRITE_LAST_PAGE) {
                            black_screen();
                            SD_page++;
                            sel_sd_block_screen_generic(SDblock_pointer);
                        }
                        break;
                    default:
                        break;
                }
                break;
            case SEL_SD_BLOCK_WR:
                switch (pulsed_bt) {
                    case OK_BT: // Write
                        {
                            uint32_t sector = (uint32_t)(SDblock_pointer + SD_page * cSDBLOCK_n_opt);
                            if (sector == 0 || sector >= cSD_WRITE_LAST_SLOT) {
                                slot_row_text(SDblock_pointer, "READ ONLY", ST7735_RED);
                                break;
                            }
                            int marker = sd_marker_state();     // Card swapped, not initialized or not read
                            if (marker != 0) {
                                slot_row_text(SDblock_pointer, marker == 1 ? "CARD NOT INIT" : "READ ERROR", ST7735_RED);
                                break;
                            }
                            // Reinitialize the SD card if the first read fails
                            if (!sd_read_block(sector, buffer)) {
                                sd_init();
                                if (!sd_read_block(sector, buffer)) {
                                    slot_row_text(SDblock_pointer, "READ ERROR", ST7735_RED);
                                    break;
                                }
                            }
                            if (sd_slot_in_use()) {
                                memzero(buffer, sizeof(buffer));
                                print_slot_in_use((int)sector + 1, false);
                                estado = CONFIRM_SD_OVERWRITE;
                                break;
                            }
                            if (kef_sd_mode) { sd_write_kef(sector, SDblock_pointer); }
                            else { sd_write_seed(sector, SDblock_pointer); }
                        }
                        break;
                    case BACK_BT:
                        if (kef_sd_mode) {
                            kef_sd_mode = false;
                            print_kef_output_menu();
                        } else {
                            print_backup_menu();
                        }
                        break;
                    case UP_BT:
                        if ((SDblock_pointer == 0) & (SD_page >0)){// Page down and point to slot 8
                            black_screen();
                            SDblock_pointer=cSDBLOCK_n_opt-1;
                            SD_page--;
                            sel_sd_block_screen_wr(SDblock_pointer);
                        }else if (SDblock_pointer > 0) {
                            SDblock_pointer--;
                            sel_sd_block_screen_wr(SDblock_pointer);
                        }
                        break;
                    case DOWN_BT:
                        if (SDblock_pointer < (cSDBLOCK_n_opt-1)) {
                            SDblock_pointer++;
                            sel_sd_block_screen_wr(SDblock_pointer);
                        } else if (SD_page < cSD_WRITE_LAST_PAGE) {
                            black_screen();
                            SDblock_pointer=0;
                            SD_page++;
                            sel_sd_block_screen_wr(SDblock_pointer);
                        }
                        break;
                    case LEFT_BT:
                        if (SD_page > 0) {
                            black_screen();
                            SD_page--;
                            sel_sd_block_screen_wr(SDblock_pointer);
                        }
                        break;
                    case RIGHT_BT:
                        if (SD_page < cSD_WRITE_LAST_PAGE) {
                            black_screen();
                            SD_page++;
                            sel_sd_block_screen_wr(SDblock_pointer);
                        }
                        break;

                    default:
                        break;
                }
                break;
            case CONFIRM_SD_OVERWRITE:      // Overwrite a seed slot, or erase one (ERASE SECTOR)
                if (pulsed_bt == OK_BT || pulsed_bt == BACK_BT) {
                    uint32_t sector = (uint32_t)(SDblock_pointer + SD_page * cSDBLOCK_n_opt);
                    if (main_pointer == cMAIN_ERASESD) {
                        // Erased before the list is drawn again, so its row no
                        // longer says what the slot held (12W, 24W, KEF)
                        // Checked again after the question: the card may have
                        // been changed meanwhile
                        bool erased = false;
                        const char *refusal = (pulsed_bt == OK_BT) ? sd_erase_refusal() : NULL;
                        if (pulsed_bt == OK_BT && refusal == NULL) {
                            (void)memset(buffer, 0, sizeof(buffer));
                            erased = sd_write_block(sector, buffer);
                        }
                        black_screen();
                        sel_sd_block_screen_generic(SDblock_pointer);
                        estado = SEL_SD_BLOCK;
                        if (erased) { slot_row_text(SDblock_pointer, "ERASE SUCCESS", ST7735_GREEN); }
                        else if (refusal != NULL) { slot_row_text(SDblock_pointer, refusal, ST7735_RED); }
                        else if (pulsed_bt == OK_BT) { slot_row_text(SDblock_pointer, sd_row_error("ERASE ERROR"), ST7735_RED); }
                        break;
                    }
                    black_screen();
                    sel_sd_block_screen_wr(SDblock_pointer);
                    estado = SEL_SD_BLOCK_WR;
                    if (pulsed_bt == OK_BT) {
                        // The marker again after the question, as before the
                        // first write: the card may have been changed for a file
                        // card meanwhile (audit Neon AUD-M2, 2026-12-17)
                        int marker = sd_marker_state();
                        if (marker != 0) {
                            slot_row_text(SDblock_pointer, marker == 1 ? "CARD NOT INIT" : "READ ERROR", ST7735_RED);
                        } else if (kef_sd_mode) {
                            sd_write_kef(sector, SDblock_pointer);
                        } else {
                            sd_write_seed(sector, SDblock_pointer);
                        }
                    }
                }
                break;
            case SEL_SD_BLOCK_XOR:
                switch (pulsed_bt) {
                    case OK_BT:
                        {
                            int sd_status = load_and_verify_sd_slot(SDblock_pointer + SD_page * cSDBLOCK_n_opt);
                            if (sd_status == 3) {               // Encrypted slot, key not given
                                black_screen();
                                sel_sd_block_screen_generic(SDblock_pointer);
                                break;
                            }
                            if (sd_status == 0) {
                                int r = multi_input_store(cFROMSD, shares_input, share_indices, SSS_result, LEN);
                                if (r == MULTI_WRONG_SIZE) {
                                    slot_row_text(SDblock_pointer, "WRONG SIZE", ST7735_RED);
                                } else if (r == MULTI_MORE) {
                                    transition_to_input(selinput_pointer);  // Next input, any source
                                } else {
                                    multi_input_wipe(shares_input, SSS_result, LEN);
                                    black_screen();
                                    redraw_show_seed_with_offset();
                                }
                                pulsed_bt = NONE;
                                break;
                            } else if (sd_status == 2) {// Checksum error
                                slot_row_text(SDblock_pointer, "NO SEED", ST7735_RED);
                                break;
                            } else {
                                black_screen();
                                text_at(10, 30, "SD ERROR", ST7735_RED);
                                grid_OK_back();
                                estado = END_MODE;
                                break;
                            }
                            break;
                        }

                    case BACK_BT:
                        transition_to_input(selinput_pointer);  // Another source for this input
                        break;
                    case UP_BT:
                        if ((SDblock_pointer == 0) & (SD_page >0)){// Page down and point to slot 8
                            black_screen();
                            SDblock_pointer=cSDBLOCK_n_opt-1;
                            SD_page--;
                            sel_sd_block_screen_generic(SDblock_pointer);
                        }else if (SDblock_pointer > 0) {
                            SDblock_pointer--;
                            sel_sd_block_screen_generic(SDblock_pointer);
                        }
                        break;
                    case DOWN_BT:
                        if (SDblock_pointer == (cSDBLOCK_n_opt-1) && SD_page < cSD_WRITE_LAST_PAGE) {
                            black_screen();
                            SDblock_pointer=0;
                            SD_page++;      // Never past slot 200 (audit IND-L1)
                        }else if(SDblock_pointer < (cSDBLOCK_n_opt-1)){
                            SDblock_pointer++;
                        }
                        sel_sd_block_screen_generic(SDblock_pointer);
                        break;
                    case LEFT_BT:
                        if (SD_page > 0){
                            SD_page--;
                            black_screen();     // Before drawing, not after (audit IND-L1)
                            sel_sd_block_screen_generic(SDblock_pointer);
                        }
                        break;
                    case RIGHT_BT:
                        if (SD_page < cSD_WRITE_LAST_PAGE) {
                            SD_page++;
                            black_screen();
                            sel_sd_block_screen_generic(SDblock_pointer);
                        }
                        break;
                    default:
                        break;
                }
                break;
           case SEL_SD_BLOCK_MERGE:
                switch (pulsed_bt) {
                    case OK_BT:
                        {
                            // A slot that keeps its share ID gives it; an older one takes the ID chosen
                            if (sd_read_block(SDblock_pointer + SD_page * cSDBLOCK_n_opt, buffer)) {
                                uint8_t stored = sd_slot_in_use() ? sd_slot_share_id(buffer) : 0;
                                memzero(buffer, sizeof(buffer));
                                if (stored != 0 && stored != selected_share_id) {
                                    selected_share_id = stored;
                                    sel_sd_block_screen_merge(SDblock_pointer, selected_share_id);
                                }
                            }
                            if (is_share_id_already_loaded(selected_share_id, share_indices)) {
                                slot_row_text(SDblock_pointer, "ID REPEATED", ST7735_RED);
                                break;
                            }
                            int sd_status = load_and_verify_sd_slot(SDblock_pointer + SD_page * cSDBLOCK_n_opt);
                            if (sd_status == 3) {               // Encrypted slot, key not given
                                black_screen();
                                sel_sd_block_screen_merge(SDblock_pointer, selected_share_id);
                                break;
                            }
                            if (sd_status == 0) {
                                int r = multi_input_store(cFROMSD, shares_input, share_indices, SSS_result, LEN);
                                if (r == MULTI_WRONG_SIZE) {
                                    slot_row_text(SDblock_pointer, "WRONG SIZE", ST7735_RED);
                                } else if (r == MULTI_MORE) {
                                    transition_to_input(selinput_pointer);  // Next share, any source
                                } else if (r == MULTI_SHAMIR_ERROR) {
                                    multi_input_wipe(shares_input, SSS_result, LEN);
                                    black_screen();
                                    text_at(5, 39, "SHAMIR ERROR", ST7735_RED);
                                    grid_OK_back();
                                    estado = END_MODE;
                                } else {
                                    multi_input_wipe(shares_input, SSS_result, LEN);
                                    black_screen();
                                    redraw_show_seed_with_offset();
                                }
                                break;
                            } else if (sd_status == 2) {// Checksum error
                                slot_row_text(SDblock_pointer, "NO SEED FOUND", ST7735_RED);
                                break;
                            } else {
                                black_screen();
                                text_at(10, 30, "SD ERROR", ST7735_RED);
                                grid_OK_back();
                                estado = END_MODE;
                                break;
                            }
                            break;
                        }

                    case BACK_BT:
                        transition_to_input(selinput_pointer);  // Another source for this input
                        break;
                    case UP_BT:
                        if ((SDblock_pointer == 0) & (SD_page >0)){// Page down and point to slot 8
                            black_screen();
                            SDblock_pointer=cSDBLOCK_n_opt-1;
                            SD_page--;
                            sel_sd_block_screen_merge(SDblock_pointer,selected_share_id);
                        }else if (SDblock_pointer > 0) {
                            SDblock_pointer--;
                            sel_sd_block_screen_merge(SDblock_pointer,selected_share_id);
                        }
                        break;
                    case DOWN_BT:
                        if (SDblock_pointer == (cSDBLOCK_n_opt-1) && SD_page < cSD_WRITE_LAST_PAGE) {
                            black_screen();
                            SDblock_pointer=0;
                            SD_page++;      // Never past slot 200 (audit IND-L1)
                        }else if(SDblock_pointer < (cSDBLOCK_n_opt-1)){
                            SDblock_pointer++;
                        }
                        sel_sd_block_screen_merge(SDblock_pointer,selected_share_id);
                        break;
                    case LEFT_BT:// Cannot page up/down here
                        if(selected_share_id>1) {selected_share_id--; }
                        slot_row_text(SDblock_pointer, "", ST7735_RED);     // An "ID REPEATED" of the old ID
                        sel_sd_block_screen_merge(SDblock_pointer,selected_share_id);
                        break;
                    case RIGHT_BT:
                        if(selected_share_id<cN_MAX) {selected_share_id++; }
                        slot_row_text(SDblock_pointer, "", ST7735_RED);
                        sel_sd_block_screen_merge(SDblock_pointer,selected_share_id);
                        break;
                    default:
                        break;
                }
                break;
           case SEL_INPUT:
                switch (pulsed_bt) {
                    case OK_BT:
                        if (multi_input_mode()) {
                            // XOR / Shamir merge: this input from the chosen source
                            black_screen();
                            if (main_pointer == cMAIN_XOR) {
                                if (selinput_pointer == cKEYBOARD) {
                                    if (xor_merge_words_available == 0) {
                                        transition_to_size();       // The first input sets the size
                                    } else {
                                        size_pointer = multi_input_size;
                                        entropy_bits = (size_pointer == cSIZE_12) ? cENTROPY_BITS12W : cENTROPY_BITS24W;
                                            estado = WRITE_WORD;
                                            word_number = 1;
                                            lt_idx = 0;
                                            clear_string(word);
                                            found = refresh_word_input_preview(word, result, sizeof(result), &found_bool);
                                            print_word_number_top(word_number, word_number_text);
                                            print_previous_confirmed_word(word_number, word_number_text);
                                            print_keyboard_with_validation(lt_idx, found_bool, word);
                                    }
                                } else if (selinput_pointer == cFROMSD) {
                                    estado = SEL_SD_BLOCK_XOR;
                                    sel_sd_block_screen_generic(SDblock_pointer);
                                } else {
                                    show_qr_ready(SSS_K);
                                    estado = QR_SCANNING;
                                }
                            } else if (selinput_pointer == cFROMSD) {
                                // The SD list chooses the share ID too
                                sel_sd_block_screen_merge(SDblock_pointer, selected_share_id);
                                estado = SEL_SD_BLOCK_MERGE;
                            } else if (selinput_pointer == cKEYBOARD && shares_loaded == 0) {
                                transition_to_size();               // Size, then the share ID
                            } else {
                                if (selinput_pointer == cKEYBOARD) {
                                    size_pointer = multi_input_size;
                                    entropy_bits = (size_pointer == cSIZE_12) ? cENTROPY_BITS12W : cENTROPY_BITS24W;
                                }
                                print_sel_share_screen(selected_share_id);  // The share ID, then the input
                                estado = SEL_SHARE;
                            }
                            break;
                        }
                        if (selinput_pointer==cKEYBOARD){
                            black_screen();
                            if (seed_pointer == cSEED_triple && main_pointer == cMAIN_create) {
                                estado = WRITE_WORD;
                                word_number=1;
                                clear_string(word);
                                found = refresh_word_input_preview(word, result, sizeof(result), &found_bool);
                                print_word_number_top(word_number, word_number_text);
                                print_previous_confirmed_word(word_number, word_number_text);
                                print_keyboard_with_validation(lt_idx, found_bool, word);
                            } else {
                                transition_to_size();
                            }
                        } else if (selinput_pointer==cQRSCAN) {
                            black_screen();
                            if ((main_pointer==cMAIN_SSS) & (sss_pointer==cSPLIT)) {
                                // Timer entropy for the coefficients, as from the SD
                                estado = TMR_INPUT;
                                dice_x_pointer = 0;
                                dice_y_pointer = 25;
                                bit_count_dice = 0;
                                size_pointer=cSIZE_24;
                                entropy_bits = cENTROPY_BITS24W;
                                print_TMR_screen(size_pointer);
                            } else {
                                show_qr_ready(SSS_K);
                                estado = QR_SCANNING;
                            }
                        
                        } else { // cFROMSD
                            black_screen();
                            if (seed_pointer == cSEED_triple && main_pointer == cMAIN_create) {
                                transition_to_sd_block(SDblock_pointer);
                            } else if (main_pointer==cMAIN_XOR){
                                transition_to_size();
                            }else if ((main_pointer==cMAIN_SSS) & (sss_pointer==cMERGE)){
                                shares_loaded = 0;
                                sel_sd_block_screen_merge(SDblock_pointer,selected_share_id);
                                estado = SEL_SD_BLOCK_MERGE;
                            }else if ((main_pointer==cMAIN_SSS) & (sss_pointer==cSPLIT)){
                                estado = TMR_INPUT;
                                dice_x_pointer = 0;
                                dice_y_pointer = 25;
                                bit_count_dice = 0;
                                size_pointer=cSIZE_24;
                                entropy_bits = cENTROPY_BITS24W;
                                print_TMR_screen(size_pointer);
                            }else{// cMAIN_OBFUS or cMAIN_LOAD or cMAIN_BIP85 or cMAIN_MNEM2CARD
                                transition_to_sd_block(SDblock_pointer);
                            }
                        }

                        break;
                    case BACK_BT:
                        if (multi_input_mode()) { multi_input_wipe(shares_input, SSS_result, LEN); }    // Cancelled
                        if (main_pointer == cMAIN_XOR)   {
                            black_screen();
                            print_xor_menu();
                            estado = SEL_XOR;
                        }else if((main_pointer==cMAIN_SSS) & (sss_pointer==cSPLIT)){
                            black_screen();
                            print_selkn_screen(SSS_K, SSS_N, sel_K_N);
                            estado = SEL_KN;
                        }else if((main_pointer==cMAIN_SSS) & (sss_pointer==cMERGE)){
                            black_screen();
                            print_selk_screen(SSS_K);
                            estado = SEL_K;
                        }else if(main_pointer==cMAIN_OBFUS){
                            transition_to_obfus();
                        }else if (main_pointer == cMAIN_create) { 
                            transition_to_create_seed();
                        }else if (main_pointer == cMAIN_BIP85) {
                            black_screen();
                            print_child_config_screen();
                            estado = CHILD_CONFIG;
                        }else {
                            transition_to_main();
                        }
                        break;
                    case UP_BT:
                        if (selinput_pointer > 0) {
                            selinput_pointer--;
                        }
                        print_input_menu(selinput_pointer);
                        break;
                    case DOWN_BT:
                        if (selinput_pointer < (cSELINPUT_n_opt-1)) {
                            selinput_pointer++;
                        }
                        print_input_menu(selinput_pointer);
                        break;
                    case LEFT_BT:
                        break;
                    case RIGHT_BT:
                        break;
                    default:
                        break;
                }
                break;
            case SEL_SSS:
                switch (pulsed_bt) {
                    case OK_BT:
                        black_screen();
                        selected_share_id = 1;          // Not the share of a previous split (audit IND-H8)
                        if (sss_pointer==cSPLIT){
                            print_selkn_screen(SSS_K, SSS_N, sel_K_N);
                            estado = SEL_KN;
                        } else {// Merge
                            print_selk_screen(SSS_K);
                            estado = SEL_K;
                        }
                        break;
                    case BACK_BT:
                        transition_to_main();
                        break;
                    case UP_BT:
                        if (sss_pointer > 0) {
                            sss_pointer--;
                        }
                        print_generic_menu(menu_sss, cSSS_n_opt, sss_pointer);
                        break;
                    case DOWN_BT:
                        if (sss_pointer < (cSSS_n_opt-1)) {
                            sss_pointer++;
                        }
                        print_generic_menu(menu_sss, cSSS_n_opt, sss_pointer);
                        break;
                    case LEFT_BT:
                        break;
                    case RIGHT_BT:
                        break;
                    default:
                        break;
                }
                break;
           case SEL_KN:
                switch (pulsed_bt) {
                    case OK_BT:
                        transition_to_input(selinput_pointer);
                        break;
                    case BACK_BT:
                        black_screen();
                        print_generic_menu(menu_sss, cSSS_n_opt, sss_pointer);
                        estado = SEL_SSS;
                        break;
                    case UP_BT:
                    case DOWN_BT:
                        sss_kn_step(&SSS_K, &SSS_N, sel_K_N == 1, pulsed_bt == UP_BT);
                        split_n = (uint8_t)SSS_N;
                        print_selkn_screen(SSS_K, SSS_N, sel_K_N);
                        break;
                    case LEFT_BT:
                        if (sel_K_N==1) {sel_K_N=0; }
                        print_selkn_screen(SSS_K, SSS_N, sel_K_N);
                        break;
                    case RIGHT_BT:
                        if (sel_K_N==0) {sel_K_N=1; }
                        print_selkn_screen(SSS_K, SSS_N, sel_K_N);
                        break;
                    default:
                        break;
                }
                break;
           case SEL_K:
                switch (pulsed_bt) {
                    case OK_BT:
                        multi_input_wipe(shares_input, SSS_result, LEN);
                        transition_to_input(selinput_pointer);
                        break;
                    case BACK_BT:
                        black_screen();
                        print_generic_menu(menu_sss, cSSS_n_opt, sss_pointer);
                        estado = SEL_SSS;
                        break;
                    case UP_BT:
                        if (SSS_K<cK_MAX) {SSS_K++; }
                        print_selk_screen(SSS_K);
                        break;
                    case DOWN_BT:
                        if (SSS_K>2) {SSS_K--; }
                        print_selk_screen(SSS_K);
                        break;
                    case LEFT_BT:
                        break;
                    case RIGHT_BT:
                        break;
                    default:
                        break;
                }
                break;

           case SEL_SHARE:
                switch (pulsed_bt) {
                    case OK_BT:
                        if (is_share_id_already_loaded(selected_share_id, share_indices)) {
                            text_at(10, 50, "ID REPEATED", ST7735_RED);
                            break; 
                        }
                        black_screen();
                        if (selinput_pointer == cQRSCAN) {
                            show_qr_ready(SSS_K);
                            estado = QR_SCANNING;
                            break;
                        }
                        estado = WRITE_WORD;
                        word_number=1;
                        lt_idx=0;
                        clear_string(word);
                        found = refresh_word_input_preview(word, result, sizeof(result), &found_bool);
                        print_word_number_top(word_number, word_number_text);
                        print_previous_confirmed_word(word_number, word_number_text);
                        print_keyboard_with_validation(lt_idx, found_bool, word);
                        break;
                    case BACK_BT:                   // Another source for this share
                        transition_to_input(selinput_pointer);
                        break;
                    case UP_BT:
                        if (selected_share_id<cN_MAX) {selected_share_id++; }
                        print_sel_share_screen(selected_share_id);
                        break;
                    case DOWN_BT:
                        if (selected_share_id>1) {selected_share_id--; }
                        print_sel_share_screen(selected_share_id);
                        break;
                    case LEFT_BT:
                        break;
                    case RIGHT_BT:
                        break;
                    default:
                        break;
                }
                break;

            case TMR_INPUT:
                switch (pulsed_bt) {
                    case OK_BT:
                        time_now = TMR1;
                        if (main_pointer == cMAIN_create) {
                            // STOPWATCH seed (audit L4): the timer runs from the same clock as
                            // the loop that reads it, so a sample is not 16 random bits. Each
                            // one counts as 8 (twice the presses) and the seed is the SHA-256
                            // of all of them, which spreads their randomness over every bit
                            int target = (size_pointer == cSIZE_12) ? 128 : 256;
                            sha256_update(&stopwatch_ctx, (const BYTE *)&time_now, sizeof(time_now));
                            bit_count_dice += 8;
                            last_input_len = 0;
                            if (bit_count_dice >= target) {
                                uint8_t hash[SHA256_BLOCK_SIZE];
                                sha256_final(&stopwatch_ctx, hash);
                                memzero(data_array_256b, sizeof(data_array_256b));
                                (void)memcpy(data_array_256b, hash, (size_t)target / 8u);
                                memzero(hash, sizeof(hash));
                                memzero(&stopwatch_ctx, sizeof(stopwatch_ctx));
                            }
                        } else {
                            last_input_len = 16;
                            for (int i = 15; i >= 0; i--) {
                                int bit_i = (int)((time_now >> i) & 1u);
                                set_bit(data_array_256b, bit_count_dice, bit_i);
                                bit_count_dice+=1;
                            }
                        }
                        draw_hex16(dice_x_pointer, dice_y_pointer, time_now, 1, ST7735_WHITE, ST7735_BLACK, 1);
                        dice_xy_pointer_line_adjust();
                        if (check_dice_count_end()){
                            if (main_pointer==cMAIN_SSS){ // This time was used to fill the coefficients
                                if (selinput_pointer == cQRSCAN) {
                                    black_screen();
                                    show_qr_ready(SSS_K);
                                    estado = QR_SCANNING;
                                } else {
                                    transition_to_sd_block(SDblock_pointer);
                                }
                            }
                            break;
                        }

                        update_dice_bit_count_display(bit_count_dice);

                        break;
                    case BACK_BT:           // Leaves, and nothing of the stops is kept (SR-OPR-001)
                        memzero(&stopwatch_ctx, sizeof(stopwatch_ctx));
                        memzero(data_array_256b, sizeof(data_array_256b));
                        time_now = 0;
                        bit_count_dice = 0;
                        last_input_len = 0;
                        if (main_pointer == cMAIN_SSS) { transition_to_input(selinput_pointer); }
                        else { transition_to_size(); }
                        break;
                    case UP_BT:
                    case DOWN_BT:
                    case LEFT_BT:
                    case RIGHT_BT:
                        break;
                    default:
                        break;
                }
                break;
            case ROLL_DICE1:  /////  ROLL DICE or COIN /////////////
                switch (pulsed_bt) {
                    case OK_BT:
                        if (seed_pointer == cSEED_dice) { entropy_key("11", 2); }
                        break;
                    case BACK_BT:
                        if (seed_pointer == cSEED_dice) {
                            dice_back_key();
                        } else if (seed_pointer == cSEED_coin) {
                            if (bit_count_dice > 0) {
                                bit_count_dice--;
                                set_bit(data_array_256b, bit_count_dice, 0);
                                last_input_len = 0; // Clear purple highlight on delete
                                refresh_entropy_screen();
                                if (bit_count_dice == 0) { grid_del_back_label(false); }
                            } else {
                                transition_to_size();   // Nothing entered: back to the size
                            }
                        }
                        break;
                    case UP_BT:
                        if (seed_pointer == cSEED_dice) { entropy_key("10", 2); }
                        break;
                    case DOWN_BT:
                        if (seed_pointer == cSEED_dice) { entropy_key("1", 1); }
                        break;
                    case LEFT_BT:
                        entropy_key("0", 1);
                        break;
                    case RIGHT_BT:
                        if (seed_pointer == cSEED_dice) { entropy_key("00", 2); }
                        else { entropy_key("1", 1); }   // Coin: tail
                        break;
                    default:
                        break;
                }
                break;
            case DICE_STRING_INPUT:
                switch (pulsed_bt) {
                    case OK_BT: {
                        int target = (size_pointer == cSIZE_12) ? c12_rolls : c24_rolls;
                        int len = strlen(dice_string_buf);
                        
                        if (dice_input_idx < 6) {
                            if (len < char_hash_limit-1) {
                                char new_char = '1' + dice_input_idx;
                                // 1. Add to buffer
                                add_char_dice(dice_string_buf, dice_input_idx + 1, char_hash_limit);
                                // 2. Delta update: draw the new character on screen
                                update_dice_string_char(len, new_char, false);
                                // 3. Update the counter
                                print_dice_string_counter(len + 1, target);
                                // 4. Refresh keyboard to update DONE color if target is reached
                                print_dice_string_keyboard(dice_input_idx, len + 1, target);
                            }
                        } else if (dice_input_idx == 6) {
                            if (len >= target && !entropy_check_ok(dice_string_buf, (uint32_t)len)) {
                                entropy_discard();          // REDO
                            } else if (len >= target) {
                                // If Keystone standard (0-5 format) is selected, substitute '6' for '0'
                                if (hash_mode_pointer == 1) { 
                                    for (int i = 0; i < len; i++) {
                                        if (dice_string_buf[i] == '6') {
                                            dice_string_buf[i] = '0';
                                        }
                                    }
                                }
                                
                                // Hash the full string input
                                BYTE hash[SHA256_BLOCK_SIZE];
                                SHA256_CTX ctx;
                                sha256_init(&ctx);
                                sha256_update(&ctx, (BYTE*)dice_string_buf, len);
                                sha256_final(&ctx, hash);
                                
                                // Feed hash output to the main entropy storage
                                for (int i = 0; i < 32; i++) {
                                    data_array_256b[i] = hash[i];
                                }
                                // main() never returns: stack_wipe() does not reach its variables
                                memzero(hash, sizeof(hash));
                                memzero(&ctx, sizeof(ctx));
                                bit_count_dice = (size_pointer == cSIZE_12) ? 128 : 256;
                                
                                black_screen();
                                print_checksum_screen();
                                estado = SHOW_CHECKSUM_DETAILS;
                            }
                        }
                        break;
                    }
                    case BACK_BT: {
                        int target = (size_pointer == cSIZE_12) ? c12_rolls : c24_rolls;
                        int len = strlen(dice_string_buf);
                        
                        if (len > 0) {
                            // 1. Delta update: erase the last character from the screen
                            update_dice_string_char(len - 1, ' ', true);
                            // 2. Delete from buffer
                            remove_last_char(dice_string_buf);
                            // 3. Update the counter
                            print_dice_string_counter(len - 1, target);
                            
                            // Prevent cursor from being stuck on DONE if length falls below target
                            if (len - 1 < target && dice_input_idx == 6) {
                                dice_input_idx = 5;
                            }
                            print_dice_string_keyboard(dice_input_idx, len - 1, target);
                            
                        } else {
                            transition_to_size();
                        }
                        break;
                    }
                    case LEFT_BT: {
                        int target = (size_pointer == cSIZE_12) ? c12_rolls : c24_rolls;
                        int len = strlen(dice_string_buf);
                        if (dice_input_idx > 0) {
                            dice_input_idx--;
                        } else {
                            dice_input_idx = (len >= target) ? 6 : 5;
                        }
                        print_dice_string_keyboard(dice_input_idx, len, target);
                        break;
                    }
                    case RIGHT_BT: {
                        int target = (size_pointer == cSIZE_12) ? c12_rolls : c24_rolls;
                        int len = strlen(dice_string_buf);
                        int max_idx = (len >= target) ? 6 : 5;
                        if (dice_input_idx < max_idx) {
                            dice_input_idx++;
                        } else {
                            dice_input_idx = 0;
                        }
                        print_dice_string_keyboard(dice_input_idx, len, target);
                        break;
                    }
                    case UP_BT:
                    case DOWN_BT:
                        break;
                    default:
                        break;
                }
                break;
            case CARD_INPUT:
                switch (pulsed_bt) {
                    case OK_BT:
                        if (append_selected_card_entropy()) {
                            if (!check_dice_count_end()) {
                                print_card_input_screen();
                            }
                        } else {
                            print_card_input_screen();
                        }
                        break;
                    case BACK_BT:
                        if (card_history_count > 0) {
                            remove_last_card_entropy();
                            print_card_input_screen();
                        } else {
                            transition_to_size();
                        }
                        break;
                    case UP_BT:
                        if (card_field_pointer == 0) {
                            card_rank_pointer++;
                            if (card_rank_pointer > 12) {
                                card_rank_pointer = 0;
                            }
                        } else {
                            card_suit_pointer++;
                            if (card_suit_pointer > 3) {
                                card_suit_pointer = 0;
                            }
                        }
                        print_card_input_screen();
                        break;
                    case DOWN_BT:
                        if (card_field_pointer == 0) {
                            card_rank_pointer--;
                            if (card_rank_pointer < 0) {
                                card_rank_pointer = 12;
                            }
                        } else {
                            card_suit_pointer--;
                            if (card_suit_pointer < 0) {
                                card_suit_pointer = 3;
                            }
                        }
                        print_card_input_screen();
                        break;
                    case LEFT_BT:
                        card_field_pointer = 0;
                        print_card_input_screen();
                        break;
                    case RIGHT_BT:
                        card_field_pointer = 1;
                        print_card_input_screen();
                        break;
                    default:
                        break;
                }
                break;
            case WRITE_WORD:
                switch (pulsed_bt) {
                    case OK_BT:
                       if (lt_idx < 26){
                           bool valid_letters[26];
                           get_valid_next_letters(word, valid_letters);
                           if (valid_letters[lt_idx]) {
                               add_char(word, lt_idx, 32);
                               found = refresh_word_input_preview(word, result, sizeof(result), &found_bool);

                               lt_idx = get_nearest_valid_key(lt_idx, word, found_bool);

                               print_keyboard_with_validation(lt_idx, found_bool, word);
                           }
                       } else if(lt_idx==26){
                            if (found != NULL){
                                if (capturing_xor_word) {
                                    // Save the word index and move to SD/Keyboard selection
                                    obfus_xor_word_idx = find_word_index(found);
                                    capturing_xor_word = false; // Release the hijack
                                    clear_string(word);
                                    found_bool = false;
                                    transition_to_input(selinput_pointer);
                                    break;
                                }
                                // Store the bits
                                write_11bit_value(data_array_256b, word_number,  find_word_index(found));
                                clear_string(word);
                                found_bool= false;

                                if (word_number > (entropy_bits / 11)) { // All words are already entered
                                    black_screen();
                                    if (main_pointer == cMAIN_create && seed_pointer == cSEED_triple) {
                                        estado = PROCESS_TRIPLE;
                                        break;
                                    }
                                    if (main_pointer == cMAIN_RECOVER) {   // Any checksum: SEED RECOVERY looks for the right words
                                        recovery_run();
                                        stack_wipe();      // Its dead frames held words and candidates
                                        break;
                                    }
                                    if (main_pointer !=cMAIN_create) { // Check checksum
                                        if(!matches_last_word_checksum(data_array_256b,result,size_pointer)){
                                            if ((main_pointer==cMAIN_XOR) || ((main_pointer==cMAIN_SSS) & (sss_pointer==cMERGE))) {
                                                show_word_list_retry_error();
                                                estado = WORD_LIST_ERROR;
                                            } else {
                                                black_screen();
                                                text_at(10,10, INCORRECT_MSG, ST7735_RED);
                                                grid_OK_back();
                                                estado = END_MODE;
                                            }
                                            break;
                                        }
                                    }
                                    
                                    if (main_pointer == cMAIN_MNEM2CARD) {
                                        calculate_card_encoding();
                                        estado = SHOW_CARD_ENCODING;
                                        print_card_encoding_screen();
                                        break;
                                    }
                                    
                                    if (main_pointer==cMAIN_OBFUS) {
                                        apply_obfuscation();
                                    } else if ((main_pointer==cMAIN_SSS) & (sss_pointer==cSPLIT)){
                                        expand_sss_coefficients();
                                        sss_split_kofm(data_array_256b /* c0 */,
                                            coeffs, SSS_K /* k threshold */,
                                            LEN,
                                            cN_MAX /* total shares */, // Always kept at max capacity
                                            shares);
                                        split_select_share(shares);

                                    } else if (multi_input_mode()) {
                                        int r = multi_input_store(cKEYBOARD, shares_input, share_indices, SSS_result, LEN);
                                        if (r == MULTI_MORE) {
                                            transition_to_input(selinput_pointer);  // Next input, any source
                                            break;
                                        }
                                        if (r != MULTI_DONE) {
                                            black_screen();
                                            text_at(10, 39, (r == MULTI_WRONG_SIZE) ? "SIZE DIFFERS FROM 1ST" : "SHAMIR ERROR",
                                                     ST7735_RED);
                                            multi_input_wipe(shares_input, SSS_result, LEN);
                                            grid_OK_back();
                                            estado = END_MODE;
                                            break;
                                        }
                                        multi_input_wipe(shares_input, SSS_result, LEN);
                                        redraw_show_seed_with_offset();
                                        break;
                                    } else if (main_pointer==cMAIN_BIP85) {
                                        black_screen();
                                        text_lines(20, 50, 15, "COMPUTING CHILD\nMNEMONIC...", ST7735_CYAN);
                                        estado = PROCESS_BIP85;
                                        break;
                                    }

                                    if (main_pointer == cMAIN_create) {
                                        print_checksum_screen();
                                        estado = SHOW_CHECKSUM_DETAILS;
                                        break;
                                    }

                                    // Finally show the full result for non-create paths
                                    redraw_show_seed_with_offset();
                                    break;
                                }

                                // More words remain after confirming this one.
                                word_number +=1;
                                // Reset the word buffer before entering the next word.
                                lt_idx=0;
                                found = refresh_word_input_preview(word, result, sizeof(result), &found_bool);
                                print_word_number_top(word_number, word_number_text);
                                print_previous_confirmed_word(word_number, word_number_text);
                                print_keyboard_with_validation(lt_idx, found_bool, word);
                            }
                        }
                        break;
                    case BACK_BT:
                        if (capturing_xor_word && (strlen(word) == 0)) {
                            // Abort and return to obfuscation menu
                            capturing_xor_word = false; 
                            transition_to_obfus();
                            break;
                        } else if ((strlen(word) == 0) & (word_number == 1)) {
                            // Nothing left to delete: back where the word entry was opened from
                            memzero(data_array_256b, sizeof(data_array_256b));
                            found_bool = false;
                            lt_idx = 0;
                            if ((main_pointer == cMAIN_SSS) & (sss_pointer == cMERGE)) {
                                black_screen();
                                print_sel_share_screen(selected_share_id);
                                estado = SEL_SHARE;
                            } else if ((main_pointer == cMAIN_XOR && xor_merge_words_available > 0) ||
                                       (main_pointer == cMAIN_create && seed_pointer == cSEED_triple)) {
                                transition_to_input(selinput_pointer);
                            } else {
                                transition_to_size();
                            }
                            break;
                        } else if ((strlen(word) == 0) & (word_number > 1)) { // Go back one word
                            const char *saved_word;
                            word_number-=1;
                            clear_string(word);
                            saved_word = get_confirmed_word_from_entropy(data_array_256b, word_number);
                            if (saved_word != NULL) {
                                int i = 0;
                                while (i < 31 && saved_word[i] != '\0') {
                                    word[i] = saved_word[i];
                                    i++;
                                }
                                word[i] = '\0';
                                word[31] = '\0';
                            }
                            found = refresh_word_input_preview(word, result, sizeof(result), &found_bool);
                            print_word_number_top(word_number, word_number_text);
                            print_previous_confirmed_word(word_number, word_number_text);
                            lt_idx=0;
                            print_keyboard_with_validation(lt_idx, found_bool, word);

                        }else{ // Normal backspace
                            remove_last_char(word);
                            found = refresh_word_input_preview(word, result, sizeof(result), &found_bool);
                            print_keyboard_with_validation(lt_idx, found_bool, word);
                        }
                        break;
                    case UP_BT:
                        update_keyboard_selection(&lt_idx, -9, word, found_bool, word_number, word_number_text);
                        break;
                    case DOWN_BT:
                        update_keyboard_selection(&lt_idx, 9, word, found_bool, word_number, word_number_text);
                        break;
                    case LEFT_BT:
                        update_keyboard_selection(&lt_idx, -1, word, found_bool, word_number, word_number_text);
                        break;
                    case RIGHT_BT:
                        update_keyboard_selection(&lt_idx, 1, word, found_bool, word_number, word_number_text);
                        break;
                    default:
                        break;
                }
                break;
            case SHOW_CHECKSUM_DETAILS:
                switch (pulsed_bt) {
                    case OK_BT:
                        redraw_show_seed_with_offset();
                        break;
                    case BACK_BT:
                    case UP_BT:
                    case DOWN_BT:
                    case LEFT_BT:
                    case RIGHT_BT:
                        break;
                    default:
                        break;
                }
                break;
            case PRECOMPUTE_BIP84:
                // A new passphrase: the multisig keys of the old one go (audit IND-H11)
                if (bip84_qr_return_to_menu) { ms_keys_wipe(); }
                // Perform the heavy calculation (shows progress bar)
                precompute_bip84_account();
                
                if (bip84_qr_return_to_menu) {
                    // Returning from Passphrase edit, go back to BIP84 menu
                    bip84_qr_return_to_menu = false;
                    black_screen();
                    print_bip84_menu();
                } else {
                    // Initial seed load, show the words screen
                    redraw_show_seed_with_offset(); 
                }
                
                // Flush any accidental button presses made while waiting
                pulsed_bt = NONE;
                break;
            case SHOW_SEED:
                switch (pulsed_bt) {
                    case OK_BT:
                        show_seed_load();
                        pulsed_bt = NONE;
                        break;
                    case BACK_BT:                   // Unload the seed, after confirmation
                        unload_from_menu = false;
                        print_unload_confirm();
                        estado = CONFIRM_UNLOAD;
                        break;
                    case UP_BT:
                        if ((main_pointer==cMAIN_SSS) & (sss_pointer==cSPLIT) & (selected_share_id>1)){ // Shamir split: show previous share
                            selected_share_id--;
                            split_select_share(shares);
                            redraw_show_seed_with_offset();
                        } else if (main_pointer == cMAIN_create && seed_pointer == cSEED_triple) {
                            if (triple_view_state > 0) {
                                triple_view_state--;
                                refresh_triple_view();
                            }
                        }
                        break;
                    case DOWN_BT:
                        if ((main_pointer==cMAIN_SSS) & (sss_pointer==cSPLIT) &(selected_share_id<(SSS_N))){ // Shamir split: show next share
                            selected_share_id++;
                            split_select_share(shares);
                            redraw_show_seed_with_offset();
                        } else if (main_pointer == cMAIN_create && seed_pointer == cSEED_triple) {
                            if (triple_view_state < 2) {
                                triple_view_state++;
                                refresh_triple_view();
                            }
                        }
                        break;
                    case LEFT_BT:
                        print_backup_menu();
                        break;
                    case RIGHT_BT:                  // LOAD
                        show_seed_load();
                        pulsed_bt = NONE;
                        break;
                    default:
                        break;
                }
                break;
            case SHOW_SEED_MENU:
                switch (pulsed_bt) {
                    case OK_BT:
                        if (bip84_option() == cBIP84_PASSPHRASE) {
                            print_passphrase_menu();
                        } else if(bip84_option() == cBIP84_SIGN) {
                            sign_menu_descriptor = false;
                            psbt_inspect_only = false;
                            black_screen();
                            print_sign_menu();
                        } else if (bip84_option() == cBIP84_CONFIG) {
                            config_run();
                            black_screen();
                            print_bip84_menu();
                            pulsed_bt = NONE;   // Ignore keys pressed during the derivation
                        } else if (bip84_option() == cBIP84_ADDRESSES) {
                            if (bip84_multisig_mode) { address_menu_pointer = address_menu_first(); }
                            black_screen();
                            print_address_menu();
                        } else if (bip84_option() == cBIP84_DERIVE) {
                            if (derive_menu_run()) {         // BIP85 CHILD SEED
                                derive_from_wallet = true;
                                black_screen();
                                print_child_config_screen();
                                estado = CHILD_CONFIG;
                            } else {
                                black_screen();
                                print_bip84_menu();
                            }
                            pulsed_bt = NONE;
                        } else if (bip84_option() == cBIP84_UNLOAD) {
                            unload_from_menu = true;
                            print_unload_confirm();
                            estado = CONFIRM_UNLOAD;
                        } else if (bip84_option() == cBIP84_VAULT) {
                            vault_run();
                            black_screen();
                            print_bip84_menu();
                            pulsed_bt = NONE;
                        } else {
                            print_bip84_info_screen();
                        }
                        break;
                    case BACK_BT:
                        redraw_show_seed_with_offset();
                        break;
                    case UP_BT:                     // Circular: from the first to the last
                        bip84_menu_pointer = (bip84_menu_pointer > 0) ? bip84_menu_pointer - 1 : bip84_option_count() - 1;
                        print_bip84_menu();
                        break;
                    case DOWN_BT:                   // and from the last to the first
                        bip84_menu_pointer = (bip84_menu_pointer < bip84_option_count() - 1) ? bip84_menu_pointer + 1 : 0;
                        print_bip84_menu();
                        break;
                    default:
                        break;
                }
                break;
            case SIGN_MENU:
                switch (pulsed_bt) {
                    case OK_BT:
                        if (sign_menu_descriptor) {
                            if (sign_menu_pointer == cSIGN_QR) {
                                import_descriptor_from_qr();
                            } else if (sign_menu_pointer == cSIGN_SD) {
                                import_descriptor_from_sd();
                            } else {
                                (void)vault_pick_descriptor();
                            }
                        } else if (sign_menu_pointer == cSIGN_QR) {
                            scan_ur_animated_qr();
                        } else {
                            load_psbt_from_sd();
                        }
                        black_screen();
                        print_sign_menu();
                        pulsed_bt = NONE;
                        break;
                    case BACK_BT:
                        if (psbt_inspect_only) {         // REVIEW PSBT came from TOOLS
                            psbt_inspect_only = false;
                            black_screen();
                            print_generic_menu(menu_tools, cTOOLS_n_opt, tools_pointer);
                            estado = TOOLS_MENU;
                            break;
                        }
                        black_screen();
                        if (sign_menu_descriptor) {      // IMPORT DESCRIPTOR came from ADDRESSES
                            address_menu_pointer = address_menu_first();
                            print_address_menu();
                            break;
                        }
                        print_bip84_menu();
                        break;
                    case UP_BT:
                        if (sign_menu_pointer > 0) {
                            sign_menu_pointer--;
                        }
                        print_sign_menu();
                        break;
                    case DOWN_BT:
                        if (sign_menu_pointer < (sign_menu_count() - 1)) {
                            sign_menu_pointer++;
                        }
                        print_sign_menu();
                        break;
                    default:
                        break;
                }
                break;
            case ADDRESS_MENU:
                switch (pulsed_bt) {
                    case OK_BT:
                        if (address_option() == cADDRESS_IMPORT) {
                            // Cosigner xpubs, so multisig addresses and change can be
                            // verified: the same FROM QR / FROM SD menu as SIGN
                            sign_menu_descriptor = true;
                            psbt_inspect_only = false;
                            black_screen();
                            print_sign_menu();
                            break;
                        }
                        if (address_option() == cADDRESS_SCAN) {
                            scan_next_index = 0;            // No "+20" before a scan
                            print_address_scan_screen();
                            estado = ADDRESS_SCAN;
                            break;
                        }
                        if (address_option() == cADDRESS_EXPORT) {
                            export_descriptor();
                            black_screen();
                            print_address_menu();
                            break;
                        }
                        estado = SHOW_BIP84_INFO;
                        print_bip84_info_screen();      // Receive or change, from address 0 on
                        break;
                    case BACK_BT:
                        black_screen();
                        print_bip84_menu();
                        break;
                    case UP_BT:
                        if (address_menu_pointer > address_menu_first()) { address_menu_pointer--; }
                        print_address_menu();
                        break;
                    case DOWN_BT:
                        if (address_menu_pointer < address_count() - 1) { address_menu_pointer++; }
                        print_address_menu();
                        break;
                    default:
                        break;
                }
                break;
            case ADDRESS_SCAN:
                switch (pulsed_bt) {
                    case OK_BT:
                        check_scanned_address();
                        pulsed_bt = NONE;
                        break;
                    case RIGHT_BT:                  // +20: the next indexes, after a miss
                        if (scan_next_index > 0) { search_scanned_address(scan_next_index); }
                        pulsed_bt = NONE;
                        break;
                    case BACK_BT:
                        black_screen();
                        print_address_menu();
                        break;
                    default:
                        break;
                }
                break;
            case SHOW_BIP84_INFO:
                switch (pulsed_bt) {
                    case OK_BT: 
                        {
                            if (bip84_option() == cBIP84_XPUB) {
                                // FAST PATH: Draw QR directly from cache without recalculating
                                // ur:crypto-account with fingerprint and origin path
                                xpub_qr_ur = false;
                                show_account_qr();
                                bip84_qr_return_to_info = true;
                                estado = SHOW_QRSEED;
                            } else if (bip84_option() == cBIP84_ADDRESSES) {
                                const char *address = shown_address((uint32_t)address_menu_pointer, *address_index());
                                if (address) {
                                    black_screen();
                                    white_screen();
                                    draw_url_qr((char *)address);
                                    bip84_qr_return_to_info = true;
                                    estado = SHOW_QRSEED;
                                }
                            }
                        }
                        break;
                    case BACK_BT:
                        black_screen();
                        if (bip84_option() == cBIP84_ADDRESSES) {
                            print_address_menu();       // Back to RECEIVE / CHANGE
                        } else {
                            print_bip84_menu();
                        }
                        break;
                    case UP_BT:
                        if (bip84_option() == cBIP84_ADDRESSES) {
                            if (*address_index() > 0u) {
                                (*address_index())--;
                            }
                            print_bip84_info_screen();
                        }
                        break;
                    case DOWN_BT:
                        if (bip84_option() == cBIP84_ADDRESSES) {
                            if (*address_index() < 0xFFFFu) { (*address_index())++; }
                            print_bip84_info_screen();
                        }
                        break;
                    case LEFT_BT:                   // The other format: XPUB <-> ZPUB (YPUB)
                        if (bip84_option() == cBIP84_XPUB && !single_xpub_only()) {
                            bip84_extended_key_page = !bip84_extended_key_page;
                            print_bip84_info_screen();
                        }
                        break;
                    case RIGHT_BT:                  // The account key file on the SD card
                        if (bip84_option() == cBIP84_XPUB) {
                            save_account_file();
                            print_bip84_info_screen();
                        }
                        break;
                    default:
                        break;
                }
                break;
           case SHOW_QRSEED:
                switch (pulsed_bt) {
                    case OK_BT:
                        break;
                    case BACK_BT:
                        if (bip84_qr_return_to_info) {
                            bip84_qr_return_to_info = false;
                            print_bip84_info_screen();
                            break;
                        }
                        if (bip84_qr_return_to_menu) {
                            bip84_qr_return_to_menu = false;
                            black_screen();
                            print_bip84_menu();
                            break;
                        }
                        redraw_show_seed_with_offset();
                        break;
                    case UP_BT:
                    case DOWN_BT:
                        break;
                    case LEFT_BT:
                    case RIGHT_BT:
                        if (bip84_qr_return_to_info) {
                            if (bip84_option() == cBIP84_XPUB) {    // TEXT <-> UR
                                xpub_qr_ur = !xpub_qr_ur;
                                show_account_qr();
                            }
                            break;
                        }
                        if (pulsed_bt == RIGHT_BT) { break; }
                        if (bip84_qr_return_to_menu) {
                            bip84_qr_return_to_menu = false;
                            black_screen();
                            print_bip84_menu();
                            break;
                        }
                        redraw_show_seed_with_offset();
                        break;
                    default:
                        break;
                }
                break;
            case SHOW_CARD_ENCODING:
                switch (pulsed_bt) {
                    case UP_BT:
                        if (card_view_page > 0) {
                            card_view_page--;
                            print_card_encoding_screen();
                        }
                        break;
                    case DOWN_BT:
                        if ((card_view_page + 1) * 32 < card_sequence_len) {
                            card_view_page++;
                            print_card_encoding_screen();
                        }
                        break;
                    case BACK_BT:
                        transition_to_input(selinput_pointer);
                        break;
                    default:
                        break;
                }
                break;
            case WORD_LIST_ERROR:
                if (pulsed_bt != NONE) {
                    reset_current_word_list_buffer();
                    word_number=1;
                    lt_idx=0;
                    clear_string(word);
                    black_screen();
                    found = refresh_word_input_preview(word, result, sizeof(result), &found_bool);
                    print_word_number_top(word_number, word_number_text);
                    print_previous_confirmed_word(word_number, word_number_text);
                    print_keyboard_with_validation(lt_idx, found_bool, word);
                    estado = WRITE_WORD;
                }
                break;
            case PROCESS_BIP85:
                print_derive_info(process_bip85_derivation());
                estado = BIP85_RESULT;
                break;
            case BIP85_RESULT:
                if (pulsed_bt == OK_BT) { redraw_show_seed_with_offset(); }
                else if (pulsed_bt == BACK_BT) { transition_to_main(); }    // Wipes the child, not seen yet
                break;
            case PROCESS_TRIPLE: {
                black_screen();
                text_lines(20, 50, 15, "COMPUTING TRIPLE\nMNEMONIC...", ST7735_CYAN);
                
                triple_search(data_array_256b);

                // Back up the full 24-word generated entropy
                for(int i=0; i<36; i++) { triple_backup_256b[i] = data_array_256b[i]; }

                black_screen();
                print_triple_checksum(12);
                estado = SHOW_TRIPLE_CHKSUM_12;
                break;
            }

            case SHOW_TRIPLE_CHKSUM_12:
                switch (pulsed_bt) {
                    case OK_BT:
                        black_screen();
                        print_triple_checksum(24);
                        estado = SHOW_TRIPLE_CHKSUM_24;
                        break;
                    default:
                        break;
                }
                break;

            case SHOW_TRIPLE_CHKSUM_24:
                switch (pulsed_bt) {
                    case OK_BT:
                        triple_view_state = 0;
                        refresh_triple_view();
                        break;
                    default:
                        break;
                }
                break;
            case OBFUS_QR_VIEW:
                switch (pulsed_bt) {
                    case OK_BT:
                        break;
                    case BACK_BT:
                        transition_to_obfus();
                        break;
                    default:
                        break;
                }
                break;
            case SEL_SETTINGS:
                switch (pulsed_bt) {
                    case OK_BT:
                        if (settings_pointer == cSETTINGS_SEEDQR) {
                            if (!seedqr_enabled) {
                                print_seedqr_warning("ON");         // OFF -> ON: warning first
                                estado = WARNING_SEEDQR;
                            } else {
                                ask_setting_change();               // ON -> OFF
                            }
                        }
                        else if (settings_pointer == cSETTINGS_SDWRITE) {
                            if (!sdwrite_enabled) {
                                print_sd_warning("ON");             // OFF -> ON: warning first
                                estado = WARNING_SD_SETTING;
                            } else {
                                ask_setting_change();               // ON -> OFF
                            }
                        }
                        else if (settings_pointer == cSETTINGS_PREVTX) {
                            if (!prevtx_optional) {
                                print_prevtx_warning();             // OFF -> ON: warning first
                                estado = WARNING_SD_SETTING;        // Same keys as the SD warning
                            } else {
                                ask_setting_change();               // ON -> OFF
                            }
                        }
                        else if (settings_pointer == cSETTINGS_DECOY || settings_pointer == cSETTINGS_STOPWATCH) {
                            ask_setting_change();
                        }
                    else if (settings_pointer == cSETTINGS_SEED) {
                        settings_pointer = cSETTINGS_SEED_FIRST;   // Opens SEED SETTINGS
                        black_screen();
                        print_settings_screen(settings_pointer);
                    }
                    else if (settings_pointer == cSETTINGS_IDLE) {
                        idle_setting_run();
                    }
                    else if (settings_pointer == cSETTINGS_KEF) {
                        kef_setting_run();
                    }
                    else if (settings_pointer == cSETTINGS_MCU_SERIAL) {
                        print_mcu_serial_screen();
                        estado = SHOW_MCU_SERIAL;
                    }
                    else if (settings_pointer == cSETTINGS_UPDATE_FW) {
                        // Call the warning screen instead of resetting immediately
                        print_update_fw_warning();
                        estado = WARNING_UPDATE_FW;
                    }
                    break;
                case BACK_BT:
                    if (settings_pointer >= cSETTINGS_SEED_FIRST) {    // SEED SETTINGS back to SETTINGS
                        settings_pointer = cSETTINGS_SEED;
                        black_screen();
                        print_settings_screen(settings_pointer);
                    } else {
                        transition_to_main();
                    }
                    break;
                case UP_BT:                     // Circular within the list on screen
                case DOWN_BT: {
                    int first = (settings_pointer >= cSETTINGS_SEED_FIRST) ? cSETTINGS_SEED_FIRST : 0;
                    int n = first ? cSETTINGS_SEED_n : cSETTINGS_n_opt;
                    settings_pointer = first + (settings_pointer - first + ((pulsed_bt == UP_BT) ? n - 1 : 1)) % n;
                    print_settings_screen(settings_pointer);
                    break;
                }
                default:
                    break;
            }
            break;

            case WARNING_SEEDQR:
            if (pulsed_bt == OK_BT) {
                ask_setting_change();
            } else if (pulsed_bt == BACK_BT) {
                black_screen();
                print_settings_screen(settings_pointer);
                estado = SEL_SETTINGS;
            }
            break;
            case WARNING_SEEDQR_VIEW:
            if (pulsed_bt == OK_BT) {
                warned_seedqr = true;
                show_seedqr();
            } else if (pulsed_bt == BACK_BT) {
                print_backup_menu();
            }
            break;
            case WARNING_SD_SETTING:
            if (pulsed_bt == OK_BT) {
                ask_setting_change();
            } else if (pulsed_bt == BACK_BT) {
                black_screen();
                print_settings_screen(settings_pointer);
                estado = SEL_SETTINGS;
            }
            break;
            case DERIVE_RESULT:
                if (pulsed_bt == OK_BT) {
                    draw_child_words();
                    estado = DERIVE_WORDS;
                } else if (pulsed_bt == BACK_BT) {
                    memzero(derive_child, sizeof(derive_child));
                    derive_from_wallet = false;
                    black_screen();
                    print_bip84_menu();
                }
                break;
            case DERIVE_WORDS:
                if (pulsed_bt == OK_BT) {           // LOAD: the child becomes the seed on screen
                    (void)memset(data_array_256b, 0, 36);
                    (void)memcpy(data_array_256b, derive_child, 16 + bip85_size * 16);
                    memzero(derive_child, sizeof(derive_child));
                    size_pointer = bip85_size;
                    memzero(bip84_passphrase, sizeof(bip84_passphrase));    // The child has none
                    wallet_keys_wipe();             // The parent's keys: it cannot be gone back to
                    derive_from_wallet = false;
                    main_pointer = cMAIN_BIP85;
                    redraw_show_seed_with_offset();
                } else if (pulsed_bt == BACK_BT) {
                    memzero(derive_child, sizeof(derive_child));
                    derive_from_wallet = false;
                    black_screen();
                    print_bip84_menu();
                }
                break;
            case BACKUP_MENU:
                switch (pulsed_bt) {
                    case OK_BT:
                        if (backup_pointer == cBACKUP_VERIFY) {
                            if (transcript_verify(false) == VERIFY_OK) { transcript_mark_done(); }
                            print_backup_menu();
                            pulsed_bt = NONE;
                        } else if (backup_pointer == cBACKUP_KEF) {
                            // Not blocked by the SEEDQR or UNENCRYPTED SD SAVE settings: it is encrypted
                            if (kef_export_run()) {
                                char *text = kef_text();
                                (void)strncpy(text, (const char *)buffer, KEF_TEXT_CAP - 1);
                                text[KEF_TEXT_CAP - 1] = '\0';
                                memzero(buffer, sizeof(buffer));
                                kef_out_pointer = 0;
                                print_kef_output_menu();
                            } else {
                                print_backup_menu();
                            }
                            pulsed_bt = NONE;
                        } else if (backup_pointer == cBACKUP_SD) {
                            if (!sdwrite_enabled) {
                                print_blocked("UNENCRYPTED SD SAVE OFF", "SETTINGS TURNS IT ON;", "OR USE ENCRYPTED (KEF)");
                                estado = BACKUP_BLOCKED;
                            } else if (warned_sd) {
                                open_sd_slots(SDblock_pointer);
                            } else {
                                print_sd_warning("NEXT");
                                estado = WARNING_SD;
                            }
                        } else {
                            backup_compact = (backup_pointer == cBACKUP_COMPACT);
                            if (!seedqr_enabled) {
                                print_blocked("SEEDQR IS OFF", "TURN IT ON IN SETTINGS >", "SEED SETTINGS > SEEDQR");
                                estado = BACKUP_BLOCKED;
                            } else {
                                if (warned_seedqr) {
                                    show_seedqr();                  // Accepted once in this session
                                } else {
                                    print_seedqr_warning("SHOW");
                                    estado = WARNING_SEEDQR_VIEW;
                                }
                            }
                        }
                        break;
                    case BACK_BT:
                        redraw_show_seed_with_offset();
                        break;
                    case UP_BT:
                        if (backup_pointer > 0) { backup_pointer--; }
                        draw_backup_menu();
                        break;
                    case DOWN_BT:
                        if (backup_pointer < (cBACKUP_n_opt - 1)) { backup_pointer++; }
                        draw_backup_menu();
                        break;
                    default:
                        break;
                }
                break;
            case BACKUP_BLOCKED:
                if (pulsed_bt == OK_BT || pulsed_bt == BACK_BT) {
                    if (kef_sd_mode) {              // From SAVE TO SD CARD of an encrypted seed
                        kef_sd_mode = false;
                        print_kef_output_menu();
                    } else {
                        print_backup_menu();
                    }
                }
                break;
            case KEF_OUTPUT:
                if (pulsed_bt == UP_BT || pulsed_bt == DOWN_BT) {
                    kef_out_pointer ^= 1;
                    print_titled_menu(KEF_TITLE, menu_kef_out, 2, kef_out_pointer);
                } else if (pulsed_bt == OK_BT && kef_out_pointer == 0) {
                    (void)strcpy((char *)buffer, kef_text());
                    qr_view_text = true;
                    qr_from_eff = false;
                    qr_from_kef = true;
                    qr_tile = -1;
                    redraw_qr();
                    estado = VIEW_QR;
                } else if (pulsed_bt == OK_BT) {
                    kef_sd_mode = true;             // The same slot list as the XOR backup
                    open_sd_slots(SDblock_pointer);
                } else if (pulsed_bt == BACK_BT) {
                    kef_output_leave();
                }
                break;
            case WARNING_FORMAT:
                if (pulsed_bt == OK_BT) {
                    uint8_t id = opsec_menu_ids[opsec_pointer];
                    warned_format |= (uint8_t)(1u << format_kind(id));
                    main_pointer = id;
                    estado = MAIN_RUN;
                } else if (pulsed_bt == BACK_BT) {
                    black_screen();
                    print_generic_menu(menu_opsec, cOPSEC_n_opt, opsec_pointer);
                    estado = OPSEC_MENU;
                }
                break;
            case WARNING_SD:
                if (pulsed_bt == OK_BT) {
                    warned_sd = true;
                    open_sd_slots(SDblock_pointer);
                } else if (pulsed_bt == BACK_BT) {
                    print_backup_menu();
                }
                break;
            case VIEW_QR:                       // Full screen QR: OK zooms, arrows move between tiles
                switch (pulsed_bt) {
                    case OK_BT:
                        qr_tile = (qr_tile < 0) ? 0 : -1;
                        redraw_qr();
                        break;
                    case BACK_BT:
                        if (qr_tile >= 0) {
                            qr_tile = -1;
                            redraw_qr();
                        } else if (qr_from_eff) {
                            print_eff_result();     // Back to the password
                        } else if (qr_from_kef) {
                            qr_from_kef = false;
                            qr_view_text = false;
                            memzero(buffer, sizeof(buffer));
                            print_kef_output_menu();    // SAVE TO SD CARD is still offered
                        } else if (qr_view_text) {
                            text_qr_edit();         // Back to the text, to correct it
                        } else {
                            print_backup_menu();
                        }
                        break;
                    case LEFT_BT:
                    case RIGHT_BT:
                    case UP_BT:
                    case DOWN_BT:
                        if (qr_tile < 0 && pulsed_bt == RIGHT_BT && qr_tiles > 1) {
                            qr_tile = 0;            // RIGHT zooms too, as OK (the screen says "ZOOM" with an arrow)
                            redraw_qr();
                        } else if (qr_tile >= 0 && qr_tiles > 0) {
                            int tx = qr_tile % qr_tiles, ty = qr_tile / qr_tiles;
                            int moved = qr_tile;
                            if (pulsed_bt == LEFT_BT && tx > 0) { tx--; }
                            else if (pulsed_bt == RIGHT_BT && tx < qr_tiles - 1) { tx++; }
                            else if (pulsed_bt == UP_BT && ty > 0) { ty--; }
                            else if (pulsed_bt == DOWN_BT && ty < qr_tiles - 1) { ty++; }
                            qr_tile = ty * qr_tiles + tx;
                            if (qr_tile != moved) { redraw_qr(); }
                        }
                        break;
                    default:
                        break;
                }
                break;
            case WARNING_TEXTQR:
                if (pulsed_bt == OK_BT) {
                    redraw_qr();
                    estado = VIEW_QR;
                } else if (pulsed_bt == BACK_BT) {
                    text_qr_edit();
                }
                break;
            case PASSPHRASE_MENU:
                switch (pulsed_bt) {
                    case OK_BT:
                        if (passphrase_pointer == cPASS_KEYBOARD) {
                            // Open text editor on a copy. Returns true if user selects SAVE
                            if (edit_bip39_passphrase()) {
                                // Invalidate cache to force a new derivation with the passphrase
                                bip84_account_cached = false;
                                ms_account_cached = false;
                                black_screen();
                                bip84_qr_return_to_menu = true;
                                estado = PRECOMPUTE_BIP84; // Will recalculate and show progress bar
                            } else {
                                print_passphrase_menu();    // Cancelled: the passphrase is unchanged
                            }
                        } else if (passphrase_pointer == cPASS_QR) {
                            reader_open(true);
                        } else if (vault_pick_passphrase()) {   // FROM VAULT
                            bip84_account_cached = false;   // Derive again with the new passphrase
                            ms_account_cached = false;
                            black_screen();
                            bip84_qr_return_to_menu = true;
                            estado = PRECOMPUTE_BIP84;
                        } else {
                            print_passphrase_menu();
                        }
                        pulsed_bt = NONE;
                        break;
                    case BACK_BT:
                        black_screen();
                        print_bip84_menu();
                        break;
                    case UP_BT:
                        if (passphrase_pointer > 0) { passphrase_pointer--; }
                        print_generic_menu(menu_passphrase, cPASS_n_opt, passphrase_pointer);
                        break;
                    case DOWN_BT:
                        if (passphrase_pointer < (cPASS_n_opt - 1)) { passphrase_pointer++; }
                        print_generic_menu(menu_passphrase, cPASS_n_opt, passphrase_pointer);
                        break;
                    default:
                        break;
                }
                break;
            case EFF_CONFIG:
            case EFF_ROLL:
                if (pulsed_bt != NONE) {
                    eff_step_t r = eff_key_press(pulsed_bt);
                    if (r == EFF_LEFT) {
                        black_screen();
                        print_generic_menu(menu_tools, cTOOLS_n_opt, tools_pointer);
                        estado = TOOLS_MENU;
                    } else if (r == EFF_FINISHED) {
                        eff_build_result((char *)buffer);
                        print_eff_result();
                    } else {
                        estado = eff_rolling ? EFF_ROLL : EFF_CONFIG;
                    }
                }
                break;
            case EFF_RESULT:
                if (pulsed_bt == OK_BT) {
                    qr_view_text = true;            // The text is in buffer
                    qr_from_eff = true;
                    qr_tile = -1;
                    redraw_qr();
                    estado = VIEW_QR;
                } else if (pulsed_bt == BACK_BT) {
                    eff_wipe();
                    memzero(buffer, sizeof(buffer));    // The password text
                    qr_from_eff = false;
                    black_screen();
                    print_generic_menu(menu_tools, cTOOLS_n_opt, tools_pointer);
                    estado = TOOLS_MENU;
                }
                break;
            case QR_READER:
                switch (pulsed_bt) {
                    case OK_BT:
                        if (reader_passphrase && reader_page >= 0 && reader_passphrase_ok()) {
                            // USE: the text read becomes the passphrase, the keys are derived again
                            memzero(bip84_passphrase, sizeof(bip84_passphrase));
                            (void)memcpy(bip84_passphrase, reader_data, (size_t)reader_len);
                            reader_wipe();
                            reader_passphrase = false;
                            bip84_account_cached = false;
                            ms_account_cached = false;
                            black_screen();
                            bip84_qr_return_to_menu = true;
                            estado = PRECOMPUTE_BIP84;
                            break;
                        }
                        reader_scan();
                        pulsed_bt = NONE;
                        break;
                    case BACK_BT:
                        reader_wipe();
                        if (reader_passphrase) {
                            reader_passphrase = false;
                            print_passphrase_menu();
                            break;
                        }
                        black_screen();
                        print_generic_menu(menu_tools, cTOOLS_n_opt, tools_pointer);
                        estado = TOOLS_MENU;
                        break;
                    case UP_BT:
                        if (reader_len > 0 && reader_page > 0) {
                            reader_page--;
                            print_reader_screen();
                        }
                        break;
                    case DOWN_BT:
                        if (reader_len > 0 && reader_page < reader_pages() - 1) {
                            reader_page++;
                            print_reader_screen();
                        }
                        break;
                    default:
                        break;
                }
                break;
            case CONFIRM_SETTING:
            if (pulsed_bt == OK_BT) {
                black_screen();
                if (settings_save(setting_pending)) {
                    decoy_enabled = (setting_pending & SETTING_DECOY_OFF) == 0;
                    stopwatch_enabled = (setting_pending & SETTING_STOPWATCH_OFF) == 0;
                    prevtx_optional = (setting_pending & SETTING_PREVTX_OFF) == 0;
                    seedqr_enabled = (setting_pending & SETTING_SEEDQR_OFF) == 0;
                    sdwrite_enabled = (setting_pending & SETTING_SDWRITE_OFF) == 0;
                    idle_option = idle_from_flags((uint8_t)setting_pending);
                    kef_steps = kef_steps_from(setting_pending);
                    text_at(5, 50, "SETTING SAVED", ST7735_GREEN);
                    delay_ms(800);
                    black_screen();
                    print_settings_screen(settings_pointer);
                    estado = SEL_SETTINGS;
                } else {
                    text_at(5, 40, "SETTING NOT SAVED", ST7735_RED);
                    text_at(5, 52, "FLASH WRITE FAILED", ST7735_WHITE);
                    grid_OK_only();
                    estado = SETTING_FAILED;
                }
                pulsed_bt = NONE;
            } else if (pulsed_bt == BACK_BT) {
                black_screen();
                print_settings_screen(settings_pointer);
                estado = SEL_SETTINGS;
            }
            break;
            case SETTING_FAILED:
            if (pulsed_bt == OK_BT) {                
                black_screen();
                print_settings_screen(settings_pointer);
                estado = SEL_SETTINGS;
            }
            break;
            case SHOW_MCU_SERIAL:
#if GM861_SETUP_TEST
                if (pulsed_bt == RIGHT_BT) {            // Test build: the zone bit dump
                    gm861_dump_run();
                    print_mcu_serial_screen();
                    break;
                }
#endif
                if (pulsed_bt == OK_BT || pulsed_bt == BACK_BT) {
                    black_screen();
                    print_settings_screen(settings_pointer);
                    estado = SEL_SETTINGS;
                }
                break;
                
            case WARNING_UPDATE_FW:
                switch (pulsed_bt) {
                    case OK_BT:
                        // Trigger Bootloader Update Sequence. A software reset keeps
                        // the RAM: nothing secret may be left in it
                        secrets_wipe();
                        stack_wipe();
                        black_screen();
                        text_lines(20, 50, 15, "REBOOTING TO\nBOOTLOADER...", ST7735_CYAN);
                        
                        delay_ms(1000);
                        // The card keeps its power: left as the bootloader expects it
                        if (sd_crc_on) { (void)sd_set_crc(false); }
                        
                        // 1. Write the magic word to the predefined RAM address
                        *UPDATE_FLAG_ADDR = MAGIC_WORD_UPDATE;
                        
                        // 2. Unlock system sequence to allow software reset
                        SYSKEY = 0x00000000;
                        SYSKEY = 0xAA996655U;
                        SYSKEY = 0x556699AA;
                        
                        // 3. Trigger Software Reset
                        RSWRSTSET = _RSWRST_SWRST_MASK;
                        unsigned int dummy = RSWRST; 
                        (void)dummy;                 
                        
                        while(1) {; } 
                        break;
                        
                    case BACK_BT:
                        // Cancel and return to settings menu
                        black_screen();
                        print_settings_screen(settings_pointer);
                        estado = SEL_SETTINGS;
                        break;
                    default:
                        break;
                }
                break;
                
            case QR_SCANNING:
                switch (pulsed_bt) {
                    case OK_BT: {
                        rectan(10, 30, 159, 37, BLACK);
                        text_at(10, 30, "SCANNING...", ST7735_CYAN);

                        // Into the fountain buffer: a stack copy would outlive the seed.
                        // Every byte kept: a Compact SeedQR is binary.
                        uint32_t rx_cap;
                        uint8_t *rx_buf = fountain_scratch_buffer(&rx_cap);
                        if (rx_cap > 2048) { rx_cap = 2048; }
                        int got = qr_read_raw(rx_buf, rx_cap, true);
                        if (got == 0 && BT1 == 0) {     // BACK while waiting: it leaves when released
                            memzero(rx_buf, rx_cap);
                            black_screen();
                            show_qr_ready(SSS_K);
                            break;
                        }
                        int rx_len = (got > 0) ? got : 0;

                        bool success = false;
                        //char str_buf[8]; 


                        // Draw Total RX Length
                        //text_at(0, 0, "RX LEN:", ST7735_WHITE);
                        //u16_to_str((unsigned int)rx_len, str_buf);
                        //text_at(45, 0, str_buf, ST7735_WHITE);

                        // 4. Analyze data if we received anything
                        if (rx_len > 0) {
                            int data_start = 0;
                            int payload_len = rx_len - data_start;

                            // Draw Payload Length
                            //text_at(0, 10, "PAY LEN:", ST7735_WHITE);
                            //u16_to_str((unsigned int)payload_len, str_buf);
                            //text_at(50, 10, str_buf, ST7735_WHITE);

                            // Draw ONLY the header/echo
                            //text_at(0, 20, "HDR:", ST7735_YELLOW);
                            //int cur_x = 25;
                            //for (int i = 0; i < data_start; i++) {
                            //    u16_to_hex4((uint16_t)rx_buf[i], str_buf);
                                // Skip the first two '00' chars from u16_to_hex4 output
                            //    text_at(cur_x, 20, &str_buf[2], ST7735_YELLOW);
                            //    cur_x += 14; 
                            //}

                            if (payload_len > 0) {
                                //text_at(0, 30, "PAY:", ST7735_CYAN);

                                //cur_x = 25;
                                //int cur_y = 30;

                                // Loop through ALL payload bytes and print them with screen wrapping
                                //for (int i = 0; i < payload_len; i++) {
                                //    u16_to_hex4((uint16_t)rx_buf[data_start + i], str_buf);
                                    // Skip the first two '00' chars
                                //    text_at(cur_x, cur_y, &str_buf[2], ST7735_CYAN);

                                //    cur_x += 14; 

                                    // Screen wrap logic for 160px screen width
                                //    if (cur_x > 140) { 
                                //        cur_x = 25;
                                //        cur_y += 10;
                                //    }
                                //}

                                // Move Y cursor down after payload printing is done
                                //cur_y += 12;

                                // Bytes the scanner may have changed: never a seed (a
                                // Compact SeedQR would load another one, with no error)
                                bool unsafe = qr_bytes_unsafe(&rx_buf[data_start], payload_len);
                                // Execute validation
                                kef_load_t kef_result = unsafe ? KEF_LOAD_NOT_KEF :
                                                        kef_load_from_qr((const char *)&rx_buf[data_start], payload_len);
                                if (kef_result == KEF_LOAD_CANCELLED) {
                                    memzero(rx_buf, rx_cap);
                                    black_screen();
                                    show_qr_ready(SSS_K);
                                    pulsed_bt = NONE;
                                    break;
                                }
                                bool valid_res = !unsafe && (kef_result == KEF_LOAD_OK ||
                                                             validate_and_load_qr(&rx_buf[data_start], payload_len));

                                // Print validation result
                                //text_at(0, cur_y, "VAL RES:", ST7735_WHITE);
                                if (valid_res) {
                                    text_at(10, 40, "OK!", ST7735_GREEN);
                                    delay_ms(500); 
                                    entropy_bits = (size_pointer == cSIZE_12) ? cENTROPY_BITS12W : cENTROPY_BITS24W;
                                    success = true;

                                    // The seed goes through the same step as one typed or
                                    // read from the SD for the function that asked for it
                                    if (main_pointer == cMAIN_create && seed_pointer == cSEED_triple) {
                                        if (size_pointer != cSIZE_24) {
                                            text_at(10, 40, "TRIPLE NEEDS 24 WORDS", ST7735_RED);
                                            success = false;
                                        } else {
                                            black_screen();
                                            estado = PROCESS_TRIPLE;
                                        }
                                    } else if (main_pointer == cMAIN_MNEM2CARD) {
                                        black_screen();
                                        calculate_card_encoding();
                                        estado = SHOW_CARD_ENCODING;
                                        print_card_encoding_screen();
                                    } else if (main_pointer == cMAIN_BIP85) {
                                        black_screen();
                                        text_lines(30, 30, 15, "COMPUTING CHILD\nMNEMONIC...", ST7735_CYAN);
                                        estado = PROCESS_BIP85;
                                    } else if (main_pointer == cMAIN_OBFUS) {
                                        apply_obfuscation();
                                        redraw_show_seed_with_offset();
                                    } else if ((main_pointer==cMAIN_SSS) & (sss_pointer==cSPLIT)) {
                                        expand_sss_coefficients();
                                        sss_split_kofm(data_array_256b, coeffs, SSS_K, LEN, cN_MAX, shares);
                                        split_select_share(shares);
                                        redraw_show_seed_with_offset();
                                    } else if (multi_input_mode()) {
                                        int r = multi_input_store(cQRSCAN, shares_input, share_indices, SSS_result, LEN);
                                        if (r == MULTI_WRONG_SIZE) {
                                            text_at(10, 40, "SIZE DIFFERS FROM 1ST", ST7735_RED);
                                            success = false;            // Scan another one
                                        } else if (r == MULTI_MORE) {
                                            transition_to_input(selinput_pointer);  // Next input, any source
                                        } else if (r == MULTI_SHAMIR_ERROR) {
                                            multi_input_wipe(shares_input, SSS_result, LEN);
                                            black_screen();
                                            text_at(10, 39, "SHAMIR ERROR", ST7735_RED);
                                            grid_OK_back();
                                            estado = END_MODE;
                                        } else {
                                            multi_input_wipe(shares_input, SSS_result, LEN);
                                            redraw_show_seed_with_offset();
                                        }
                                    } else {
                                        redraw_show_seed_with_offset();
                                    }
                                } else if (unsafe) {
                                    text_lines(10, 40, 10, "SCANNER CHANGES BYTES\nUSE A STANDARD SEEDQR", ST7735_RED);
                                } else {
                                    text_at(10, 40, qr_refusal ? qr_refusal : "NO SEED OR BAD CHECKSUM", ST7735_RED);
                                }
                            } else {
                                text_at(10, 40, "NO QR DETECTED", ST7735_RED);
                            }
                        } else {
                            text_at(10, 40, (got < 0) ? "QR TOO LONG OR DATA LOST" : "NO QR DETECTED", ST7735_RED);
                        }

                        memzero(rx_buf, rx_cap);             // The QR text: the seed, in clear
                        // The reason stays 3 s, alone: "SCANNING..." is over, and the
                        // key grid goes too, since no key is read meanwhile
                        if (!success) {
                            rectan(10, 30, 159, 37, BLACK);
                            rectan(GRID_X, 105, GRID_X + 90, 125, BLACK);
                            delay_ms(3000);
                            black_screen();
                            show_qr_ready(SSS_K);
                        }
                        break;
                    }
                    case BACK_BT:
                        transition_to_input(selinput_pointer);
                        break;
                    default:
                        break;
                }
                break;
            case END_MODE:
                switch (pulsed_bt) {
                    case OK_BT:
                    case BACK_BT:
                        transition_to_main();
                        break;
                    default:
                        break;
                }
                break;
            default:
                break;
        }
        
        pulsed_bt = NONE; // Global clear at the end of the tick
    }

    /* Execution should not come here during normal operation */

    return ( EXIT_FAILURE );
}


/*******************************************************************************
 End of File
*/