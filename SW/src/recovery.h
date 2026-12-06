// SEED RECOVERY (TOOLS): finds a BIP39 seed typed with one wrong word or two
// words in the wrong order, checked against an address known to belong to it.
// No UI and no SD here: main.c draws the screens. Host test in
// ../test/recovery/.
#ifndef RECOVERY_H
#define RECOVERY_H

#include <stdint.h>
#include <stdbool.h>
#include "kdf.h"

#define RECOVERY_MAX_WORDS 24
#define RECOVERY_SCAN_COUNT 20      // Receive 0..19 when the index is not known

// Script types, in the order of SCRIPT_* in main.c (LEGACY, NESTED, NATIVE, TAPROOT)
#define REC_P2PKH       0           // 1... (m/44')
#define REC_P2SH_P2WPKH 1           // 3... (m/49')
#define REC_P2WPKH      2           // bc1q... (m/84')
#define REC_P2TR        3           // bc1p... (m/86')

// Refusals of recovery_parse_address()
#define REC_ERR_NOT_ADDRESS (-1)    // Not a valid bitcoin address (or its checksum is wrong)
#define REC_ERR_MULTISIG    (-2)    // bc1q of 32 bytes: P2WSH, a multisig wallet
#define REC_ERR_TYPE        (-3)    // Another witness version or length

// What the address pays to: the 20 byte key hash (script hash for 3...) or
// the 32 byte taproot output key
typedef struct {
    uint8_t type;                   // REC_*
    bool testnet;
    uint8_t len;                    // 20 or 32
    uint8_t prog[32];
} rec_target_t;

// Phases of the search, in this order
#define REC_TYPED   0               // The words as typed
#define REC_SWAP    1               // Two words swapped
#define REC_SIMILAR 2               // One word replaced by one with the same first letter
#define REC_ANY     3               // One word replaced by any other
#define REC_DONE    4

typedef struct {
    uint8_t n;                      // 12 or 24 words
    uint8_t phase;                  // Next candidate's phase
    uint8_t a, b;                   // Swap a < b, or the position being replaced (a)
    uint16_t w;                     // Next word to put at a
    uint16_t lo, hi;                // Words with the first letter of the typed word at a
    uint32_t done, total;           // Candidates looked at (checksum or not), of all
    // The candidate last returned: its phase and positions
    uint8_t kind, pos1, pos2;
} rec_iter_t;

// Word index -> text, from the firmware's word list (main.c / the test)
const char *get_word(int index);

// Filters 'text' in place (printable characters only), takes the address out of
// a "bitcoin:" URI and checks it. Returns the start of the address in text,
// with *err 0, or NULL with *err a REC_ERR_*.
char *recovery_parse_address(char *text, rec_target_t *t, int *err);

// The n word indexes of a BIP39 bit string (11 bits each, most significant first)
void recovery_unpack(const uint8_t *packed, uint8_t n, uint16_t *words);

// The entropy of n words (16 or 32 bytes) into ent; true if their checksum is right
bool recovery_entropy(const uint16_t *words, uint8_t n, uint8_t ent[32]);

void recovery_iter_init(rec_iter_t *it, uint8_t n);

// The next candidate whose checksum is right, into cand (n words) and ent;
// it->kind, pos1, pos2 say what changed. False when every one was tried.
bool recovery_next(rec_iter_t *it, const uint16_t *typed, uint16_t *cand, uint8_t ent[32]);

// Does the candidate give the address: the BIP39 seed of its words and the
// passphrase, m/purpose'/coin'/account'/chain/index of the target's script
// type and network; chain < 0: receive 0..RECOVERY_SCAN_COUNT-1. 'cb' is the
// PBKDF2 progress and is also called between addresses; false from it stops.
// Returns 1 (found, *found_index set), 0 (not this one) or -1 (stopped).
int recovery_test(const uint16_t *cand, uint8_t n, const char *passphrase, const rec_target_t *t,
                  uint32_t account, int chain, uint32_t index, kdf_progress_t cb, uint32_t *found_index);

// Hash160 (RIPEMD160 of SHA256), in main.c (the host tests bring their own)
void recovery_hash160(const uint8_t *data, uint32_t len, uint8_t out[20]);

#endif // RECOVERY_H
