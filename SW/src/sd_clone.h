/*******************************************************************************
 * Project:     SeedMate
 * File:        sd_clone.h
 *
 * Summary:
 *   SD CARD > CLONE SEED CARD: copies the seed slots and the vault of a seed
 *   card to another card, through the RAM, in as many passes as they need. No
 *   UI, so it can be tested on a host (test/sdclone/). The original is only
 *   read. main.c asks for the cards and shows what is going on.
 ******************************************************************************/

#ifndef SD_CLONE_H
#define SD_CLONE_H

#include <stdint.h>
#include <stdbool.h>
#include "vault.h"

#define SD_CLONE_SLOTS      200u        // Sectors 0..199: seed slots 1..200
#define SD_CLONE_MARKER     2047u       // Marker of a seed card (cSD_MARKER_SECTOR)
#define SD_CLONE_END        2047u       // No more sectors to copy

typedef enum {
    SD_CLONE_OK = 0,
    SD_CLONE_READ,                      // The card in the slot does not read
    SD_CLONE_WRITE,                     // It does not take a write, or does not read it back
    SD_CLONE_OTHER                      // Its content is not the one of the card scanned
} sd_clone_result_t;

// Lives at the start of a work block; the rest of the block (data) holds the
// sectors of the pass: sector number and length (2 bytes each, big endian) and
// the sector without the zeros at its end
typedef struct {
    // Found by sd_clone_scan()
    uint16_t seeds;                     // Seed slots in use
    uint16_t plain;                     // Those not encrypted
    uint16_t damaged;                   // Slots of an initialized card with something that is not a seed
    uint16_t records;                   // Vault records in use
    bool map_damaged;                   // There is a vault, but neither its header nor the copy is valid
    bool unfinished;                    // The card is itself a copy that was not finished
    uint16_t passes_seeds;              // Passes needed for the seeds, and for everything
    uint16_t passes_all;
    // Set by the caller before the first sd_clone_load()
    bool with_vault;
    uint8_t id[VAULT_ID_LEN];           // New vault_id: of the copy, and of its marker while it is not finished
    uint32_t counter[2];                // First write_counter (high, low) of the empty vault of a copy of seeds only
    // State of the copy
    bool erased;                        // Its first 1 MB is already zero
    uint16_t from;                      // First sector not written yet; SD_CLONE_END: all written
    uint16_t upto;                      // First sector after the ones in data
    uint32_t used, cap;                 // Bytes of data
    uint8_t slots[SD_CLONE_SLOTS / 8u]; // Bit n: sector n holds a seed
    uint8_t header[VAULT_HDR_BITMAP + VAULT_BITMAP_LEN];
    uint8_t hash[2][32];                // SHA-256 of the seed slots, and of the records, with their sector numbers
    uint8_t *data;                      // The rest of the block, after this struct
} sd_clone_t;

// Provided by main.c (and by the mock cards of the host test)
extern uint8_t buffer[512];
bool sd_init(void);
bool sd_read_block(uint32_t sector, uint8_t *buffer);
bool sd_write_block(uint32_t sector, const uint8_t *buffer);
bool sd_sector_is_seed(void);           // The sector in buffer
bool sd_sector_is_kef(const uint8_t *b);
void sd_marker_build(uint8_t *b);
void sd_clone_progress(const char *step, uint32_t done, uint32_t total);

// Looks at the card in the slot: what there is to copy and how many passes it
// takes with a work block of 'size' bytes
sd_clone_result_t sd_clone_scan(sd_clone_t *c, uint32_t size);

// Original in the slot: reads all that is copied, checks that it is what the
// scan saw and keeps the sectors of this pass. Can be repeated
sd_clone_result_t sd_clone_load(sd_clone_t *c);

// The copy: marks the card in the slot as an unfinished copy (not a seed card)
sd_clone_result_t sd_clone_mark(const sd_clone_t *c);

// Whether the card in the slot is that unfinished copy
bool sd_clone_is_copy(const sd_clone_t *c);

// Copy in the slot: zeroes its first 1 MB (first pass) and writes the sectors
// of the pass, each read back. Can be repeated if it fails
sd_clone_result_t sd_clone_write(sd_clone_t *c);

// Copy in the slot, every sector written: its vault header, everything read
// again and compared with the original (SD_CLONE_OTHER if it differs), and the
// marker of a seed card, last. Can be repeated after a read or write error
sd_clone_result_t sd_clone_finish(sd_clone_t *c);

#endif // SD_CLONE_H
