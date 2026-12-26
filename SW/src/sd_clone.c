/*******************************************************************************
 * Project:     SeedMate
 * File:        sd_clone.c
 *
 * Summary:
 *   Copy of a seed card (see sd_clone.h). Every card is told by its content:
 *   the original by the hash of what is copied, the copy by a marker of its
 *   own in the sector of the seed card marker, replaced by the real one only
 *   when all of it was read again and compared, so a copy that was stopped is
 *   never taken for a seed card.
 ******************************************************************************/

#include <string.h>
#include "sd_clone.h"
#include "sha256.h"
#include "memzero.h"

#define ENTRY_HEAD  4u                  // Sector number and length
#define COPY_MAGIC  "SEEDCOPY"
#define COPY_MAGIC_LEN 8u

typedef enum { WALK_SCAN, WALK_LOAD, WALK_CHECK } walk_t;

// A card just put in may miss its first start, so a read is tried again after another
static bool card_read(uint32_t sector) {
    return sd_read_block(sector, buffer) || (sd_init() && sd_read_block(sector, buffer));
}

// Bytes of the sector in buffer up to its last one that is not zero
static uint32_t sector_length(void) {
    uint32_t n = sizeof(buffer);
    while (n > 0 && buffer[n - 1u] == 0) { n--; }
    return n;
}

static bool slot_test(const sd_clone_t *c, uint32_t sector) {
    return (c->slots[sector >> 3] & (1u << (sector & 7u))) != 0;
}

// The sector in buffer kept for this pass; false if it does not fit any more
static bool keep_sector(sd_clone_t *c, uint32_t sector, uint32_t len) {
    if (len > c->cap - ENTRY_HEAD || c->used > c->cap - ENTRY_HEAD - len) { return false; }
    uint8_t *p = &c->data[c->used];
    p[0] = (uint8_t)(sector >> 8);
    p[1] = (uint8_t)sector;
    p[2] = (uint8_t)(len >> 8);
    p[3] = (uint8_t)len;
    (void)memcpy(&p[ENTRY_HEAD], buffer, len);
    c->used += ENTRY_HEAD + len;
    return true;
}

// Hash of what was read, kept by the scan and compared by the other walks
static bool hash_done(sd_clone_t *c, SHA256_CTX *ctx, uint32_t part, bool scan) {
    uint8_t hash[32];
    sha256_final(ctx, hash);
    if (scan) { (void)memcpy(c->hash[part], hash, sizeof(hash)); }
    return memcmp(c->hash[part], hash, sizeof(hash)) == 0;
}

// Reads the seed slots (part 0) and, with the vault, its records (part 1), and
// hashes them. SCAN: finds the seeds and counts the passes. LOAD: keeps the
// sectors from c->from on that fit. LOAD and CHECK (the copy) compare the hashes
// with those of the scan
static sd_clone_result_t walk(sd_clone_t *c, walk_t mode, const char *step) {
    SHA256_CTX ctx;
    const uint32_t parts = c->with_vault ? 2u : 1u;
    const uint32_t total = SD_CLONE_SLOTS + (c->with_vault ? c->records : 0u);
    uint32_t done = 0, fill = 0, passes = 1;
    bool marker = false, full = false, same = true;

    if (mode == WALK_SCAN) {
        if (!card_read(SD_CLONE_MARKER)) { return SD_CLONE_READ; }
        marker = vault_io_marker_valid(buffer);
        c->unfinished = memcmp(buffer, COPY_MAGIC, COPY_MAGIC_LEN) == 0;
    }
    for (uint32_t part = 0; part < parts && same; part++) {
        const bool slot = part == 0;
        const uint32_t end = slot ? SD_CLONE_SLOTS : (VAULT_LAST_SECTOR + 1u);
        sha256_init(&ctx);
        for (uint32_t sector = slot ? 0u : VAULT_FIRST_SECTOR; sector < end && same; sector++) {
            if (!slot && !vault_bitmap_test(&c->header[VAULT_HDR_BITMAP], (uint16_t)sector)) { continue; }
            sd_clone_progress(step, done, total);
            done++;
            if (slot && mode != WALK_SCAN && !slot_test(c, sector)) { continue; }
            if (!card_read(sector)) {
                memzero(&ctx, sizeof(ctx));
                return SD_CLONE_READ;
            }
            const uint32_t len = sector_length();
            if (slot && mode == WALK_SCAN && sd_sector_is_seed()) {
                c->slots[sector >> 3] |= (uint8_t)(1u << (sector & 7u));
                c->seeds++;
                if (!sd_sector_is_kef(buffer)) { c->plain++; }
            }
            if (slot && !slot_test(c, sector)) {    // Not a seed: not copied
                if (len > 0 && marker) { c->damaged++; }
                continue;
            }
            const uint8_t number[2] = {(uint8_t)(sector >> 8), (uint8_t)sector};
            sha256_update(&ctx, number, sizeof(number));
            sha256_update(&ctx, buffer, sizeof(buffer));
            if (mode == WALK_SCAN) {
                if (fill + ENTRY_HEAD + len > c->cap) {
                    passes++;
                    fill = 0;
                }
                fill += ENTRY_HEAD + len;
            }
            if (mode == WALK_LOAD && !full && sector >= c->from && !keep_sector(c, sector, len)) {
                full = true;
                c->upto = (uint16_t)sector;
            }
        }
        same = same && hash_done(c, &ctx, part, mode == WALK_SCAN);
        if (mode == WALK_SCAN && slot) { c->passes_seeds = (uint16_t)passes; }
    }
    if (mode == WALK_SCAN) { c->passes_all = (uint16_t)passes; }
    memzero(&ctx, sizeof(ctx));
    sd_clone_progress(step, total, total);
    return same ? SD_CLONE_OK : SD_CLONE_OTHER;
}

sd_clone_result_t sd_clone_scan(sd_clone_t *c, uint32_t size) {
    memzero(c, size);
    c->cap = size - (uint32_t)sizeof(*c);
    c->data = (uint8_t *)&c[1];
    vault_status_t v = vault_open(buffer, NULL);    // Leaves the header, or its copy, in buffer
    vault_close();
    if (v == VAULT_ERR_READ) { return SD_CLONE_READ; }
    if (v == VAULT_OK) {
        (void)memcpy(c->header, buffer, sizeof(c->header));
        c->records = vault_bitmap_count(&c->header[VAULT_HDR_BITMAP]);
    } else {
        c->map_damaged = memcmp(buffer, "SMVAULT", 7) == 0;
        if (!card_read(VAULT_HEADER_SECTOR)) { return SD_CLONE_READ; }
        c->map_damaged = c->map_damaged || memcmp(buffer, "SMVAULT", 7) == 0;
    }
    c->with_vault = c->records > 0;
    sd_clone_result_t r = walk(c, WALK_SCAN, "READING THE CARD");
    memzero(buffer, sizeof(buffer));
    return r;
}

sd_clone_result_t sd_clone_load(sd_clone_t *c) {
    c->used = 0;
    c->upto = SD_CLONE_END;
    sd_clone_result_t r = walk(c, WALK_LOAD, "READING THE ORIGINAL");
    memzero(buffer, sizeof(buffer));
    if (r != SD_CLONE_OK) {                         // Another card, or part of one: nothing of it is used
        c->used = 0;
        memzero(c->data, c->cap);
    }
    return r;
}

static void copy_marker_build(const sd_clone_t *c) {
    memzero(buffer, sizeof(buffer));
    (void)memcpy(buffer, COPY_MAGIC, COPY_MAGIC_LEN);
    (void)memcpy(&buffer[COPY_MAGIC_LEN], c->id, VAULT_ID_LEN);
}

bool sd_clone_is_copy(const sd_clone_t *c) {
    return card_read(SD_CLONE_MARKER) && memcmp(buffer, COPY_MAGIC, COPY_MAGIC_LEN) == 0 &&
           memcmp(&buffer[COPY_MAGIC_LEN], c->id, VAULT_ID_LEN) == 0;
}

sd_clone_result_t sd_clone_mark(const sd_clone_t *c) {
    copy_marker_build(c);
    return (sd_write_block(SD_CLONE_MARKER, buffer) && sd_clone_is_copy(c)) ? SD_CLONE_OK : SD_CLONE_WRITE;
}

sd_clone_result_t sd_clone_write(sd_clone_t *c) {
    if (!c->erased) {
        memzero(buffer, sizeof(buffer));
        for (uint32_t sector = 0; sector < SD_CLONE_MARKER; sector++) {
            sd_clone_progress("ERASING THE FIRST 1 MB", sector, SD_CLONE_MARKER);
            if (!sd_write_block(sector, buffer)) { return SD_CLONE_WRITE; }
        }
        c->erased = true;
    }
    for (uint32_t at = 0; at < c->used; ) {
        const uint8_t *p = &c->data[at];
        uint32_t sector = (uint32_t)p[0] << 8 | p[1], len = (uint32_t)p[2] << 8 | p[3];
        sd_clone_progress("WRITING THE COPY", at, c->used);
        memzero(buffer, sizeof(buffer));
        (void)memcpy(buffer, &p[ENTRY_HEAD], len);
        bool ok = sd_write_block(sector, buffer);
        memzero(buffer, sizeof(buffer));
        ok = ok && sd_read_block(sector, buffer) && memcmp(buffer, &p[ENTRY_HEAD], len) == 0 && sector_length() == len;
        memzero(buffer, sizeof(buffer));
        if (!ok) { return SD_CLONE_WRITE; }
        at += ENTRY_HEAD + len;
    }
    sd_clone_progress("WRITING THE COPY", 1, 1);
    c->from = c->upto;
    c->used = 0;
    memzero(c->data, c->cap);
    return SD_CLONE_OK;
}

// The rest of the first 1 MB of the copy must be blank: a card that stores
// something else than what it is given shows it here too
static sd_clone_result_t rest_blank(const sd_clone_t *c) {
    for (uint32_t sector = 0; sector < SD_CLONE_MARKER; sector++) {
        bool copied = (sector < SD_CLONE_SLOTS) ? slot_test(c, sector) :
                      (sector == VAULT_HEADER_COPY_SECTOR || sector == VAULT_HEADER_SECTOR ||
                       (c->with_vault && vault_bitmap_test(&c->header[VAULT_HDR_BITMAP], (uint16_t)sector)));
        sd_clone_progress("CHECKING THE REST", sector, SD_CLONE_MARKER);
        if (copied) { continue; }
        if (!card_read(sector)) { return SD_CLONE_READ; }
        if (sector_length() != 0) { return SD_CLONE_OTHER; }
    }
    return SD_CLONE_OK;
}

sd_clone_result_t sd_clone_finish(sd_clone_t *c) {
    sd_clone_progress("WRITING THE VAULT HEADER", 0, 1);
    vault_status_t v;
    if (c->with_vault) {
        // The map and the counter of the original with a vault_id of its own, so
        // that a change half done on one card never goes on with the other
        memzero(buffer, sizeof(buffer));
        (void)memcpy(buffer, c->header, sizeof(c->header));
        v = vault_header_clone(buffer, c->id);
    } else {
        v = vault_header_create(buffer, c->id, (uint64_t)c->counter[0] << 32 | c->counter[1]);
    }
    if (v != VAULT_OK) { return SD_CLONE_WRITE; }
    sd_clone_result_t r = walk(c, WALK_CHECK, "COMPARING THE COPY");
    if (r == SD_CLONE_OK) { r = rest_blank(c); }
    if (r == SD_CLONE_OK) {
        sd_clone_progress("WRITING THE MARKER", 0, 1);
        r = SD_CLONE_WRITE;
        for (int i = 0; i < 3 && r != SD_CLONE_OK; i++) {
            sd_marker_build(buffer);
            if (sd_write_block(SD_CLONE_MARKER, buffer) && sd_read_block(SD_CLONE_MARKER, buffer) &&
                vault_io_marker_valid(buffer)) { r = SD_CLONE_OK; }
        }
        sd_clone_progress("WRITING THE MARKER", 1, 1);
    }
    memzero(buffer, sizeof(buffer));
    return r;
}
