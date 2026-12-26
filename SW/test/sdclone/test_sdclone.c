// Requirements (SRS): SR-SD-012, SR-REL-001
// Host test of CLONE SEED CARD (../../src/sd_clone.c with vault.c) on cards in
// memory. The slot checks of main.c are the firmware's own (extract_opsec.py).
// The loop below asks for the cards as main.c does. What must hold:
//  - the copy has every seed slot and vault record of the original, byte for
//    byte, blank everywhere else, a valid header with the same map and counter
//    and its own vault_id, and the marker of a seed card; the passes are the
//    ones the scan said;
//  - the original is never written;
//  - a copy with the marker is always complete: checked after every write;
//  - another card in place of either is refused; a card that fails is asked
//    for again and the copy goes on; a card that stores something else is not
//    called a copy;
//  - nothing is read or written outside the work block (a page that cannot be
//    read follows it, undefined behaviour is trapped).
//
//   test_sdclone [RANDOM_CARDS [SEED]]        (default 3000 1)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <windows.h>
#include "sd_clone.h"
#include "sha256.h"

#define cSIZE_12 0
#define cSIZE_24 1
#define cSIZE_n_opt 2
#define cSD_CHECKSUM_ADDR 64
#define cSD_SIZE_ADDR 65
#define cSD_XOR_ADDR 66
#define cSD_ID_ADDR 67
#define cN_MAX 9
void memzero(void *const pnt, const size_t len);
uint8_t buffer[512];
static void SYS_Tasks(void) {}
#include "../opsec/opsec_extract.inc"

#define SECTORS 2048
#define WORK 11952u                     // FOUNTAIN_RAM_BYTES of the firmware
typedef uint8_t card_t[SECTORS][512];
static card_t original, copy, other, before;
static uint8_t (*slot)[512];            // The card in the slot
static int failures;
#define CHECK(c, what) do { if (!(c)) { printf("FAIL %s (line %d)\n", what, __LINE__); failures++; } } while (0)

static uint32_t rng = 1;
static uint32_t rnd(uint32_t n) {
    rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
    return rng % n;
}

// ---- The card in the slot, with one fault ------------------------------------
enum { NO_FAULT, READ_FAILS, WRITE_FAILS, GARBLE, PULLED, CUT, TORN, KINDS };
static int fault, fault_more;
static uint32_t fault_at;
static bool gone, garbled;
static jmp_buf power_cut;
static const sd_clone_t *clone;

static bool due(bool write) {
    bool of_write = fault != READ_FAILS && !(fault == PULLED && !write);
    if (fault == NO_FAULT || of_write != write || --fault_at > 0) { return false; }
    if (fault_more > 0) { fault_more--; fault_at = 1; }
    return true;
}
bool sd_init(void) { return !gone; }
bool sd_read_block(uint32_t sector, uint8_t *b) {
    if (gone || sector >= SECTORS) { return false; }
    if (fault == READ_FAILS && due(false)) { return false; }
    memcpy(b, slot[sector], 512);
    return true;
}
bool sd_write_block(uint32_t sector, const uint8_t *b) {
    if (gone || sector >= SECTORS) { return false; }
    if (slot == original) { CHECK(false, "a write to the original"); return false; }
    int now = due(true) ? fault : NO_FAULT;
    if (now != GARBLE && fault_more == 0 && now != NO_FAULT) { fault = NO_FAULT; }
    if (now == WRITE_FAILS) { return false; }
    if (now == PULLED) { gone = true; return false; }
    if (now == CUT) { longjmp(power_cut, 1); }
    memcpy(slot[sector], b, (now == TORN) ? 256 : 512);
    if (now == TORN) { longjmp(power_cut, 1); }
    if (now == GARBLE) { slot[sector][rnd(512)] ^= 0x10; garbled = true; if (fault_more == 0) { fault = NO_FAULT; } }
    return true;
}
bool vault_io_read(uint32_t sector, uint8_t b[512]) { return sd_read_block(sector, b); }
bool vault_io_write(uint32_t sector, const uint8_t b[512]) { return sd_write_block(sector, b); }
void sd_marker_build(uint8_t *b) {
    uint8_t sum = 0;
    memset(b, 0, 512);
    memcpy(b, "SEEDMATE\1", 9);
    for (int i = 0; i < 9; i++) { sum += b[i]; }
    b[9] = (uint8_t)~sum;
}
bool vault_io_marker_valid(const uint8_t b[512]) {
    uint8_t sum = 0;
    for (int i = 0; i < 9; i++) { sum += b[i]; }
    return memcmp(b, "SEEDMATE\1", 9) == 0 && b[9] == (uint8_t)~sum;
}
void sd_clone_progress(const char *step, uint32_t done, uint32_t total) {
    CHECK(step != NULL && total > 0 && done <= total, "the progress is within its total");
}

// ---- Cards -------------------------------------------------------------------
static void fill(uint8_t *p, uint32_t n) { while (n--) { *p++ = (uint8_t)rnd(256); } }

static void put_seed(card_t c, uint32_t sector, int kind) {
    uint8_t e[32];
    memset(c[sector], 0, 512);
    if (kind == 2) {                                    // Encrypted
        uint32_t len = 60 + rnd(436);
        memcpy(c[sector], "SEEDMATE KEF\1", 13);
        c[sector][13] = (uint8_t)(len >> 8);
        c[sector][14] = (uint8_t)len;
        for (uint32_t i = 0; i < len; i++) { c[sector][16 + i] = (uint8_t)('0' + rnd(40)); }
    } else {
        fill(e, 32);
        sd_seed_encode(c[sector], e, kind, (uint8_t)rnd(256));
    }
    if (rnd(4) == 0) { c[sector][kind == 2 ? 15 : 67] = sd_share_id_code((uint8_t)(1 + rnd(9))); }
}

static void put_record(card_t c, uint32_t sector) {
    memcpy(c[sector], "VR\1\x11", 4);
    memset(&c[sector][4], 0, 2);
    c[sector][6] = (uint8_t)(sector >> 8);
    c[sector][7] = (uint8_t)sector;
    fill(&c[sector][8], 504);
    if (rnd(50) == 0) { memset(&c[sector][500], 0, 12); }   // A tag that ends in zeros
}

// header: 1 both, 2 only the copy valid, 3 none valid, 0 no vault at all
static void make_card(card_t c, uint32_t seeds, uint32_t records, int header, bool marker) {
    uint8_t h[512], id[8];
    memset(c, 0, sizeof(card_t));
    for (uint32_t n = 0; n < seeds; ) {
        uint32_t s = marker ? 1 + rnd(199) : rnd(200);
        if (seeds == 200) { s = n; }
        static const uint8_t blank[512];
        if (memcmp(c[s], blank, 512) != 0) { continue; }
        put_seed(c, s, (int)rnd(3));
        n++;
    }
    fill(id, 8);
    vault_header_init(h, id, 0x1122334455667788ull ^ rnd(1u << 30));
    for (uint32_t n = 0; n < records; ) {
        uint32_t s = (records == VAULT_SECTORS) ? n : rnd(VAULT_SECTORS);
        if (h[VAULT_HDR_BITMAP + s / 8] >> (s % 8) & 1) { continue; }
        h[VAULT_HDR_BITMAP + s / 8] |= (uint8_t)(1u << (s % 8));
        put_record(c, VAULT_FIRST_SECTOR + s);
        n++;
    }
    slot = c;
    fault = NO_FAULT;
    gone = false;
    if (header != 0) {
        CHECK(slot != original, "cards are made in 'other'");
        CHECK(vault_header_clone(h, id) == VAULT_OK, "a header for the test card");
        if (header >= 2) { c[501][40] ^= 1; }
        if (header == 3) { c[500][40] ^= 1; }
    }
    if (marker) { sd_marker_build(c[2047]); }
}
static void make_original(uint32_t seeds, uint32_t records, int header, bool marker) {
    make_card(other, seeds, records, header, marker);
    memcpy(original, other, sizeof(card_t));
}

// ---- The copy against the original, without the firmware's code ----------------
static const char *compare(bool with_vault) {
    static const uint8_t blank[512];
    const uint8_t *head = original[501];
    if (!vault_header_valid(head)) { head = original[500]; }
    if (memcmp(original, before, sizeof(card_t)) != 0) { return "the original changed"; }
    for (uint32_t s = 0; s < 2047; s++) {
        if (s == 500 || s == 501) { continue; }
        bool want = false;
        if (s < 200) {
            memcpy(buffer, original[s], 512);
            want = sd_sector_is_seed();
        } else if (s >= 502) {
            want = with_vault && (head[32 + (s - 502) / 8] >> ((s - 502) % 8) & 1);
        }
        if (memcmp(copy[s], want ? original[s] : blank, 512) != 0) { return "a sector of the copy is not right"; }
    }
    memset(buffer, 0, 512);
    if (!vault_header_valid(copy[501]) || memcmp(copy[500], copy[501], 512) != 0) { return "the header of the copy"; }
    if (memcmp(&copy[501][24], clone->id, 8) != 0 || memcmp(&copy[501][24], &head[24], 8) == 0) { return "the vault_id of the copy"; }
    if (with_vault && (memcmp(&copy[501][32], &head[32], 194) != 0 || memcmp(&copy[501][16], &head[16], 8) != 0)) { return "map or counter"; }
    if (!with_vault) { for (int i = 32; i < 226; i++) { if (copy[501][i]) { return "a copy of seeds only has records"; } } }
    if (!vault_io_marker_valid(copy[2047])) { return "no marker"; }
    return NULL;
}
static bool copy_complete(void) { return compare(clone->with_vault) == NULL; }

// ---- The clone as main.c drives it ---------------------------------------------
// 0 done, 1 refused as wrong (SD_CLONE_OTHER at the end), 2 stuck after 40 tries, 3 power cut, 4 scan failed
static uint8_t *work_end;
static uint32_t passes_done, wrong_cards;

static int run_clone(uint32_t size, int seeds_only, bool swap) {
    sd_clone_t *c = (sd_clone_t *)(void *)(work_end - ((size + 7u) & ~7u));
    clone = c;
    volatile int tries = 0;
    volatile bool started = false;
    memcpy(before, original, sizeof(card_t));
    passes_done = wrong_cards = 0;
    garbled = false;
    if (setjmp(power_cut)) { gone = false; fault = NO_FAULT; return 3; }
    slot = original;
    gone = false;
    if (sd_clone_scan(c, size) != SD_CLONE_OK) { return 4; }
    if (seeds_only) { c->with_vault = false; }
    fill(c->id, 8);
    c->counter[0] = 0x01020304;
    c->counter[1] = 0x05060708;
    while (1) {
        if (swap && rnd(3) == 0) {                      // Another card where the original should be
            slot = rnd(2) ? other : copy;
            CHECK(sd_clone_load(c) != SD_CLONE_OK && c->used == 0, "another card in place of the original");
            wrong_cards++;
        }
        slot = original;
        gone = false;
        while (sd_clone_load(c) != SD_CLONE_OK) { gone = false; if (++tries > 40) { return 2; } }
        passes_done++;
        for (;; tries++) {
            if (tries > 40) { return 2; }
            gone = false;
            if (swap && started && rnd(3) == 0) {
                slot = rnd(2) ? other : original;
                CHECK(!sd_clone_is_copy(c), "another card in place of the copy");
                wrong_cards++;
            }
            slot = copy;
            if (!started) {
                if (sd_clone_mark(c) != SD_CLONE_OK) { continue; }
                started = true;
            } else if (!sd_clone_is_copy(c)) { continue; }
            if (sd_clone_write(c) != SD_CLONE_OK) { continue; }
            if (c->from != SD_CLONE_END) { break; }
            sd_clone_result_t r = sd_clone_finish(c);
            CHECK(r == SD_CLONE_OK || !vault_io_marker_valid(copy[2047]) || copy_complete(), "a marker on a copy that is not complete");
            if (r == SD_CLONE_OK) { return 0; }
            if (r == SD_CLONE_OTHER) { return 1; }
        }
    }
}

static void clean_clone(const char *what, uint32_t size, bool only) {
    fill(&copy[0][0], sizeof(card_t));                  // The new card: anything
    int r = run_clone(size, only, false);
    const char *bad = r == 0 ? compare(!only && clone->records > 0) : "not finished";
    uint32_t want = (!only && clone->records > 0) ? clone->passes_all : clone->passes_seeds;
    if (bad != NULL || passes_done != want) {
        printf("FAIL %s: %s, %u passes of %u\n", what, bad ? bad : "passes", (unsigned)passes_done, (unsigned)want);
        failures++;
    } else {
        printf("ok   %s: %u seeds, %u records, %u passes\n", what, clone->seeds, clone->records, (unsigned)passes_done);
    }
    for (uint32_t i = 0; i < clone->cap; i++) { if (clone->data[i] != 0) { CHECK(false, "data left in the work block"); break; } }
}

int main(int argc, char **argv) {
    uint32_t cards = argc > 1 ? (uint32_t)strtoul(argv[1], NULL, 10) : 3000;
    DWORD old;
    uint8_t *page = VirtualAlloc(NULL, 65536 + 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    VirtualProtect(page + 65536, 4096, PAGE_NOACCESS, &old);
    work_end = page + 65536;
    if (argc > 2) { rng = (uint32_t)strtoul(argv[2], NULL, 10) * 2654435761u | 1u; }
    char name[80];
    printf("work block %u bytes, %u of them before the data\n", WORK, (unsigned)sizeof(sd_clone_t));

    // Counts around the sectors of a pass, and the largest card there can be
    static const uint16_t counts[] = {1, 2, 21, 22, 23, 24, 44, 45, 66, 67, 100, 500, 1544, 1545};
    for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
        make_original(0, counts[i], 1, true);
        clean_clone("vault only", WORK, false);
        make_original(5, counts[i], 1, true);
        clean_clone("seeds and vault", WORK, false);
    }
    make_original(199, 0, 1, true);
    clean_clone("every slot of an initialized card", WORK, false);
    make_original(200, 0, 0, false);
    clean_clone("every slot of a card of the first Seedmate, slot 1 too", WORK, false);
    make_original(200, 1545, 1, false);
    clean_clone("everything full", WORK, false);
    clean_clone("everything full, seeds only", WORK, true);
    make_original(3, 30, 2, true);
    clean_clone("header damaged, its copy valid", WORK, false);

    // The work block exactly full, one byte more and one less, record after record
    make_original(0, 40, 1, true);
    for (int d = -5; d <= 5; d++) {
        sprintf(name, "a block for 3 records and %d bytes", d);
        clean_clone(name, (uint32_t)((int)sizeof(sd_clone_t) + 3 * 516 + d), false);
    }
    clean_clone("one record at a time", (uint32_t)sizeof(sd_clone_t) + 516, false);

    // What the scan says of other cards
    sd_clone_t *c = (sd_clone_t *)(void *)(work_end - WORK);
    make_original(0, 0, 1, true);
    slot = original;
    CHECK(sd_clone_scan(c, WORK) == SD_CLONE_OK && c->seeds == 0 && c->records == 0 && !c->map_damaged && !c->unfinished, "an empty card");
    make_original(4, 9, 3, true);
    slot = original;
    CHECK(sd_clone_scan(c, WORK) == SD_CLONE_OK && c->seeds == 4 && c->records == 0 && c->map_damaged && !c->with_vault, "a damaged map: seeds only");
    clean_clone("map damaged, the seeds", WORK, false);
    make_original(6, 0, 1, true);
    for (int s = 1; s < 200; s++) { if (original[s][0] == 0 && original[s][65] == 0 && original[s][64] == 0) { original[s][300] = 7; break; } }
    slot = original;
    CHECK(sd_clone_scan(c, WORK) == SD_CLONE_OK && c->seeds == 6 && c->damaged == 1, "a slot that is not a seed is counted");
    clean_clone("a damaged slot is not copied", WORK, false);
    memcpy(original[2047], "SEEDCOPY12345678", 16);
    slot = original;
    CHECK(sd_clone_scan(c, WORK) == SD_CLONE_OK && c->unfinished, "an unfinished copy is told");
    memset(original, 0xAA, sizeof(card_t));
    slot = original;
    CHECK(sd_clone_scan(c, WORK) == SD_CLONE_OK && c->seeds == 0 && c->damaged == 0 && !c->map_damaged, "a wiped card holds nothing");

    // One bit of the original changed after the scan: not the card scanned
    make_original(5, 30, 1, true);
    for (int k = 0; k < 400; k++) {
        slot = original;
        CHECK(sd_clone_scan(c, WORK) == SD_CLONE_OK, "scan");
        uint32_t s = rnd(35), n = 0;
        for (uint32_t i = 0; i < 2047; i++) {
            bool copied = i < 200 ? (c->slots[i / 8] >> (i % 8) & 1) : (i >= 502 && vault_bitmap_test(&c->header[32], (uint16_t)i));
            if (copied && n++ == s) { s = i; break; }
        }
        uint32_t bit = rnd(4096);
        original[s][bit / 8] ^= (uint8_t)(1u << (bit % 8));
        CHECK(sd_clone_load(c) == SD_CLONE_OTHER, "a bit changed in the original");
        original[s][bit / 8] ^= (uint8_t)(1u << (bit % 8));
        CHECK(sd_clone_load(c) == SD_CLONE_OK, "and changed back");
    }

    // Random cards and blocks, other cards put in, one fault at any point
    uint32_t done = 0, wrong = 0, cut = 0, cut_done = 0, others = 0, stuck = 0, scan = 0;
    for (uint32_t i = 0; i < cards && failures < 20; i++) {
        uint32_t seeds = rnd(4) ? rnd(12) : rnd(200), records = rnd(3) ? rnd(60) : rnd(300);
        make_original(seeds, records, 1 + (int)rnd(2), rnd(5) != 0);
        make_card(other, 1 + rnd(5), 1 + rnd(5), 1, true);
        if (rnd(2)) { memset(copy, rnd(2) ? 0xFF : 0, sizeof(card_t)); } else { fill(&copy[0][0], sizeof(card_t)); }
        fault = (int)rnd(KINDS);
        fault_at = 1 + rnd(rnd(2) ? 2300 : 300);
        fault_more = (fault == CUT || fault == TORN || rnd(3)) ? 0 : (int)rnd(12);
        bool only = rnd(4) == 0 && seeds > 0 && records > 0;  // The choice main.c offers
        uint32_t size = rnd(3) ? WORK : (uint32_t)sizeof(sd_clone_t) + 516 + rnd(6000);
        if (seeds + records == 0) { continue; }
        int kind = fault, r = run_clone(size, only, rnd(2) == 0);
        others += wrong_cards;
        const char *bad = compare(!only && clone->records > 0);
        if (memcmp(original, before, sizeof(card_t)) != 0) { CHECK(false, "the original changed"); }
        if (r == 0) { done++; if (bad != NULL) { printf("FAIL card %u, fault %d: said done, %s\n", (unsigned)i, kind, bad); failures++; } }
        else if (r == 4) { scan++; }
        else if (vault_io_marker_valid(copy[2047]) && bad != NULL) { printf("FAIL card %u, fault %d: marker on it, %s\n", (unsigned)i, kind, bad); failures++; }
        else if (r == 1) { wrong++; if (!garbled) { CHECK(false, "called wrong without a reason"); } }
        else if (r == 3) { cut++; cut_done += bad == NULL; }
        else { stuck++; CHECK(kind != NO_FAULT, "stuck without a fault"); }
    }
    printf("%s   random: %u cards, %u copied, %u other cards refused, %u power cuts (%u after the end), %u copies found wrong, %u scans failed, %u given up\n",
           failures ? "    " : "ok", (unsigned)cards, (unsigned)done, (unsigned)others, (unsigned)cut, (unsigned)cut_done, (unsigned)wrong, (unsigned)scan, (unsigned)stuck);

    // The power cut at every write of a clone of two passes
    make_original(3, 24, 1, true);
    uint32_t points = 0;
    for (int kind = CUT; kind <= TORN; kind++) {
        for (uint32_t n = 1; ; n++) {
            memset(copy, 0, sizeof(card_t));
            fault = kind;
            fault_at = n;
            fault_more = 0;
            int r = run_clone(WORK, false, false);
            if (r == 0) { break; }
            CHECK(r == 3 && (!vault_io_marker_valid(copy[2047]) || compare(true) == NULL), "a power cut leaves a marker on part of a copy");
            points++;
        }
    }
    printf("%s   power cut at every write: %u points\n", failures ? "    " : "ok", (unsigned)points);
    printf(failures ? "%d CHECKS FAILED\n" : "ALL TESTS PASSED\n", failures);
    return failures != 0;
}
