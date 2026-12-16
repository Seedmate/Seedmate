// Requirements (SRS): SR-XOR-001, SR-BAK-004, SR-BAK-008, SR-ENT-012
// Host test of the OPSEC helpers of main.c (copied by extract_opsec.py):
//  - SEED WORD XOR / MIX ENTROPY (xor_combine): the result is the XOR of 2, 3
//    or 4 seeds, any input is recovered from the result and the others, and
//    nothing past the seed length is touched (SR-XOR-001);
//  - TRIPLE MNEMONIC (triple_search): the first 128 bits are kept, the first
//    12 words, the last 12 words and the 24 words are valid BIP39 seeds, and
//    the result is the first one an independent search finds counting up
//    from the same start (SR-ENT-012);
//  - the SD seed slot (sd_seed_encode / sd_seed_decode and the checks of a
//    sector): every size and key reads back, a wrong checksum or size is
//    refused and wipes the entropy, a blank sector is not a seed, the strict
//    check refuses a byte past the seed, a KEF slot is a seed, and a slot
//    built by hand from the format of the first Seedmate reads (SR-REL-001,
//    SR-DAT-002).
//
// Build and run from this folder:
//   python extract_opsec.py
//   gcc -std=c99 -O1 -Wall -I../../src -o test_opsec test_opsec.c ../../src/sha256.c ../../src/SSS/memzero.c
//   ./test_opsec
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include "sha256.h"
#include "SSS/memzero.h"

// --- What the extracted code needs from main.c ------------------------------
#define cSIZE_12 0
#define cSIZE_24 1
#define cSIZE_n_opt 2
#define cSD_CHECKSUM_ADDR 64
#define cSD_SIZE_ADDR 65
#define cSD_XOR_ADDR 66
#define cSD_ID_ADDR 67
#define cN_MAX 9
static BYTE buffer[512];
static void SYS_Tasks(void) {}

#include "opsec_extract.inc"

// --- Test helpers ------------------------------------------------------------
static int failures;
#define CHECK(c, what) do { if (c) printf("ok   %s\n", what); \
                            else { printf("FAIL %s (line %d)\n", what, __LINE__); failures++; } } while (0)

static uint32_t rng_state = 12345;
static BYTE rnd(void) {
    rng_state ^= rng_state << 13; rng_state ^= rng_state >> 17; rng_state ^= rng_state << 5;
    return (BYTE)rng_state;
}

static BYTE sha_first(const BYTE *data, size_t len) {
    SHA256_CTX ctx;
    BYTE h[32];
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, h);
    return h[0];
}

// Bit i of a byte array, MSB first (own code, not the firmware's)
static int bit(const BYTE *a, int i) { return (a[i >> 3] >> (7 - (i & 7))) & 1; }

// --- XOR ---------------------------------------------------------------------
static void test_xor(void) {
    BYTE in[4][36], data[36], back[36];
    bool all_ok = true, recover_ok = true, tail_ok = true;
    for (int round = 0; round < 200; round++) {
        int inputs = 2 + round % 3;                 // 2, 3, 4 inputs
        int len = (round & 4) ? 32 : 16;            // 24 or 12 words
        for (int k = 0; k < 4; k++)
            for (int i = 0; i < 36; i++) in[k][i] = (k < inputs) ? rnd() : 0;   // unused inputs: zero
        for (int k = 0; k < inputs; k++)
            for (int i = len; i < 36; i++) in[k][i] = 0;
        // As multi_input_store(): the inputs before the last are kept, the last is in data
        static const BYTE zero[36];
        const BYTE *kept[3];
        for (int k = 0; k < 3; k++) kept[k] = (k < inputs - 1) ? in[k] : zero;
        memcpy(data, in[inputs - 1], 36);
        data[len] = 0xA5;                           // past the seed: must stay
        xor_combine(data, kept[0], kept[1], kept[2], len);
        for (int i = 0; i < len; i++) {
            BYTE want = 0;
            for (int k = 0; k < inputs; k++) want ^= in[k][i];
            if (data[i] != want) all_ok = false;
        }
        if (data[len] != 0xA5) tail_ok = false;
        // Any input comes back from the result and the other inputs
        for (int miss = 0; miss < inputs; miss++) {
            memcpy(back, data, 36);
            for (int k = 0; k < inputs; k++)
                if (k != miss) for (int i = 0; i < len; i++) back[i] ^= in[k][i];
            if (memcmp(back, in[miss], (size_t)len) != 0) recover_ok = false;
        }
    }
    CHECK(all_ok, "XOR: the result is the XOR of 2, 3 and 4 seeds of 12 and 24 words");
    CHECK(recover_ok, "XOR: each input comes back from the result and the others");
    CHECK(tail_ok, "XOR: nothing past the seed length is changed");
}

// --- TRIPLE MNEMONIC ---------------------------------------------------------
// Adds 1 to the number in bits 132..255 (own code: bytes 31..17, then the low
// nibble of byte 16)
static void field_increment(BYTE *a) {
    for (int i = 31; i >= 17; i--) if (++a[i] != 0) return;
    a[16] = (BYTE)((a[16] & 0xF0) | ((a[16] + 1) & 0x0F));
}

static bool half_valid(const BYTE *a, int from) {     // 128 bits from 'from' and their 4 bit checksum
    BYTE e[16] = {0};
    for (int i = 0; i < 128; i++) if (bit(a, from + i)) e[i >> 3] |= (BYTE)(0x80 >> (i & 7));
    BYTE cs = sha_first(e, 16) >> 4;
    int got = 0;
    for (int i = 0; i < 4; i++) got = got << 1 | bit(a, from + 128 + i);
    return got == cs;
}

// The independent search: same start, counting up until the last 12 words are valid
static int oracle_triple(const BYTE start[36], BYTE out[36]) {
    memcpy(out, start, 36);
    out[16] = (BYTE)((out[16] & 0x0F) | (sha_first(out, 16) & 0xF0));
    for (int tries = 0; tries < 100000; tries++) {
        out[32] = sha_first(out, 32);
        if (half_valid(out, 132)) return tries;
        field_increment(out);
    }
    return -1;
}

static void test_triple(void) {
    BYTE start[36], fw[36], want[36];
    bool first_kept = true, w12 = true, w24 = true, last12 = true, same = true, tail = true;
    int most = 0, total = 0;
    const int rounds = 300;
    for (int round = 0; round < rounds; round++) {
        for (int i = 0; i < 36; i++) start[i] = (round == 0) ? 0 : rnd();   // round 0: abandon entropy
        memcpy(fw, start, 36);
        triple_search(fw);
        int tries = oracle_triple(start, want);
        if (tries > most) most = tries;
        total += tries;
        if (memcmp(fw, start, 16) != 0) first_kept = false;
        if (!half_valid(fw, 0)) w12 = false;
        if (fw[32] != sha_first(fw, 32)) w24 = false;
        if (!half_valid(fw, 132)) last12 = false;
        if (tries < 0 || memcmp(fw, want, 33) != 0) same = false;
        if (memcmp(&fw[33], &start[33], 3) != 0) tail = false;
    }
    CHECK(first_kept, "TRIPLE: the first 128 bits of entropy are kept");
    CHECK(w12, "TRIPLE: the first 12 words are a valid seed");
    CHECK(last12, "TRIPLE: the last 12 words are a valid seed");
    CHECK(w24, "TRIPLE: the 24 words are a valid seed");
    CHECK(same, "TRIPLE: same result as an independent search from the same start");
    CHECK(tail, "TRIPLE: nothing past the 24 word checksum is changed");
    printf("     (%d seeds, %d steps at most, %.1f on average)\n", rounds, most, total / (double)rounds);
}

// --- SD seed slot --------------------------------------------------------------
static void test_sd_slot(void) {
    BYTE ent[32], got[32];
    bool round_ok = true, strict_ok = true;
    for (int size = cSIZE_12; size <= cSIZE_24; size++) {
        for (int key = 0; key < 256; key++) {
            for (int i = 0; i < 32; i++) ent[i] = rnd();
            int n = 16 + 16 * size;
            sd_seed_encode(buffer, ent, size, (BYTE)key);
            if (!sd_slot_in_use() || !sd_sector_is_seed()) strict_ok = false;
            if (sd_seed_decode(buffer, got) != size || memcmp(got, ent, (size_t)n) != 0) round_ok = false;
            for (int i = 0; i < n; i++) if (buffer[i] != (ent[i] ^ key)) round_ok = false;
        }
    }
    CHECK(round_ok, "SD: every size and key byte reads back the same entropy");
    CHECK(strict_ok, "SD: every slot written passes both seed checks");

    // Built by hand from the format (the first Seedmate writes the same)
    memset(ent, 0, sizeof(ent));
    memset(buffer, 0, sizeof(buffer));
    BYTE sum = 1;
    for (int i = 0; i < 32; i++) { buffer[i] = (BYTE)(0x3C ^ (i * 5)); sum += buffer[i]; }
    buffer[64] = sum; buffer[65] = cSIZE_24; buffer[66] = 0x3C;
    bool hand = sd_seed_decode(buffer, got) == cSIZE_24;
    for (int i = 0; i < 32; i++) if (got[i] != (BYTE)(i * 5)) hand = false;
    CHECK(hand, "SD: a slot built by hand from the format reads");

    sd_seed_encode(buffer, ent, cSIZE_12, 0x77);
    buffer[cSD_CHECKSUM_ADDR] ^= 1;
    memset(got, 0xEE, sizeof(got));
    int r = sd_seed_decode(buffer, got);
    bool wiped = true;
    for (int i = 0; i < 32; i++) if (got[i]) wiped = false;
    CHECK(r == -1 && wiped && !sd_slot_in_use(), "SD: a wrong checksum is refused and the entropy wiped");

    sd_seed_encode(buffer, ent, cSIZE_24, 0x10);
    buffer[cSD_SIZE_ADDR] = 2;
    CHECK(sd_seed_decode(buffer, got) == -1 && !sd_sector_is_seed(), "SD: a size other than 12 or 24 words is refused");

    memset(buffer, 0, sizeof(buffer));
    CHECK(sd_seed_decode(buffer, got) == -1 && !sd_slot_in_use(), "SD: a blank sector is not a seed");
    memset(buffer, 0xFF, sizeof(buffer));
    CHECK(sd_seed_decode(buffer, got) == -1 && !sd_slot_in_use(), "SD: an erased (0xFF) sector is not a seed");

    sd_seed_encode(buffer, ent, cSIZE_12, 0x42);
    buffer[100] = 1;
    CHECK(sd_slot_in_use() && !sd_sector_is_seed(), "SD: a byte past the seed fails the strict check only");
    sd_seed_encode(buffer, ent, cSIZE_12, 0x42);
    buffer[20] = 1;   // bytes 16..31 of a 12 word slot belong to no seed
    buffer[cSD_CHECKSUM_ADDR] += 1;     // checksum still right
    CHECK(sd_slot_in_use(), "SD: (that slot has a right checksum)");
    CHECK(!sd_sector_is_seed(), "SD: a 12 word slot with data in bytes 16..31 fails the strict check");

    memset(buffer, 0, sizeof(buffer));
    memcpy(buffer, SD_KEF_MAGIC, SD_KEF_MAGIC_LEN);
    buffer[12] = SD_KEF_VERSION; buffer[13] = 0; buffer[14] = 40;
    CHECK(sd_sector_is_kef(buffer) && sd_slot_in_use() && sd_sector_is_seed(), "SD: a KEF slot counts as a seed");
    buffer[14] = 0;
    CHECK(!sd_sector_is_kef(buffer), "SD: a KEF slot of length 0 is not one");
    buffer[13] = 2; buffer[14] = 0;        // 512: longer than the sector allows
    CHECK(!sd_sector_is_kef(buffer), "SD: a KEF slot longer than the sector is not one");

    // The Shamir share ID kept with a slot (since 2026-12-08): one byte that was
    // always zero, so a slot of older firmware or of the first Seedmate has none
    bool id_ok = true, old_ok = true, kef_ok = true;
    for (int id = 0; id <= 255; id++) {
        uint8_t code = sd_share_id_code((uint8_t)id);
        if ((id >= 1 && id <= 9) != (code != 0)) id_ok = false;
        sd_seed_encode(buffer, ent, cSIZE_24, 0x5A);
        buffer[cSD_ID_ADDR] = code;
        if (sd_slot_share_id(buffer) != ((id >= 1 && id <= 9) ? id : 0)) id_ok = false;
        // What older firmware does with it: the same seed, the same checksum
        if (sd_seed_decode(buffer, got) != cSIZE_24 || memcmp(got, ent, 32) != 0 || !sd_slot_in_use()) old_ok = false;
        if (!sd_sector_is_seed()) old_ok = false;
        memset(buffer, 0, sizeof(buffer));
        memcpy(buffer, SD_KEF_MAGIC, SD_KEF_MAGIC_LEN);
        buffer[12] = SD_KEF_VERSION; buffer[14] = 40; buffer[SD_KEF_ID_AT] = code;
        if (!sd_sector_is_kef(buffer) || sd_slot_share_id(buffer) != ((id >= 1 && id <= 9) ? id : 0)) kef_ok = false;
    }
    CHECK(id_ok, "SD: share IDs 1..9 are kept with the slot and read back, any other is none");
    CHECK(old_ok, "SD: a slot with a share ID still decodes to the same seed and passes both seed checks");
    CHECK(kef_ok, "SD: an encrypted slot keeps the share ID too");
    int bad = 0;
    for (int v = 0; v <= 255; v++) {            // Every byte value: only the nine codes are an ID
        sd_seed_encode(buffer, ent, cSIZE_12, 0x11);
        buffer[cSD_ID_ADDR] = (uint8_t)v;
        uint8_t id = sd_slot_share_id(buffer);
        if (id != 0 && sd_share_id_code(id) != v) bad++;
        if (v != 0 && id == 0 && sd_sector_is_seed()) bad++;       // Garbage there is not a seed for the strict count
    }
    CHECK(bad == 0, "SD: a damaged ID byte is no ID, and fails the strict check");
    sd_seed_encode(buffer, ent, cSIZE_12, 0x33);                    // As the first Seedmate and older firmware wrote it
    CHECK(sd_slot_share_id(buffer) == 0 && sd_sector_is_seed(), "SD: a slot written without an ID has none (its ID is asked)");
}

int main(void) {
    test_xor();
    test_triple();
    test_sd_slot();
    printf(failures ? "\n%d FAILURE(S)\n" : "\nALL TESTS PASSED\n", failures);
    return failures != 0;
}
