#include "fountain.h"
#include "sampler.h"
#include <string.h>

// Decoder: Gaussian elimination over GF(2), kept in reduced row echelon form.
// Row i holds, once set, a combination of parts whose lowest part is i and
// that holds no other part of a set row (mask: bit k for part k), so row i
// is part i itself as soon as its mask is that one bit. Every frame that
// carries new information is kept: at most one row per part, so there is no
// limit on the mixed frames as there was (8 until 2026-12-15, which made a
// scan joined after the pure parts slow), and a frame that adds nothing is
// dropped, repeats included.
#if MAX_FOUNTAIN_PARTS > 64
#error "row_mask holds one bit per part"
#endif

// The rows and the masks live in one block with spare room, so that a BBQr
// scan (which uses neither) can borrow it whole: its size is the one the BBQr
// limits are given for (11,952 B)
#define FOUNTAIN_RAM_BYTES 11952u
static union {
    uint8_t whole[FOUNTAIN_RAM_BYTES];
    struct {
        uint8_t row[MAX_FOUNTAIN_PARTS][MAX_PAYLOAD_LEN];
        uint8_t incoming[MAX_PAYLOAD_LEN];     // The frame being reduced
        uint64_t mask[MAX_FOUNTAIN_PARTS];     // 0: row not set
    } ur;
    uint64_t align;
} fountain_ram;
_Static_assert(sizeof(fountain_ram.ur) <= FOUNTAIN_RAM_BYTES, "fountain rows do not fit");
#define pure_parts fountain_ram.ur.row
#define row_mask   fountain_ram.ur.mask

static uint32_t total_expected = 0;
static uint32_t rank = 0;           // Rows set
static uint32_t pure_count = 0;     // Rows that are one part
// The series is fixed by its first frame: every part of one UR message has the
// same message length, checksum and fragment length (audit IND-H18)
static uint32_t series_msg_len, series_checksum, series_payload_len;
static bool frame_refused;

void fountain_init(void) {
    // The block is lent to other functions (PSBT, vault, KEF, BBQr): nothing
    // they left may be XORed into a part
    (void)memset(&fountain_ram, 0, sizeof(fountain_ram));
    total_expected = 0;
    rank = 0;
    pure_count = 0;
    frame_refused = false;
}

bool fountain_frame_refused(void) {
    return frame_refused;
}

static void xor_payloads(uint8_t *dest, const uint8_t *src, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) {
        dest[i] ^= src[i];
    }
}

static bool is_one_part(uint64_t m) {
    return m != 0u && (m & (m - 1u)) == 0u;
}

bool fountain_process_frame(uint32_t seq, uint32_t total, uint32_t msg_len, uint32_t checksum, const uint8_t *payload, uint32_t payload_len) {
    frame_refused = true;
    if (seq == 0 || total == 0 || total > MAX_FOUNTAIN_PARTS) { return false; }
    if (payload_len == 0 || payload_len > MAX_PAYLOAD_LEN) { return false; }
    if (msg_len == 0 || msg_len > total * payload_len) { return false; }

    if (total_expected == 0) {
        total_expected = total;
        series_msg_len = msg_len;
        series_checksum = checksum;
        series_payload_len = payload_len;
    } else if (total != total_expected || msg_len != series_msg_len || checksum != series_checksum ||
               payload_len != series_payload_len) {
        return false;                       // A frame of another message
    }
    frame_refused = false;

    if (fountain_is_complete()) { return true; }

    uint32_t degree = 0;
    uint32_t fragments[MAX_FOUNTAIN_PARTS];

    get_fountain_parts(seq, total, msg_len, checksum, &degree, fragments);
    if (degree == 0 || degree > total) { return false; }

    uint64_t m = 0;
    for (uint32_t i = 0; i < degree; i++) {
        if (fragments[i] >= total) { return false; }
        m ^= (uint64_t)1u << fragments[i];
    }
    uint8_t *p = fountain_ram.ur.incoming;
    (void)memcpy(p, payload, payload_len);

    // 1. Remove every set row: what is left holds only parts of no row
    for (uint32_t i = 0; i < total; i++) {
        if (((m >> i) & 1u) != 0u && row_mask[i] != 0u) {
            m ^= row_mask[i];
            xor_payloads(p, pure_parts[i], payload_len);
        }
    }
    if (m == 0u) { return false; }              // Nothing new

    // 2. Its lowest part gives the new row
    uint32_t j = 0;
    while (((m >> j) & 1u) == 0u) { j++; }
    row_mask[j] = m;
    (void)memcpy(pure_parts[j], p, payload_len);
    rank++;
    if (is_one_part(m)) { pure_count++; }

    // 3. Remove part j from every other row, so they stay in reduced form
    for (uint32_t k = 0; k < total; k++) {
        if (k != j && ((row_mask[k] >> j) & 1u) != 0u) {
            row_mask[k] ^= m;
            xor_payloads(pure_parts[k], p, payload_len);
            if (is_one_part(row_mask[k])) { pure_count++; }
        }
    }
    (void)memset(p, 0, MAX_PAYLOAD_LEN);
    return fountain_is_complete();
}

bool fountain_is_complete(void) {
    return (total_expected > 0 && pure_count == total_expected);
}

static bool part_known(uint32_t index) {
    return index < total_expected && row_mask[index] == ((uint64_t)1u << index);
}

uint8_t* fountain_get_part(uint32_t index) {
    if (!part_known(index)) { return NULL; }
    return pure_parts[index];
}

uint32_t fountain_get_part_length(uint32_t index) {
    if (!part_known(index)) { return 0; }
    return series_payload_len;
}

uint32_t fountain_get_total_parts(void) {
    return total_expected;
}

uint32_t fountain_get_pure_count(void) {
    return pure_count;
}

// The rows are no longer valid (the buffer is joined or lent)
static void rows_forget(void) {
    (void)memset(row_mask, 0, sizeof(row_mask));
    total_expected = 0;
    rank = 0;
    pure_count = 0;
}

uint8_t* fountain_assemble_message(uint32_t msg_len) {
    if (!fountain_is_complete() || msg_len > sizeof(pure_parts)) { return NULL; }

    // Part i lives at offset i * MAX_PAYLOAD_LEN and is moved to dst <= that
    // offset, so moving parts in order never overwrites unread data.
    uint8_t *base = fountain_ram.whole;
    uint32_t dst = 0;
    for (uint32_t i = 0; i < total_expected && dst < msg_len; i++) {
        uint32_t len = series_payload_len;
        if (len > msg_len - dst) { len = msg_len - dst; }   // Drop final padding
        (void)memmove(base + dst, pure_parts[i], len);
        dst += len;
    }
    if (dst != msg_len) { return NULL; }

    rows_forget();
    return base;
}

uint8_t* fountain_scratch_buffer(uint32_t *size) {
    rows_forget();
    *size = sizeof(pure_parts);
    return fountain_ram.whole;          // The whole block: the parts start there
}

uint8_t* fountain_large_buffer(uint32_t *size) {
    fountain_init();                          // No row is valid
    *size = sizeof(fountain_ram);
    return fountain_ram.whole;          // The whole block: the parts start there
}

uint32_t fountain_get_mixed_count(void) {
    return rank - pure_count;
}

uint32_t fountain_get_rank(void) {
    return rank;
}