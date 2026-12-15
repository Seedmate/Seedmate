#ifndef FOUNTAIN_H
#define FOUNTAIN_H

#include <stdint.h>
#include <stdbool.h>

#define MAX_FOUNTAIN_PARTS 35
#define MAX_PAYLOAD_LEN 250 // Adjust based on your max expected fragment size

// Initialize or reset the decoder state
void fountain_init(void);

// Process an incoming frame. Returns true if the entire dataset is now 100% complete.
bool fountain_process_frame(uint32_t seq, uint32_t total, uint32_t msg_len, uint32_t checksum, const uint8_t *payload, uint32_t payload_len);

// True if the last frame given was refused: a frame of another message (its
// message length, checksum, fragment length or part count differ from the
// first frame's) or out of range
bool fountain_frame_refused(void);

// Check if all parts are recovered
bool fountain_is_complete(void);

// Retrieve a resolved part (0-indexed)
uint8_t* fountain_get_part(uint32_t index);
uint32_t fountain_get_part_length(uint32_t index);
uint32_t fountain_get_total_parts(void);
uint32_t fountain_get_pure_count(void);
uint32_t fountain_get_mixed_count(void);   // Combinations kept, not yet one part
// Independent frames kept (parts and combinations): the message is complete
// when it reaches the part count
uint32_t fountain_get_rank(void);

// Joins all recovered parts into one contiguous message of msg_len bytes,
// in place inside the part buffer (no extra RAM). Returns NULL if decoding
// is not complete or msg_len does not fit. Afterwards the individual parts
// are no longer valid: call fountain_init() before decoding again.
uint8_t* fountain_assemble_message(uint32_t msg_len);

// Lends the part buffer as scratch RAM while no QR is being decoded (for
// example to load a PSBT from the SD card). Invalidates the decoder state:
// call fountain_init() before decoding again. *size gets the buffer size.
uint8_t* fountain_scratch_buffer(uint32_t *size);

// The part buffer and the mixed frames together (about 11.9 KB, starting at
// the same address as fountain_scratch_buffer()), for a BBQr scan, which
// does not use the fountain decoder. Resets the decoder.
uint8_t* fountain_large_buffer(uint32_t *size);

#endif // FOUNTAIN_H