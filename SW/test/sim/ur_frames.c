// The frames of an animated UR:CRYPTO-PSBT QR for the simulator's scanner
// ("scan frames"): the pure parts of a PSBT file, one per line, made with the
// firmware's own encoder (ur_encode.c, checked byte for byte against frames
// captured from Sparrow in ../psbt/test_ur.c).
//   ur_frames PSBT_FILE FRAGMENT_BYTES OUT.txt
// Build: see build_sim.bat
#include <stdio.h>
#include <stdlib.h>
#include "ur_encode.h"

int main(int argc, char **argv) {
    static uint8_t psbt[65536];
    static char part[UR_PART_MAX_CHARS(400) + 1];
    ur_encoder_t e;

    if (argc != 4) {
        printf("usage: ur_frames PSBT_FILE FRAGMENT_BYTES OUT.txt\n");
        return 1;
    }
    FILE *f = fopen(argv[1], "rb");
    if (f == NULL) { printf("ur_frames: cannot open %s\n", argv[1]); return 1; }
    uint32_t len = (uint32_t)fread(psbt, 1, sizeof(psbt), f);
    fclose(f);
    uint32_t fragment = (uint32_t)strtoul(argv[2], NULL, 10);
    if (fragment < 10 || fragment > 400 || !ur_encoder_init(&e, psbt, len, fragment)) {
        printf("ur_frames: cannot split %s in parts of %s bytes\n", argv[1], argv[2]);
        return 1;
    }
    FILE *o = fopen(argv[3], "wb");
    if (o == NULL) { printf("ur_frames: cannot write %s\n", argv[3]); return 1; }
    for (uint32_t seq = 1; seq <= e.seq_len; seq++) {
        if (ur_encoder_part(&e, seq, part, sizeof(part)) == 0) { printf("ur_frames: part %u failed\n", (unsigned)seq); return 1; }
        fprintf(o, "%s\n", part);
    }
    fclose(o);
    printf("ur_frames: %s, %u parts of %u bytes\n", argv[3], (unsigned)e.seq_len, (unsigned)e.fragment_len);
    return 0;
}
