// Requirements (SRS): SR-QR-007, SR-QR-008
// Host test of the QR generator (src/QRCode-master): for every version the
// firmware makes (1 to 11) and every error correction level, the longest
// text the standard (ISO/IEC 18004, table 7) gives is taken and one
// character more is refused, in the three modes, and nothing is written past
// the modules of the code; a version or a level out of range is refused; and
// asking version by version, as draw_text_qr_view() does, finds the smallest
// one for every length up to the 320 characters of QR FROM TEXT.
//
//   gcc -std=gnu99 -O1 -Wall -I../../src/QRCode-master/src -o test_qr test_qr.c ../../src/QRCode-master/src/qrcode.c
//   ./test_qr
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include "qrcode.h"

// [mode][level L M Q H][version - 1]; modes: numeric, alphanumeric, bytes
static const uint16_t capacity[3][4][11] = {
    {{41, 77, 127, 187, 255, 322, 370, 461, 552, 652, 772},
     {34, 63, 101, 149, 202, 255, 293, 365, 432, 513, 604},
     {27, 48, 77, 111, 144, 178, 207, 259, 312, 364, 427},
     {17, 34, 58, 82, 106, 139, 154, 202, 235, 288, 331}},
    {{25, 47, 77, 114, 154, 195, 224, 279, 335, 395, 468},
     {20, 38, 61, 90, 122, 154, 178, 221, 262, 311, 366},
     {16, 29, 47, 67, 87, 108, 125, 157, 189, 221, 259},
     {10, 20, 35, 50, 64, 84, 93, 122, 143, 174, 200}},
    {{17, 32, 53, 78, 106, 134, 154, 192, 230, 271, 321},
     {14, 26, 42, 62, 84, 106, 122, 152, 180, 213, 251},
     {11, 20, 32, 46, 60, 74, 86, 108, 130, 151, 177},
     {7, 14, 24, 34, 44, 58, 64, 84, 98, 119, 137}},
};
static const uint8_t level[4] = {ECC_LOW, ECC_MEDIUM, ECC_QUARTILE, ECC_HIGH};
static const char filler[3] = {'7', 'K', 'k'};

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failures++; } } while (0)

static uint8_t modules[1024];
static char text[2000];

static int make(int version, int ecc, int mode, int len) {
    QRCode qr;
    memset(text, filler[mode], (size_t)len);
    text[len] = '\0';
    memset(modules, 0xA5, sizeof(modules));
    int r = qrcode_initText(&qr, modules, (uint8_t)version, (uint8_t)ecc, text);
    size_t used = (version >= 1 && version <= 11) ? qrcode_getBufferSize((uint8_t)version) : 0;
    for (size_t i = used; i < sizeof(modules); i++) if (modules[i] != 0xA5) { CHECK(!"written past the modules"); break; }
    return r;
}

int main(void) {
    for (int m = 0; m < 3; m++) {
        for (int e = 0; e < 4; e++) {
            for (int v = 1; v <= 11; v++) {
                int n = capacity[m][e][v - 1];
                CHECK(make(v, level[e], m, n) >= 0);
                CHECK(make(v, level[e], m, n + 1) < 0);
                CHECK(make(v, level[e], m, 1900) < 0);
            }
        }
    }
    CHECK(make(0, ECC_LOW, 2, 1) < 0);
    CHECK(make(12, ECC_LOW, 2, 1) < 0);
    CHECK(make(40, ECC_LOW, 2, 1) < 0);
    CHECK(make(1, 4, 2, 1) < 0);
    // QR FROM TEXT: the smallest version with M, then with L
    for (int n = 1; n <= 320; n++) {
        int found = 0, want = 0;
        for (int l = 1; l >= 0 && found == 0; l--) {
            for (int v = 1; v <= 11 && found == 0; v++) if (make(v, l ? ECC_MEDIUM : ECC_LOW, 2, n) >= 0) found = v + 100 * l;
        }
        for (int l = 1; l >= 0 && want == 0; l--) {
            for (int v = 1; v <= 11 && want == 0; v++) if (n <= capacity[2][l ? 1 : 0][v - 1]) want = v + 100 * l;
        }
        CHECK(found == want && found != 0);
    }
    printf(failures ? "%d of %d CHECKS FAILED\n" : "ALL TESTS PASSED (%d checks)\n", failures ? failures : checks, checks);
    return failures != 0;
}
