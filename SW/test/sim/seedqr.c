// The SeedQR text (four digits per word, its index in the BIP39 list) of the
// words given, for the simulator's "scan text": how a seed other than the
// abandon one is loaded without typing it.
//   seedqr word word ...
// Build: see build_sim.bat
#include <stdio.h>
#include "words_opt.h"

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        int index = wordlist_find(&bip39_list, argv[i]);
        if (index < 0) { fprintf(stderr, "seedqr: not a BIP39 word: %s\n", argv[i]); return 1; }
        printf("%04d", index);
    }
    printf("\n");
    return 0;
}
