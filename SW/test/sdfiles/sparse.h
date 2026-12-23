// A card of any size of which only the sectors written are kept (the others
// read as 0xE5), and its file: the number of sectors, then each sector kept
// (its number and 512 bytes)
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SLOTS (1u << 21)
static uint32_t card_sectors, slot_of[SLOTS], used;     // Sector + 1, 0: free
static uint32_t used_list[SLOTS];
static uint8_t (*slot_data)[512];

static uint32_t find_slot(uint32_t sector) {
    uint32_t h = (sector * 2654435761u) >> 11;
    while (slot_of[h] != 0 && slot_of[h] != sector + 1u) h = (h + 1u) % SLOTS;
    return h;
}

static void card_write(uint32_t sector, const uint8_t *b) {
    uint32_t h = find_slot(sector);
    if (slot_of[h] == 0) {
        if (used == SLOTS / 2u) { printf("sparse card full\n"); exit(1); }
        slot_of[h] = sector + 1u;
        used_list[used++] = h;
    }
    memcpy(slot_data[h], b, 512);
}

static void card_read(uint32_t sector, uint8_t *b) {
    uint32_t h = find_slot(sector);
    if (slot_of[h] == 0) memset(b, 0xE5, 512);
    else memcpy(b, slot_data[h], 512);
}

static void card_clear(uint32_t sectors) {
    if (slot_data == NULL) slot_data = malloc((size_t)SLOTS * 512u);
    if (slot_data == NULL) { printf("no memory\n"); exit(1); }
    for (uint32_t i = 0; i < used; i++) slot_of[used_list[i]] = 0;
    used = 0;
    card_sectors = sectors;
}

static inline void card_save(const char *path) {
    FILE *f = fopen(path, "wb");
    if (f == NULL) { printf("cannot write %s\n", path); exit(1); }
    fwrite(&card_sectors, 4, 1, f);
    for (uint32_t i = 0; i < used; i++) {
        uint32_t s = slot_of[used_list[i]] - 1u;
        fwrite(&s, 4, 1, f);
        fwrite(slot_data[used_list[i]], 512, 1, f);
    }
    fclose(f);
}

static inline bool card_load(const char *path) {
    FILE *f = fopen(path, "rb");
    uint32_t n, s;
    uint8_t b[512];
    if (f == NULL || fread(&n, 4, 1, f) != 1) return false;
    card_clear(n);
    while (fread(&s, 4, 1, f) == 1 && fread(b, 512, 1, f) == 1) card_write(s, b);
    fclose(f);
    return true;
}
