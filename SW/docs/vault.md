# Seedmate vault - specification

Implemented (section 12); this document describes the firmware as it is
(brought up to date on 2026-12-06, audit IND-L5; the header copy of
2026-12-12 and the corrections of the documentation review of 2026-12-18). Device tests VAULT-01 and WALLET-03.

The vault keeps small secrets on the seed SD card (notes, logins, card data,
passphrases, multisig wallets), encrypted with a key that only the loaded seed
(with its passphrase) can derive. The device itself still stores nothing: the
card holds ciphertext, the key lives in RAM only while the vault is open.

Goals, in order: no extra RAM, simple to implement and to audit, recoverable
without a Seedmate (with the offline HTML backup tool), transparent to the
user (rule 4).

Out of scope for now: Krux / KEF compatibility, export and import of the whole
vault, animated QR. They can be added later without changing this format.

## 1. Where it lives on the SD card

Same raw card as the seeds (see the SD layout in `CLAUDE.md`):

| Sectors | Content |
|---|---|
| 0 | Legacy seed slot 1 (read only) |
| 1..199 | Seed slots 2..200 |
| 200..499 | Free, reserved |
| **500** | **Copy of the vault header** (plain; since 2026-12-12) |
| **501** | **Vault header** (plain) |
| **502..2046** | **Vault records**, one per sector (1545 sectors) |
| 2047 | Card marker (INITIALIZE CARD) |

The vault needs a valid card marker to write, like the seeds. It does not
depend on the UNENCRYPTED SD SAVE setting (that one is only about seeds). INITIALIZE CARD
and WIPE ALL CARD destroy the vault (their warnings say so, and how many records are in use);
FORMAT FILES CARD refuses a card that has one.

CLONE SEED CARD (`src/sd_clone.c`, SR-SD-012) copies the records in use byte
for byte to the same sectors of another card, with the same map and counter
but a **new `vault_id`** (`vault_header_clone()`), so a change begun on one card
is never finished on the other ("CARD CHANGED"). No key is needed and none is
used: the records of every seed and passphrase are copied. The two cards go on
from the same counter, which is safe since the nonce is
HMAC-SHA256(key, counter, header, plaintext): two different texts never share
one. A copy of the seeds only gets an empty vault.

ERASE SECTOR (SD CARD menu) only takes the seed slots 2..200 (sectors 1..199,
"NOT A SEED" otherwise), so it cannot break vault records, the header or the
marker behind the vault's back.

## 2. Key

```
vault_key = BIP85 HEX, 32 bytes, index 8377      (m/83696968'/128169'/32'/8377')
```

- Derived from the BIP32 root of the seed on screen, passphrase included: each
  passphrase has its own vault, and a vault can be recovered from the words
  and the passphrase alone, with any BIP85 tool.
- 8377 = "SM" (ASCII 83, 77): a fixed index nobody uses by chance for something else.
- The slow part is the seed (PBKDF2, 2048 rounds of HMAC-SHA512, seconds); the
  BIP85 step is a few HMACs. The vault key is derived **together with the
  wallet keys** in `bip84_derive_keys()` (the same PBKDF2 run, no second wait)
  and kept in a 32 byte static next to the key cache, bound to the same
  `bip84_seed_tag`. A new passphrase derives it again with the other keys;
  UNLOAD SEED and `transition_to_main()` wipe it, and so does
  `load_wallet_keys()` when it drops the keys of another seed. Opening the
  vault then costs only reading the card.

## 3. Cipher

**AES-256-GCM**, 12 byte nonce, 16 byte tag.

- Why not ChaCha20-Poly1305 (the first idea): the recovery tool is an HTML page,
  and browsers have AES-GCM built in (WebCrypto), not ChaCha. AES is already in
  the vendored trezor-crypto; it costs a few KB more flash than ChaCha.
- Nonce = the first 12 bytes of `HMAC-SHA256(vault_key, write_counter (8 bytes,
  big endian) || plain header (8 bytes) || plaintext (476 bytes))`, stored in
  the record. `write_counter` is global to the vault (in the header) and goes
  up by one before every record write. The counter alone is not enough: it is
  in clear in the header, and someone who had the card twice could put an old
  header back and make the device use a counter again. With the text in the
  nonce, a repeated counter repeats the nonce only for the very same text,
  which gives the very same record and leaks nothing (security audit M3,
  2026-11-11). The camera-less device has no good random source; this needs
  none.
- Records written before 2026-11-11 have the nonce `write_counter || sector`.
  Readers never compute the nonce: they take the 12 bytes stored in the
  record, so both kinds open the same way (the HTML recovery page must do the
  same).
- Additional authenticated data = the 8 plain header bytes of the record
  (magic, version, sector, part): a record copied to another sector, or
  edited in its plain fields, fails the check.

## 4. Header sector (501, plain)

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic `SMVAULT` + 0x00 |
| 8 | 1 | Format version = 1 |
| 9 | 7 | Reserved, 0 |
| 16 | 8 | `write_counter`, big endian |
| 24 | 8 | `vault_id`: random number written by INITIALIZE CARD, identifies the card |
| 32 | 194 | Occupancy bitmap: bit n (byte n/8, bit n%8, LSB first) = sector 502+n in use (1545 bits) |
| 226 | 282 | Reserved, 0 |
| 508 | 4 | CRC32 of bytes 0..507 (`ur_crc32_update`) |

- INITIALIZE CARD writes the header: magic, version, `vault_id`, the first
  `write_counter` and an empty bitmap. Hash = SHA-256(entropy pool, timers,
  "VAULT"), where the pool is the one the Shamir coefficients use (timer jitter
  of every key press, `update_entropy_coefficients()`, cleared afterwards since
  both values are public): `vault_id` = bytes 0..7, first counter = bytes 8..15
  shifted right by one (top bit clear, it never wraps).
- The first counter is random, not 0: two cards holding a vault of the same
  seed (a copy, a second card), or the same card initialized again, would
  otherwise start at the same counter and reuse nonces with the same key,
  which breaks AES-GCM (XOR of the texts, forged records).
- A card whose header sector is blank (initialized before the vault existed)
  is offered "CREATE AN EMPTY VAULT" (nothing else on the card is touched; the
  marker and the blank sector are checked again after MAKE). A header with a
  bad magic, version or CRC is not used: its copy in sector 500 is read
  instead; when both are bad the vault is refused as a whole, "VAULT MAP
  DAMAGED / NOTHING IS WRITTEN / INITIALIZE ERASES SEEDS", and nothing is
  read or written: the bitmap cannot be trusted to say which sectors are
  records (and INITIALIZE CARD, the way to a new vault, would also erase the
  seeds of that card).
- The copy (sector 500, since 2026-12-12) is the same sector, written before
  the header on every change and each read back (`store_header()`, and
  `vault_header_create()` for INITIALIZE CARD and CREATE AN EMPTY VAULT); a
  sector that does not read back is written again, up to three times. A power
  cut half way through the header write leaves the copy, with the state
  after; one half way through the copy leaves the header, with the state
  before; nothing is written to the header when the copy could not be. Found
  by the power cut bench of the simulator (`test/sim/power_cuts.py`), where a
  torn header write made every entry unreachable. Firmware older than that
  reads only the header and never writes the copy: a card it changed keeps an
  older copy, which is read only if its header is damaged (then the state of
  the last change made by this firmware). Cards made by older firmware have
  no copy until their first change.
- The bitmap says which sectors are taken, not by whom: several vaults (other
  passphrases) can share a card without overwriting each other. It reveals how
  many sectors are used, nothing else.
- Write order for a new or edited entry: (1) the header with the counter
  advanced by the number of records (the nonces are recorded as used before
  any of them is written), (2) the records, each read back and decrypted,
  (3) the header with the new bits set and the old ones cleared, (4) the old
  records overwritten with zeros. A write that fails half way leaves the old
  entry and never a reused nonce, even if the vault is closed and opened again.
- `vault_id` is not secret. It only lets the device notice that the card in the
  slot is not the one the vault was opened from (see 5b): two cards that both
  have a vault have the same magic, but not the same random id.

## 5. Record sector (502..2046)

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | Magic `VR` |
| 2 | 1 | Version = 1 |
| 3 | 1 | Part: high nibble = part index (1..), low nibble = parts in the entry (1 or 2): 0x11 single, 0x12 / 0x22 two parts |
| 4 | 4 | Sector number, big endian (also in the AAD) |
| 8 | 12 | Nonce |
| 20 | 476 | Ciphertext |
| 496 | 16 | GCM tag |

Plaintext (476 bytes, always the full size, zero padded, so the length of the
content is hidden):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | Type (see 6) |
| 1 | 1 | Title length (0..20) |
| 2 | 20 | Title, printable ASCII, zero padded |
| 22 | 2 | Body length, big endian |
| 24 | 452 | Body |

- Notes, logins and every template: body = text, up to 400 characters (the
  size of the text editor buffer; no buffer is enlarged). One sector.
- Descriptors: body = compact binary wallet (see 7). One or two sectors.
- A record that does not authenticate with this vault's key belongs to another
  seed or passphrase (or is damaged): it is skipped. It is counted
  (`vault_others`) but the count is not shown: the screen does not reveal that
  other seeds or passphrases keep a vault on the card.

## 5b. Finding the entries of the loaded seed, and robustness

No index (a single sector holding the list would be a single point of failure,
and each passphrase would need its own): each record stands alone.

Opening the vault:

1. Read the header (sector 501): magic, version, CRC; if it is not valid, its copy (sector 500).
2. For every sector marked in the bitmap (free sectors are not read): read it
   and try to decrypt it with the vault key.
   - Tag verifies: ours. Keep its sector and title in the list.
   - Tag fails: another seed or passphrase (or damaged). Skip it (counted, not shown).
3. Sort the list alphabetically (insertion sort, in place, no recursion).

Done once when the vault is opened; while it is open the list is in RAM and
only the entry being viewed, edited or deleted is read again.

Time per marked sector: reading 512 B (about 1-2 ms) and AES-GCM over 476 B in
software (about 3-6 ms), so about 0.1-0.2 s for 20 entries, 1.3-2 s for 255,
8-12 s for a full card shared by several passphrases (estimates; device test
VLT-*). Meanwhile "READING THE ENTRIES" and "ENTRY n OF m" with a progress bar;
this step cannot be cancelled.

Possible later optimization, only if many entries of other passphrases make it
slow: a short keyed tag in clear per record (e.g. 4 bytes of HMAC(key, sector))
to skip other vaults' records without decrypting them. It depends on the
sector, so it does not link records of the same vault. Not in version 1; the
reserved bytes of the record header leave room for it.

Robustness:

- **Damaged map**: the SD controller handles physical sectors (wear leveling,
  bad block replacement, ECC), so a header damaged on the card itself was
  first taken as no design case; a power cut while it is written is one
  (found by the power cut bench on 2026-12-12). Since then the header has its
  copy in sector 500, each written and read back up to three times, and the
  copy is read when the header is not valid (section 4). With both bad, the
  vault refuses to write ("VAULT MAP DAMAGED"): it would otherwise think the
  card is empty and overwrite entries.
- **Card swapped**: the vault remembers `vault_id` and `write_counter` from the
  header it opened. Before every write (and every delete) it reads the marker
  and the header again; if the marker is gone, or the id or the counter differ,
  nothing is written: "CARD CHANGED, OPEN THE VAULT AGAIN".
- **Every write is read back and decrypted** before the header marks it and
  before an old version is freed; a failure says "SD WRITE ERROR" and keeps the
  old entry.
- Deleting is done only from the vault (its own entries), and the vault never
  touches the seed slots; ERASE SECTOR only touches the seed slots.

## 6. Entry types and templates

Every entry is a note: a title and a text. The type only says which template
it started from (the text is free once created) and how the device can use it.

| Type | Id | Created with | Template text |
|---|---|---|---|
| NOTE | 1 | Editor | (empty) |
| LOGIN | 2 | Editor | `SITE: ` / `USER: ` / `PASSWORD: ` |
| PASSPHRASE | 3 | Editor | (empty), title preset "PASSPHRASE"; its QR is the text only |
| CREDIT CARD | 4 | Editor | `NAME: ` / `NUMBER: ` / `EXPIRY: ` / `CVV: ` / `PIN: ` |
| EFF PASSWORD | 2 (LOGIN) | EFF dice generator | `PASSWORD: <generated>` |
| DESCRIPTOR | 16 | IMPORT DESCRIPTOR | Binary wallet, not editable |

- More templates later (WIFI, SSH, BANK ACCOUNT, SERVER...) are only a name and
  a text: no format change.
- PASSPHRASE is kept as a type: it starts as an empty note (no template, title
  preset "PASSPHRASE", editable), its QR holds only the text (never the title),
  and PASSPHRASE > FROM VAULT lists only these entries and loads the text
  (refused, with the reason, unless it is one printable line). Its warning: it
  is stored next to its seed, so it should live in the vault of the seed
  without passphrase.
- The text editor gets two new keys, made by splitting the RETURN key in three
  columns: RETURN (as today), **QR** and a **die** drawing:
  - **Die** (EFF): opens the EFF dice generator and inserts the result at the
    cursor.
  - **QR**: opens the QR READER; the text read is previewed in full with its
    length and inserted at the cursor only after OK (BACK discards it). Only
    printable ASCII is accepted, and it must fit in the 400 characters left;
    otherwise the reason is shown and nothing is inserted.

## 7. Descriptors without extra RAM

The loaded multisig wallet is already in RAM (`ms_wallet`). The vault stores a
binary copy of it (`desc_pack()` / `desc_unpack()` in `descriptor.c`), never
the descriptor text:

```
format = 2 (1) | threshold (1) | key count (1) |
flags (1: bit 0 sorted, bit 1 had a checksum, bit 2 nested, bit 3 testnet) |
per key: fingerprint (4) | origin_len (1) | origin (4 x 4, big endian) |
         chain code (32) | public key (33) |
         has xpub data (1) | depth (1) | parent fingerprint (4) | child (4)   = 96 bytes each
```

Format 1 (86 bytes per key, without the xpub data; saved before 2026-11-18)
still unpacks, but such a wallet cannot be exported back as its BIP389 line.
`desc_unpack()` is strict: an unknown format, a length that does not match,
an origin longer than 4 steps, a key that is not compressed or the same key
twice is refused.

- The origin path is kept: it gives "SWITCH TO ACCOUNT n" when our key is
  there for another account, as with IMPORT DESCRIPTOR.
- Body of the first record: the sector of the second record (2 bytes, big
  endian, 0 if there is none), then the packed wallet; the second record
  holds the rest. Up to 4 keys fit in one record (388 of 450 bytes); 5 to 7
  keys take two records (parts 0x12 and 0x22), each encrypted and
  authenticated on its own. The list shows only the first; DEL frees both.
- Saving and loading go one record at a time through `buffer`; the packed
  wallet waits in the park area of the fountain buffer (606 bytes at most).
- Loading a DESCRIPTOR entry runs the same checks as IMPORT DESCRIPTOR
  (`descriptor_check_and_load()`: our key must be one of the cosigners, the
  account must match, review screen) before it becomes the active wallet.
- It is shown (policy, fingerprints, receive address 0) but not edited; to
  change it, import the new one and delete the old entry.
- Saved from VAULT > NEW ENTRY > MULTISIG DESCRIPTOR, with no editor: FROM QR
  (the IMPORT DESCRIPTOR scan, UR or static text QR; our m/48'/0'/n'/2' key
  must be a cosigner, derived first if needed, so it also works in single
  sig mode; the review has OK = SAVE and the active wallet is not changed)
  or CURRENT MS DESCRIPTOR (the wallet loaded now; dark gray and skipped when
  there is none). Not from SD: the vault card holds no file system. Title
  "MULTISIG m OF n XXXX" ("TESTNET m OF n XXXX" on testnet; 4 hex digits of a
  SHA256 of the packed wallet), one confirmation with the cosigner
  fingerprints (ours in green). LOAD in single sig mode first offers the
  switch of the wallet config to multisig (SWITCH WALLET CONFIG, as for a
  PSBT), then the review.
- Also loaded from IMPORT DESCRIPTOR > FROM VAULT (multisig menu): the list of
  the vault's DESCRIPTOR entries only; after a wallet is loaded it returns to
  the IMPORT DESCRIPTOR menu, BACK in the review returns to the list.

## 8. RAM

Nothing new is allocated, but buffers are shared, so who uses what is fixed:

| Buffer | Size | Use while the vault is open |
|---|---|---|
| `buffer` (SD sector) | 512 B | SD reads and writes of one record (ciphertext); the text being edited while the editor is open (no SD I/O then); the text of a QR being shown |
| Fountain scratch | 8.7 KB | List: 255 x 24 B (sector 2, type 1, title 21) = 6.1 KB, bitmap copy 194 B; the last 512 B belong to the QR key of the editor |
| Vault key | 32 B static | From wallet load to UNLOAD SEED (see 2) |

- At most **255 entries** per vault (the list area).
- The QR insert key of the editor reads into the last 512 B of the fountain
  buffer (`editor_qr_read()`): `buffer` holds the text being edited and the
  start of the fountain buffer the list.
- Everything is wiped when leaving the vault.

Titles and texts are shown as typed (lower case allowed), as data, like the
EFF password; the screens' own texts stay upper case.

## 9. Screens

All of them with the button grid (rule 6), titles centered in light gray (rule 7).

**Opening** (wallet menu > VAULT): the card is started again (it may have been
changed for a file card since), "VAULT xxxxxxxx" (master fingerprint of the
seed + passphrase in use), "READING THE ENTRIES" and "ENTRY n OF m" with the
progress bar. The key is already derived with the wallet keys; this step
cannot be cancelled.

**List** (alphabetical by title):

```
        VAULT 73C5DA0A
 CREDIT CARD
 PROTON EMAIL
 STRIPE LOGIN
 WHATSAPP 2FA
 NEW ENTRY
 4 ENTRIES                [BACK][ ^ ][LOAD]
                          [DEL ][ v ][EDIT]
```

The count at the bottom left is of our entries only.

- UP / DOWN move (pages when there are more than fit), BACK leaves the vault.
- On an entry: OK = LOAD (view), LEFT = DEL, RIGHT = EDIT.
- On NEW ENTRY: OK = NEW; LEFT and RIGHT do nothing and are not shown.
- First time: "EMPTY VAULT" and only NEW ENTRY.
- Coming back from an entry, the cursor stays on it.

**New entry menu**: NOTE, LOGIN, PASSPHRASE, CREDIT CARD, EFF PASSWORD,
MULTISIG DESCRIPTOR (section 7).
- Templates open the editor with the template text and the cursor on the title.
- EFF PASSWORD opens the EFF dice generator; at the end the editor opens with
  `PASSWORD: <generated>` as text and the cursor on the title.
- SAVE in the editor asks "SAVE TO VAULT? 'TITLE', 1 SECTOR" (BACK edits again).

**View** (LOAD): title and full text, UP / DOWN scroll, BACK returns to the
list, OK = QR of title and text together (the scanning side picks what it
needs), or of the text only for a PASSPHRASE entry; a text too long for one QR
says so ("TOO LONG FOR A QR"). The text is shown as is, passwords included.
The QR of an entry exists only here, in VIEW.

**Edit** (EDIT): the editor with the current title and text (with the EFF and
QR insert keys; no way to show the entry as a QR while editing); SAVE asks for
confirmation, writes the new version into free sectors and only then frees the
old ones (a write error never loses the entry).

**Delete** (DEL): red confirmation "DELETE 'TITLE'?" (BACK / DEL); the record is
overwritten with zeros and its bit cleared.

**Errors**, in plain words: "CARD NOT INITIALIZED", "SD READ ERROR",
"SD WRITE ERROR", "VAULT MAP DAMAGED" (bad header, or a write counter that
would wrap), "CARD CHANGED" (another card, or the header changed, since the
vault was opened), "VAULT FULL" (no free sector or 255 entries), "ENTRY
DAMAGED" (fails authentication while it was expected to be ours, or its
fields are out of range), "TITLE NEEDED", "BATTERY TOO LOW" (a write refused
under 2.95 V).

Plain text (note, title, key) is wiped from RAM after viewing or editing and
when leaving the vault.

## 10. Recovery without a Seedmate

Through the offline HTML backup page (Seedmate_HTML_backup, tab SD card, since
2026-12-23; it reads the seed slots too):

1. Read the first 1 MB of the card into an image file (`dd` on Linux/macOS, a
   disk editor that opens it read only on Windows; the page says how). This breaks the "never put the seed card in a PC" rule, so it
   is documented as an emergency procedure only, on an offline computer.
2. In the HTML page: load the image, type the words and the passphrase.
3. The page derives the key (BIP39 PBKDF2-HMAC-SHA512 and BIP32 / BIP85
   hardened steps; no elliptic curve point needed) and opens every record that the
   map marks as in use, showing titles and texts, a descriptor as the line that
   EXPORT DESCRIPTOR writes. Its SHA, HMAC and AES are in the page, since a page
   opened from a disk may have no WebCrypto.
4. A damaged header is replaced by its copy (sector 500); with both damaged,
   which the device refuses, the page tries every record and warns that old
   versions of entries may appear.

This document is the specification the page follows; the page publishes it too
(Build your own, with test vectors), and `test/backup/check_spec.py` opens a
vault written by the firmware's code from that text alone.

## 11. Cost estimate

- Flash: AES + GCM from trezor-crypto, the vault screens and the format, around
  10-14 KB (169.4 KB of 238 KB used when this was written; 222 KB on 2026-12-27).
  Measured with step 7: about 16 KB
  (AES-GCM 6.5 KB, format 2 KB, screens 6 KB, the rest editor and EFF keys).
- RAM: none new (see 8).

## 12. Order of work

Each step builds, is tested and can be committed on its own; the firmware keeps
working between steps.

1. *(done)* **Protect the vault area**: ERASE SECTOR limited to the seed slots
   (sectors 0..199). Small, and needed before any vault data exists.
2. *(done, device timing still to measure)* **Vault key**: BIP85 HEX derivation (index 8377) sharing the steps of
   `bip85_derive_entropy()`, computed in `bip84_derive_keys()` with the wallet
   keys, cached and wiped with them. Host test with the BIP85 spec's HEX
   vector. Measure on the device how long the PBKDF2 and the BIP85 step take.
3. *(done: crypto and host tests; device timing when the screens use it.
   The Python reference is OpenSSL's AES-GCM, so no separate NIST vectors)*
   **AES-256-GCM**: link the trezor-crypto AES (smallest table option) and
   GCM, record encrypt / decrypt with nonce and AAD as in section 3. Host tests
   with NIST GCM vectors and byte-exact records against a Python reference
   (`test/vault/gen_vault.py`, also the reference for the HTML page). Measure
   on the device the time to read and decrypt one record; flash report.
4. *(done, host tested; reached by the screens of step 7)* **Format** (`vault.c`, no UI): header (magic, `vault_id`, counter, bitmap,
   CRC) written by INITIALIZE CARD *(done)*, free sector search, write and read-back
   check, delete, edit (new sector first, then free the old one), card swapped
   check (marker, `vault_id` and counter read again before every write),
   no write with a damaged header. Host test with a mock SD card: no nonce
   reused, a swapped card is refused.
5. *(done: `vault_scan()`, host tested)* **Listing**: scan the marked sectors, keep ours, count the others, sort
   alphabetically in the fountain buffer, 255 entries; host test.
6. *(done)* **Text editor keys**: the RETURN key split in three columns, RETURN, **QR**
   and a **die** (EFF). The die runs the EFF dice generator turned into a
   function that both TOOLS and the editor call; QR scans into the end of the fountain buffer,
   previews with the length, and OK inserts at the cursor (400 character
   limit, printable ASCII only). Useful already for the passphrase.
7. *(done; also a card initialized before the vault existed, whose header
   sector is blank, is offered "CREATE AN EMPTY VAULT" without touching
   anything else; other keys' records are counted but not shown)*
   **Vault screens, notes**: VAULT in the wallet menu, opening with progress
   and the fingerprint, "EMPTY VAULT", list (LOAD / DEL / EDIT / NEW, paging,
   cursor kept), view with scroll and QR (VIEW only), new entry menu with
   NOTE, LOGIN and CREDIT CARD templates, title of 20 characters, save and
   delete confirmations, every error of section 9 and 5b.
   Build and memory report.
8. *(done with step 7)* **EFF PASSWORD** in the new entry menu: generator, then the editor with
   `PASSWORD: <generated>` and the cursor on the title.
9. *(done: PASSPHRASE > FROM VAULT lists the PASSPHRASE entries, shows the
   chosen one in full and USE makes it the passphrase)* **PASSPHRASE** entries: empty note with the preset title, text-only QR
   *(these two done with step 7)*, PASSPHRASE > FROM VAULT lists them and loads the text.
10. *(done, saved from NEW ENTRY > MULTISIG DESCRIPTOR, see section 7)* **DESCRIPTOR** entries: SAVE TO VAULT on the descriptor review, one or two
    records through `buffer`, listed in both modes; in single sig the switch to
    multisig is offered first; always through `descriptor_check_and_load()`.
11. *(done: `CLAUDE.md`, this document, device tests VAULT-01 and WALLET-03; to run
    on real cards: timings, full vault, two passphrases on one card, card
    swapped with the vault open)* **Documentation and device tests**.
12. *(done on 2026-12-23, bench `test/backup/`, device test OPSEC-02)* The vault in
    the offline HTML backup page.
