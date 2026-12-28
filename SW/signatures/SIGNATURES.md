# Firmware signatures

Every official `UPDATE.HEX` comes with an `UPDATE.SIG` made with
`lms_sign.html`, the page in this folder (RFC 8554 LMS, LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W8).
The bootloader checks it against the public key built into it
(`bootloader/src/boot_lms.c`) and shows "OFFICIAL FIRMWARE" in green, or
"UNOFFICIAL FIRMWARE" in red with the reason.

## Public key

Release key, made on 2026-12-16 for the units that are delivered, in the
bootloader since 2026-12-16 (BOOT 1.0):

```
000000060000000431d1f5d6053adbba65bfc5a75d90079d6c0e8ad60a92e80fef262370b84c8c6d2984fcd0b4d82f445280e4cd503d0b66
```

It replaces the key of 2026-11-11, which signed only test builds (indexes 0
and 1): its record and its signatures are kept in `old_keys/2026-11-11/` as
history. They do not verify with this key, so no test build of that key is
taken as official by a delivered unit (audit IND-H3, SR-CFG-005).

Anyone can check a firmware file against it: the SHA-256 of `UPDATE.HEX` is the
message signed, and `test/lms/verify_lms.py` is an independent verifier.

## The one rule: one index, one file

LMS is a one-time signature scheme with 1024 indexes (0 to 1023). **Each index
may sign only one file.** Signing two different files with the same index lets
anyone forge signatures: the key would have to be replaced in every device,
which needs a PICkit.

- Every file is a different signature: a new version, a rebuild with any
  change, and each language variant of the same version (English, Spanish...).
  Each one takes the next free index.
- Signing the very same file again with the same index is harmless: the page
  derives everything from the key, the index and the file, so it gives the same
  `UPDATE.SIG` byte for byte.
- Indexes are never reused, also when a release is withdrawn: a withdrawn file
  keeps its row.
- 1024 indexes are enough for many years of releases; at about 900 used, plan
  the next key (a bootloader update).

The signing page checks the index itself: it reads this file and the
`UPDATE.SIG` of every subfolder when it is given this folder. It refuses an index whose row here has another hash,
an index with no row here for this file (the row comes first, step 2), and one with an earlier signature that does not verify for the file
being signed; it proposes the next free index; and before signing it checks
that the words give the public key written above.

How to sign a release:

1. Build the release and compute the SHA-256 of `UPDATE.HEX`
   (`certutil -hashfile UPDATE.HEX SHA256` on Windows).
2. Add its row to the table below (index: the first after the last row; date,
   version, language, hash) and commit it **before** signing, so an index is
   never taken twice. Test signatures get a row too.
3. Copy this whole folder to a USB stick and take it to the signing
   computer; check the page there (next section).
4. Open `lms_sign.html` offline, press "Open the signatures folder" and choose
   this folder: the page reads the record and every earlier signature, takes
   the index, date and version from the row, and ticks "Test signature" when
   the notes of the row say test. Drop `UPDATE.HEX` and sign.
5. "Save into signatures/..." writes `<index>_<date>_<version>[_test]/` with
   `UPDATE.HEX` and `UPDATE.SIG` into the folder (Chrome and Edge; other
   browsers read the folder but give the new one as a .zip to extract here).
6. Bring the folder back and copy it over this one: `git status` must show the
   new subfolder only. Any other change (this file, the page) is a reason to
   stop and look. Add it with `git add SW/signatures` and commit it;
   publish `UPDATE.HEX` and `UPDATE.SIG` together.

## This folder

Every signature made with the key is kept here, test signatures included,
one subfolder per index with the file it signed:

```
signatures/
  SIGNATURES.md
  lms_sign.html                 the signing page
  000_<date>_<version>/         UPDATE.HEX  UPDATE.SIG
  001_<date>_<version>/         UPDATE.HEX  UPDATE.SIG
  old_keys/2026-11-11/          the retired key: its SIGNATURES.md and folders
```

The name starts with the index in three digits, so the folders sort in index
order, then the date of the row, the version and `test` for a signature that
is not a release. The files keep the names the bootloader reads, so the pair
can be copied to an SD card as it is. A signature is public: it only proves
that the key signed that file. Keep the `UPDATE.HEX` next to it, since
without it the signature cannot be checked again.
`test/lms/test_lms.js` checks that every row has its folder, named from the
row, with a signature that verifies for the hash of the row (and the
`UPDATE.HEX` of that hash when it is there), and that no folder lacks a row;
it checks each folder of `old_keys/` the same way against its own record and
key. The page reads only the folders at the first level, so `old_keys/` never
counts as an earlier signature of this key.

The root `.gitignore` lets every `UPDATE.HEX` and `UPDATE.SIG` of this folder
through (and `.gitattributes` here keeps git from changing their line
endings), so a plain `git add` takes them; no hook is needed (until 2026-12-17
they were ignored and a local pre-commit hook added them).

## The signing page

Before typing the words, check that the page is this one: a changed copy looks
the same and could send the words away (audit T3). Compare its hash with a
copy that did not travel with it: whoever could change the page on the USB
stick could change this file too (audit IND-L5). Take the hash below from git
on another computer (the repository page of this file), or write it down on
paper when the page is committed, and compare with that. On the signing
computer:

```
certutil -hashfile lms_sign.html SHA256
```

SHA-256 of lms_sign.html, as committed (the reference to check against an
independent copy, not the copy on the stick):

```
AE5715DEF148DCC8EBC08A9AD79534AD0CB92EDF360DF6682FEE94A2C55A7771
```

The hash changes with every change to the page: it is updated here in the same
commit (`test/lms/test_lms.js` fails otherwise). Take the page from git or from
the release, never from a link someone sends. `.gitattributes` here keeps git
from changing its line endings, which would change the hash.

Use a computer that stays offline until the browser is closed, a private window
with no extensions, and type the words (never paste them from a clipboard
manager). Close the browser afterwards: the words stay in its memory as text
that the page cannot overwrite until the browser process ends (audit IND-L6).
Better still, a system started live from a USB stick with no persistence, so
nothing of the session is left once it is shut down.

## Indexes used

The first row is the first release candidate signed with this key.

| Index | Date | Version | Language | SHA-256 of UPDATE.HEX | Notes |
|---|---|---|---|---|---|
| 0 | 2026-12-26 | v2.0rc1 | English | AFBF7D52D13F7276A9EFC5FBFCAEF80C1F851AB7F7A68C4E60EC928297949019 | Release candidate 1 |
| 1 | 2026-12-28 | v2.0rc2 | English | CDBEA0D317A25C0EF11024D2336F865C9E68994B108A0F7FD1AEC05364746B4B | Release candidate 2 |
