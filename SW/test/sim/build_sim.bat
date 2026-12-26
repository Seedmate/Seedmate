@echo off
rem Builds the Seedmate simulator: the firmware sources, unchanged, on the PC
rem hardware layer of sim.c (definitions.h of this folder stands in for the
rem generated one), and fat_card.exe, which makes and reads FAT card images
rem with the application's FatFs. Then runs the scripts, compares their
rem screenshots with the references in ref\ and the PSBTs signed on the file
rem card with those of the independent Python signer (needs Python).
rem
rem   build_sim.bat          build, run, compare with ref\
rem   build_sim.bat accept   build, run, and make the screenshots the references
rem                          (only after looking at each one in out\)
rem
rem The image is linked below 4 GB without address randomization: the firmware
rem keeps addresses in 32 bits (its stack measurement), as on the device.
setlocal
set S=..\..\src
set P=..\psbt
gcc -std=gnu99 -O1 -Wall -I. -I%S% -c -o sim.o sim.c
if errorlevel 1 exit /b 1
rem main() of the firmware becomes firmware_main()
gcc -std=gnu99 -O1 -w -Dmain=firmware_main -DNDEBUG -I. -I%S% -I%S%\SSS -I%S%\crypto ^
  -Wl,--image-base,0x10000000 -Wl,--disable-dynamicbase ^
  -Wl,--wrap=point_multiply -Wl,--wrap=scalar_multiply -Wl,--wrap=ecdsa_get_public_key33 -Wl,--wrap=consteq -o seedmate_sim.exe ^
  sim.o %S%\main.c %S%\screens.c %S%\TFT.c %S%\snake.c %S%\EFF_short.c ^
  %S%\psbt.c %S%\psbt_sign.c %S%\descriptor.c %S%\ur_encode.c %S%\recovery.c %S%\vault.c %S%\kef.c ^
  %S%\bip85.c %S%\nostr.c %S%\kdf.c %S%\sha256.c %S%\sha512.c %S%\fountain.c %S%\sampler.c %S%\prng.c ^
  %S%\bytewords.c %S%\bbqr.c %S%\sd_files.c %S%\sd_clone.c %S%\ff_ascii.c %S%\fatfs\ff.c %S%\QRCode-master\src\qrcode.c ^
  %S%\SSS\shamir.c %S%\SSS\memzero.c ^
  %S%\crypto\bip32.c %S%\crypto\bignum.c %S%\crypto\ecdsa.c %S%\crypto\secp256k1.c %S%\crypto\ripemd160.c ^
  %S%\crypto\segwit_addr.c %S%\crypto\consteq.c %S%\crypto\aes\aescrypt.c %S%\crypto\aes\aeskey.c ^
  %S%\crypto\aes\aestab.c %S%\crypto\aes\aesgcm.c %S%\crypto\aes\gf128mul.c
if errorlevel 1 exit /b 1
gcc -std=c99 -O1 -Wall -DSD_FILES_HOST_TEST -DFF_USE_MKFS=1 -I%S% -I%S%\SSS -o fat_card.exe fat_card.c ^
  %S%\sd_files.c %S%\fatfs\ff.c %S%\ff_ascii.c %S%\SSS\memzero.c
if errorlevel 1 exit /b 1
gcc -std=c99 -O1 -Wall -I%S% -o ur_frames.exe ur_frames.c %S%\ur_encode.c %S%\bytewords.c %S%\descriptor.c %S%\sha256.c
if errorlevel 1 exit /b 1
rem A helper for writing scripts: the SeedQR digits of a list of words
gcc -std=c99 -O1 -Wall -I%S% -I%S%\SSS -o seedqr.exe seedqr.c %S%\EFF_short.c %S%\SSS\memzero.c
if errorlevel 1 exit /b 1
if not exist out mkdir out
if not exist ref mkdir ref
rem The scripts, in this order: sd_load uses the card image sd leaves in out\,
rem settings_2 the settings file of settings_1, the sign scripts the file card,
rem sign_qr the frames of the animated QR
del /q out\*.png out\*.img out\*.psbt out\*.txt 2>nul
.\fat_card.exe make out\fat_card.img 16 "%P%\abandon high r.psbt" "%P%\abandon taproot.psbt" "%P%\MSNDESC.TXT"
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_ms.img 16 "%P%\abandon nested multisig.psbt" "%P%\MSNDESC.TXT" "%P%\MSNCOLD.TXT"
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_types.img 16 "%P%\abandon legacy.psbt" "%P%\abandon nested.psbt"
if errorlevel 1 exit /b 1
set M=%P%\malicious
.\fat_card.exe make out\fat_hostile.img 16 %M%\OWN-fee_quarter_over.psbt %M%\OWN-op_return_burn.psbt ^
  %M%\OWN-segwit_no_prev_tx.psbt %M%\TX-08.NONE.psbt %M%\TX-21.claims_us_pays_other.psbt ^
  %M%\XTRAS.TRUNCATED_PSBT.psbt %M%\XTRAS.WITNESS_NONWITNESS_MISMATCH.psbt
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_locks.img 16 %M%\OWN-duplicate_input.psbt %M%\OWN-locktime_date.psbt ^
  %M%\OWN-locktime_height.psbt %M%\OWN-relative_lock_blocks.psbt %M%\OWN-relative_lock_time.psbt
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_warn2.img 16 %M%\OWN-branch_receive_250.psbt %M%\OWN-branch_receive_over.psbt ^
  %M%\OWN-fee_five_btc.psbt %M%\OWN-fee_nine_per_cent.psbt %M%\OWN-fee_rate_limit.psbt ^
  %M%\OWN-relative_lock_longest.psbt %M%\OWN-relative_lock_mixed.psbt %M%\OWN-relative_lock_one.psbt
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_test.img 16 "%P%\abandon testnet.psbt" "%P%\abandon high r.psbt"
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_mst.img 16 "%P%\MSTDESC.TXT" "%P%\MSTCOLD.TXT"
if errorlevel 1 exit /b 1
rem A full file card (2 MB, FILLER.BIN takes what is left), one with 105 PSBT files, and the
rem nested multisig descriptor with its fake change PSBT
.\fat_card.exe make out\fat_full.img 2 "%P%\abandon high r.psbt"
if errorlevel 1 exit /b 1
.\fat_card.exe fill out\fat_full.img
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_many.img 16 "%P%\abandon taproot.psbt"
if errorlevel 1 exit /b 1
.\fat_card.exe many out\fat_many.img 104 "%P%\abandon high r.psbt"
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_ms_attack.img 16 "%P%\MSNDESC.TXT" "%P%\MSNATTACK.PSB"
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_ms_other.img 16 "%P%\MSNDESC.TXT" "%P%\MSNOTHER.PSB"
if errorlevel 1 exit /b 1
rem Descriptors that must be refused, and the PSBT with most warnings with and without its previous tx
python ms_refusals.py out\msref
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_refusals.img 16 out\msref\A-NOTOURS.TXT out\msref\B-NOMATCH.TXT out\msref\C-CHECKSUM.TXT ^
  out\msref\D-MIXED.TXT %P%\MSACCBIG.TXT %P%\MSDESC.TXT %P%\MSNDESC.TXT %P%\MSTDESC.TXT %P%\MSTHRBIG.TXT
if errorlevel 1 exit /b 1
python -c "import base64, os, sys; os.makedirs('out/b64', exist_ok=True); open('out/b64/HIGHR.TXT', 'w', newline='\n').write(base64.b64encode(open(sys.argv[1], 'rb').read()).decode() + '\n')" "%P%\abandon high r.psbt"
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_msd.img 16 "%P%\MSDESC.TXT"
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_b64.img 16 out\b64\HIGHR.TXT "%P%\MSDESC.TXT"
if errorlevel 1 exit /b 1
python ms_account.py out\msacc
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_msacc.img 16 out\msacc\MSACC1.TXT "%P%\MSDESC.TXT"
if errorlevel 1 exit /b 1
python taproot_all.py make out\tap_all.psbt
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_tap_all.img 16 out\tap_all.psbt
if errorlevel 1 exit /b 1
python ms_big.py out\ms12
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_ms7.img 16 out\ms12\MS7.TXT out\ms12\MSUNSORT.TXT
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_warnings.img 16 %M%\OWN-three_warnings.psbt "out\msref\four warnings.psbt"
if errorlevel 1 exit /b 1
rem The PSBTs and files of confirm_pages, review_*, bad_files and no_free_name, the last with
rem a name that is not ASCII (written in the directory of the image), and the UR codes of ur_scan
python review_psbts.py out\review
if errorlevel 1 exit /b 1
set R=out\review
.\fat_card.exe make out\fat_review.img 16 %R%\A-ALLBACK.psbt %R%\B-P2WSH.psbt %R%\C-ONLYDATA.psbt %R%\C1-1234BTC.psbt ^
  %R%\D-WARNINGS.psbt %R%\E-MIXED.psbt %R%\F-3OF5.psbt %R%\G-ZERO.psbt %R%\H-LONGPATH.psbt %M%\XTRAS.MISSING_UTXO.psbt
if errorlevel 1 exit /b 1
.\fat_card.exe make out\fat_bad_files.img 16 %R%\1BOM.TXT %R%\2BADB64.TXT %R%\3EMPTY.PSB %R%\4NOTPSBT.TXT ^
  %R%\5BIGB64.TXT %R%\6TOOBIG.psbt "%R%\qXqqq name.psbt" %R%\BIGDESC.TXT
if errorlevel 1 exit /b 1
python review_psbts.py --accent out\fat_bad_files.img
if errorlevel 1 exit /b 1
set N=%R%\names
.\fat_card.exe make out\fat_names.img 16 %N%\full.psbt %N%\full-signed.psbt %N%\full-signed-2.psbt %N%\full-signed-3.psbt ^
  %N%\full-signed-4.psbt %N%\full-signed-5.psbt %N%\full-signed-6.psbt %N%\full-signed-7.psbt %N%\full-signed-8.psbt %N%\full-signed-9.psbt
if errorlevel 1 exit /b 1
python ur_codes.py out\ur
if errorlevel 1 exit /b 1
.\ur_frames.exe "%P%\abandon high r.psbt" 100 out\ur_high_r.txt
if errorlevel 1 exit /b 1
python bbqr_frames.py "%P%\abandon taproot.psbt" Z P 224 out\bbqr_taproot.txt
if errorlevel 1 exit /b 1
set FAILED=0
for %%s in (smoke sd sd_load settings_1 settings_2 sign_sd sign_taproot qr recovery sign_qr ms bbqr desc_qr faults ^
            sign_legacy sign_nested hostile seed_card battery idle bip85 derive coins xor kef kef_load ^
            shamir shamir_merge testnet tools wipe obfus_not obfus_swap cards seedqr vault_desc vault_desc_load ^
            qrcodes obfus_shift signed_qr export_desc erase dice poker stopwatch string_hash word_pick triple ^
            mix string_hash_05 obfus_xor obfus_add transcript transcript_wrong vault_passphrase ^
            vault_entries vault_edit ms_testnet settings_more decoy_1 decoy_2 update seed24 ^
            resources decoy_skip kef_iter_1 kef_iter_2 legacy_slot idle_recovery shamir_ids locks) do (
  if "%1"=="accept" (
    .\seedmate_sim.exe %%s.txt out 1
  ) else (
    .\seedmate_sim.exe %%s.txt out 1 ref
  )
  if errorlevel 1 set FAILED=1
)
rem The card of sd.txt without its vault header and its copy, as one initialized before the vault
python -c "d = bytearray(open('out/sd_card.img', 'rb').read()); d[500 * 512:502 * 512] = bytes(1024); open('out/sd_card_no_vault.img', 'wb').write(d)"
if errorlevel 1 set FAILED=1
rem The card of sd.txt with its vault made full, then the scripts that use it and the rest
python vault_full.py out\sd_card.img out\sd_card_vault_full.img
if errorlevel 1 set FAILED=1
rem The same card with its vault header and the copy both damaged
python -c "d = bytearray(open('out/sd_card.img', 'rb').read()); d[500 * 512 + 20] ^= 255; d[501 * 512 + 20] ^= 255; open('out/sd_card_map.img', 'wb').write(d)"
if errorlevel 1 set FAILED=1
rem A card with 12 seeds and 50 notes for clone_passes.txt
python clone_card.py out\clone_big.img 12 50
if errorlevel 1 set FAILED=1
rem The shares shamir_ids.txt saved (slots 4 and 5) and the seed of slot 2 as a card of the
rem first Seedmate: from sector 0, no marker, no vault, no share ID
python legacy_card.py out\sd_card_ids.img out\sd_card_legacy.img 4 5 2
if errorlevel 1 set FAILED=1
for %%s in (load_checks addresses passphrase seed24_backup xor_size card_full many_files vault_full ^
            scan_refusals ms_attack ms_other config_desc_lock kef_qr kef_passphrase vault_other shamir_ids_merge legacy_shares vault_seed_note ^
            setting_failed shamir_kn scan_error load_words_qr ms_refusals warnings text_qr text_qr_seed ^
            card_swap card_swap_erase coins_mixed ms_big ms_big_load ms_big_del scan_ms sign_b64 bip85_wallet xor_sd ^
            ms_pages review_ms dice_del cards_del ms_account sign_tap_all settings_reset bip85_back idle_scan ^
            sdsc sdsc_read sdsc_large sdsc_sign confirm_pages review_mix review_large review_long_path bad_files ^
            no_free_name scan_types scan_ms_nested ur_scan desc_ur ur_fallback password_rows vault_pick_ms ^
            vault_map opsec_sd opsec_slots opsec_kbd cards_kbd shamir_kbd xor_slots kef_15 recovery_swap ^
            recovery_right recovery_stop obfus_right editor_full xor_three scan_lossy bbqr_line_error ^
            split_idle split_idle_all stack_stop warnings_2 spaces spaces_used ^
            stopwatch_back shamir_back fault_stop cpu_stop sd_crc sd_nocrc late_card share_wallet share_split_wallet ^
            vault_only editor_cancel format format_refused format_fails ^
            clone clone_passes clone_refused clone_fails) do (
  if "%1"=="accept" (
    .\seedmate_sim.exe %%s.txt out 1
  ) else (
    .\seedmate_sim.exe %%s.txt out 1 ref
  )
  if errorlevel 1 set FAILED=1
)
rem The copies of CLONE SEED CARD against their originals, and the original not changed
python check_clone.py out\sd_card.img out\clone.img
if errorlevel 1 set FAILED=1
python check_clone.py out\sd_card.img out\clone_seeds.img --seeds-only
if errorlevel 1 set FAILED=1
python check_clone.py out\sd_card.img out\clone_after_faults.img
if errorlevel 1 set FAILED=1
python check_clone.py out\clone_big.img out\clone_big_copy.img
if errorlevel 1 set FAILED=1
python check_vault.py out\clone_two_notes.img ab ab
if errorlevel 1 set FAILED=1
fc /b out\sd_card.img out\clone_original.img >nul
if errorlevel 1 set FAILED=1
rem The card format.txt formatted, against the FAT specification, and the descriptor saved on it;
rem the seed cards FORMAT FILES CARD refused: not one byte written
python ..\sdfiles\check_fat32.py out\card_formatted.img
if errorlevel 1 set FAILED=1
.\fat_card.exe get out\card_formatted.img 73c5da0a-wpkh-acc0.txt out\formatted_desc.txt
if errorlevel 1 set FAILED=1
python -c "raise SystemExit(not open('out/formatted_desc.txt').read().startswith('wpkh([73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)#'))"
if errorlevel 1 set FAILED=1
fc /b out\sd_card.img out\sd_card_not_formatted.img >nul
if errorlevel 1 set FAILED=1
fc /b out\sd_card.img out\sd_card_not_formatted_2.img >nul
if errorlevel 1 set FAILED=1
rem The seeds sd_crc.txt saved over wrong bits: only their slots (sectors 2 and 3) are new
python -c "a, b = (open('out/' + n, 'rb').read() for n in ('sd_card.img', 'sd_card_crc.img')); d = [i for i in range(len(a) // 512) if a[i * 512:i * 512 + 512] != b[i * 512:i * 512 + 512]]; print('sectors changed:', d); raise SystemExit(d != [2, 3])"
if errorlevel 1 set FAILED=1
rem The KEF of kef_passphrase.txt: with a passphrase loaded the ID is the fingerprint of the seed alone
python check_kef.py --qr out\1113_kef_qr_with_passphrase.png a 00000000000000000000000000000000 --id 73c5da0a
if errorlevel 1 set FAILED=1
rem Receive addresses against the Python derivation of test\recovery: every single sig script
rem type, account 1 and a passphrase
python check_address.py out\663_taproot_receive_0_qr.png taproot 0 0
if errorlevel 1 set FAILED=1
python check_address.py out\666_nested_receive_0_qr.png nested 0 0
if errorlevel 1 set FAILED=1
python check_address.py out\669_legacy_receive_0_qr.png legacy 0 0
if errorlevel 1 set FAILED=1
python check_address.py out\673_account_1_receive_3_qr.png native 1 3
if errorlevel 1 set FAILED=1
python check_address.py out\684_passphrase_receive_0_qr.png native 0 0 a
if errorlevel 1 set FAILED=1
rem The spaces of a passphrase are part of it, from the vault, the keyboard and a QR
python check_address.py out\1347_space_first_receive_0_qr.png native 0 0 " a"
if errorlevel 1 set FAILED=1
python check_address.py out\1350_space_both_receive_0_qr.png native 0 0 " a "
if errorlevel 1 set FAILED=1
python check_address.py out\1353_space_last_receive_0_qr.png native 0 0 "TREZOR "
if errorlevel 1 set FAILED=1
rem Shares 1 and 3 of shamir_ids.txt joined without the firmware, and the QR of the vault note
rem that is a seed: the title and the words
python check_shamir.py out\sd_card_ids.img 00000000000000000000000000000000 4:1 5:3
if errorlevel 1 set FAILED=1
python qr_decode.py out\814_seed_note_qr.png --hex 730a6162616e646f6e206162616e646f6e206162616e646f6e206162616e646f6e206162616e646f6e206162616e646f6e206162616e646f6e206162616e646f6e206162616e646f6e206162616e646f6e206162616e646f6e2061626f7574
if errorlevel 1 set FAILED=1
rem The cards card_swap.txt changed at the question: not one byte written
fc /b out\sd_card.img out\sd_card_swapped.img >nul
if errorlevel 1 set FAILED=1
fc /b out\fat_card.img out\fat_card_swapped.img >nul
if errorlevel 1 set FAILED=1
rem The file card card_swap_erase.txt put in for an erase and an overwrite: not one byte written
fc /b out\fat_card.img out\fat_card_erase.img >nul
if errorlevel 1 set FAILED=1
fc /b out\fat_card.img out\fat_card_overwrite.img >nul
if errorlevel 1 set FAILED=1
rem The text of text_qr.txt (300 characters) in its QR, and the seed of coins_mixed.txt
python -c "import re; print(re.search('scan text (.*)', open('text_qr.txt').read())[1], end='')" > out\text_300.txt
python qr_decode.py out\855_text_qr_300.png --file out\text_300.txt
if errorlevel 1 set FAILED=1
python check_coins.py coins_mixed.txt out\864_coins_words.png
if errorlevel 1 set FAILED=1
rem The stopwatch seed from the values on screen, its last one looked for
python check_stopwatch.py out\456_stopwatch_15_stops.png out\458_stopwatch_words.png
if errorlevel 1 set FAILED=1
rem And the one made after leaving another half way: nothing of the stops left stays in it
python check_stopwatch.py out\1360_stopwatch_15_stops.png out\1361_stopwatch_words.png
if errorlevel 1 set FAILED=1
rem The backups of the 24 word seed
python qr_decode.py out\700_seedqr_24.png 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000102
if errorlevel 1 set FAILED=1
python qr_decode.py out\701_compact_seedqr_24.png --hex 0000000000000000000000000000000000000000000000000000000000000000
if errorlevel 1 set FAILED=1
python check_kef.py out\sd_card_24.img 6 a 0000000000000000000000000000000000000000000000000000000000000000
if errorlevel 1 set FAILED=1
rem The QR codes on the screenshots, read back with a decoder written from the standard
python qr_decode.py out\13_receive_0_qr.png BC1QCR8TE4KR609GCAWUTMRZA0J4XV80JY8Z306FYU
if errorlevel 1 set FAILED=1
python qr_decode.py out\575_testnet_multisig_receive_0_qr.png TB1QWFF08ZH7ACG7E60VZ4F0V7L757CR3ZPAJVMFQ0ZGN8ZNV5G6R2JQDAJ0CX
if errorlevel 1 set FAILED=1
python qr_decode.py out\603_receive_0_of_24_qr.png BC1QZMTRQSFUAF6L6KKCSSEUMQ26UKAPHFJ9SKKUG6
if errorlevel 1 set FAILED=1
rem The vaults the scripts left, opened with the Python reference of test\vault: the note of
rem sd.txt, the entries of vault_entries.txt, what is left after vault_edit.txt, the descriptor
python check_vault.py out\sd_card.img ab
if errorlevel 1 set FAILED=1
python check_vault.py out\sd_card_entries.img ab b c "d=PASSWORD: acid"
if errorlevel 1 set FAILED=1
python check_vault.py out\sd_card_edited.img ab c d
if errorlevel 1 set FAILED=1
python check_vault.py out\sd_card_desc.img ab "MULTISIG 2 OF 3 8450"
if errorlevel 1 set FAILED=1
rem The 4 of 7 descriptor of ms_big.txt in two records, and the vault once it is deleted
python check_vault.py out\sd_card_ms7.img ab "MULTISIG 4 OF 7 99C2"
if errorlevel 1 set FAILED=1
python check_vault.py out\sd_card_ms7_del.img ab
if errorlevel 1 set FAILED=1
python qr_decode.py out\365_seedqr_code.png 000000000000000000000000000000000000000000000003
if errorlevel 1 set FAILED=1
python qr_decode.py out\367_compact_seedqr_code.png --hex 00000000000000000000000000000000
if errorlevel 1 set FAILED=1
python qr_decode.py out\328_text_qr.png ab
if errorlevel 1 set FAILED=1
python qr_decode.py out\390_xpub_qr.png "[73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V"
if errorlevel 1 set FAILED=1
python qr_decode.py out\391_password_qr.png d3PQpHTKg65rkcsFXL7eU
if errorlevel 1 set FAILED=1
python qr_decode.py out\392_npub_qr.png npub1az708q3kd9zy6z6f44zav5ygvdwelkzspf6mtusttx47lft2z38sghk0w7
if errorlevel 1 set FAILED=1
rem The six links of RESOURCES
python qr_decode.py out\611_user_manual_qr.png https://www.seedmate.net/lynx_um.html
if errorlevel 1 set FAILED=1
python qr_decode.py out\612_backup_tool_qr.png https://seedmate.github.io/Seedmate_HTML_backup/
if errorlevel 1 set FAILED=1
python qr_decode.py out\613_dice_tester_qr.png https://seedmate.github.io/Dice_tester/
if errorlevel 1 set FAILED=1
python qr_decode.py out\614_print_wordlist_qr.png https://seedmate.net/Printable%%20BIP39%%20wordlist.pdf
if errorlevel 1 set FAILED=1
python qr_decode.py out\615_binary_wordlist_qr.png https://www.seedmate.net/Binary_BIP39_wordlist.pdf
if errorlevel 1 set FAILED=1
python qr_decode.py out\616_security_qr.png https://www.seedmate.net/security.html
if errorlevel 1 set FAILED=1
rem The animated QR codes, every frame read and the UR parts joined: the signed PSBT against
rem the Python signer, the exported descriptor against the CBOR of the Python generator
python ur_read.py CRYPTO-PSBT %P%\high_r_vectors.h high_r_signed_psbt out\400_signed_qr_a.png out\401_signed_qr_b.png ^
  out\402_signed_qr_c.png out\403_signed_qr_d.png out\404_signed_qr_e.png
if errorlevel 1 set FAILED=1
python ur_read.py CRYPTO-OUTPUT %P%\ms_nested_vectors.h msn_output_cbor out\411_descriptor_qr_a.png ^
  out\412_descriptor_qr_b.png out\413_descriptor_qr_c.png out\414_descriptor_qr_d.png
if errorlevel 1 set FAILED=1
rem The descriptor file export_desc.txt saved: the line that was imported
.\fat_card.exe get out\fat_ms_export.img multisig-2of3-8p30phg6.txt out\exported_descriptor.txt
if errorlevel 1 set FAILED=1
python check_descriptor.py out\exported_descriptor.txt %P%\MSNDESC.TXT
if errorlevel 1 set FAILED=1
rem The card erase.txt left: slot 2 (sector 1) blank, the marker in sector 2047 still there
python -c "import sys; d = open(sys.argv[1], 'rb').read(); ok = not any(d[512:1024]) and d[2047 * 512:2047 * 512 + 8] == b'SEEDMATE'; print('erase: slot 2 is blank and the card marker is kept' if ok else 'erase: slot 2 NOT blank or the marker lost'); sys.exit(not ok)" out\sd_card_erased.img
if errorlevel 1 set FAILED=1
rem The encrypted seed of kef.txt, from its QR code and from the slot it wrote, opened
rem with the Python reference of test\kef
python check_kef.py --qr out\277_kef_qr.png a 00000000000000000000000000000000
if errorlevel 1 set FAILED=1
python check_kef.py out\sd_card_kef.img 3 a 00000000000000000000000000000000
if errorlevel 1 set FAILED=1
rem The two Shamir shares shamir.txt saved, joined without the firmware
python check_shamir.py out\sd_card_sss.img 00000000000000000000000000000000 4:1 5:2
if errorlevel 1 set FAILED=1
rem The card wipe.txt wiped: every byte 0xAA
python -c "import sys; d = open(sys.argv[1], 'rb').read(); ok = len(d) > 0 and d == bytes([0xAA]) * len(d); print('wipe: the card image is all 0xAA' if ok else 'wipe: the card image is NOT all 0xAA'); sys.exit(not ok)" out\sd_card_wiped.img
if errorlevel 1 set FAILED=1
rem The signed files, out of the card images the sign scripts saved
.\fat_card.exe get out\fat_card_signed.img "abandon high r-signed.psbt" out\signed_high_r.psbt
if errorlevel 1 set FAILED=1
python check_signed.py out\signed_high_r.psbt %P%\high_r_vectors.h high_r_signed_psbt
if errorlevel 1 set FAILED=1
.\fat_card.exe get out\fat_card_taproot.img "abandon taproot-signed.psbt" out\signed_taproot.psbt
if errorlevel 1 set FAILED=1
python check_signed.py out\signed_taproot.psbt %P%\taproot_vectors.h taproot_signed_psbt
if errorlevel 1 set FAILED=1
.\fat_card.exe get out\fat_b64_signed.img "HIGHR-signed.psbt" out\signed_b64.psbt
if errorlevel 1 set FAILED=1
python check_signed.py out\signed_b64.psbt %P%\high_r_vectors.h high_r_signed_psbt
if errorlevel 1 set FAILED=1
rem The taproot inputs that ask for SIGHASH_ALL: 65 byte signatures that verify
.\fat_card.exe get out\fat_tap_all_signed.img "tap_all-signed.psbt" out\tap_all_signed.psbt
if errorlevel 1 set FAILED=1
python taproot_all.py check out\tap_all_signed.psbt
if errorlevel 1 set FAILED=1
rem What the standard capacity card took: the PSBT it signed, the vault note and its seed slot
.\fat_card.exe get out\fat_card_sdsc.img "abandon high r-signed.psbt" out\signed_sdsc.psbt
if errorlevel 1 set FAILED=1
python check_signed.py out\signed_sdsc.psbt %P%\high_r_vectors.h high_r_signed_psbt
if errorlevel 1 set FAILED=1
python check_vault.py out\sd_card_sdsc.img ab
if errorlevel 1 set FAILED=1
rem Seeds worked out in Python: A XOR B XOR zeros, the shift undone, the same seed twice, NOT of zeros
python check_words.py out\1086_xor_of_three.png "126805350810068504330811138517900421057005671313^204720472047204720472047204720472047204720472037"
if errorlevel 1 set FAILED=1
python check_words.py out\1082_seed_back.png "126805350810068504330811138517900421057005671313"
if errorlevel 1 set FAILED=1
python check_words.py out\1059_xor_zero_result.png "000000000000000000000000000000000000000000000003"
if errorlevel 1 set FAILED=1
python check_words.py out\1055_obfuscated_from_slot.png "204720472047204720472047204720472047204720472037"
if errorlevel 1 set FAILED=1
rem The passwords of password_rows.txt, and the QR of OBFUSCATION > HOW TO
python qr_decode.py out\1031_password_22_1_qr.png RgbMKqppzQOQvFPT5xNSkj
if errorlevel 1 set FAILED=1
python -c "import re; print(re.search('# BASE85: (.*)', open('password_rows.txt').read())[1], end='')" > out\password_85.txt
python qr_decode.py out\1033_password_b85_qr.png --file out\password_85.txt
if errorlevel 1 set FAILED=1
python qr_decode.py out\1054_obfuscation_how_to.png https://seedmate.net/obfuscation.html
if errorlevel 1 set FAILED=1
rem The PSBT of scan_lossy.txt, and the UR encoder of ur_codes against the vectors of bc-ur
.\fat_card.exe get out\fat_card_lossy.img signed.psbt out\signed_lossy.psbt
if errorlevel 1 set FAILED=1
python check_signed.py out\signed_lossy.psbt %P%\high_r_vectors.h high_r_signed_psbt
if errorlevel 1 set FAILED=1
python ur_lib.py
if errorlevel 1 set FAILED=1
rem Screen texts that would not fit, from the sources (rules 6 and 7)
python ..\ui\text_fit.py > out\text_fit.txt
if errorlevel 1 (type out\text_fit.txt & set FAILED=1)
rem The child words of WALLET > DERIVE against the BIP85 entropy worked out in Python
python check_bip85.py out\891_child_words.png 12 0
if errorlevel 1 set FAILED=1
.\fat_card.exe get out\fat_card_qr.img signed.psbt out\signed_qr.psbt
if errorlevel 1 set FAILED=1
python check_signed.py out\signed_qr.psbt %P%\high_r_vectors.h high_r_signed_psbt
if errorlevel 1 set FAILED=1
.\fat_card.exe get out\fat_card_bbqr.img signed.psbt out\signed_bbqr.psbt
if errorlevel 1 set FAILED=1
python check_signed.py out\signed_bbqr.psbt %P%\taproot_vectors.h taproot_signed_psbt
if errorlevel 1 set FAILED=1
.\fat_card.exe get out\fat_types_legacy.img "abandon legacy-signed.psbt" out\signed_legacy.psbt
if errorlevel 1 set FAILED=1
python check_signed.py out\signed_legacy.psbt %P%\legacy_vectors.h legacy_signed_psbt
if errorlevel 1 set FAILED=1
.\fat_card.exe get out\fat_types_nested.img "abandon nested-signed.psbt" out\signed_nested.psbt
if errorlevel 1 set FAILED=1
python check_signed.py out\signed_nested.psbt %P%\nested_vectors.h nested_signed_psbt
if errorlevel 1 set FAILED=1
rem The multisig vector has the signature of input 0 only; the device signs both
.\fat_card.exe get out\fat_ms_signed.img "abandon nested multisig-signed.psbt" out\signed_ms.psbt
if errorlevel 1 set FAILED=1
python check_signed.py out\signed_ms.psbt %P%\ms_nested_vectors.h msn_psbt msn_signed_psbt
if errorlevel 1 set FAILED=1
if "%1"=="accept" (
  if %FAILED%==1 exit /b 1
  del /q ref\*.png 2>nul
  copy /y out\*.png ref\ >nul
  echo References updated from out\
  exit /b 0
)
if %FAILED%==1 (
  echo SIMULATOR TESTS FAILED
  exit /b 1
)
echo ALL SIMULATOR TESTS PASSED
