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
  -Wl,--image-base,0x10000000 -Wl,--disable-dynamicbase -o seedmate_sim.exe ^
  sim.o %S%\main.c %S%\screens.c %S%\TFT.c %S%\snake.c %S%\EFF_short.c ^
  %S%\psbt.c %S%\psbt_sign.c %S%\descriptor.c %S%\ur_encode.c %S%\recovery.c %S%\vault.c %S%\kef.c ^
  %S%\bip85.c %S%\nostr.c %S%\kdf.c %S%\sha256.c %S%\sha512.c %S%\fountain.c %S%\sampler.c %S%\prng.c ^
  %S%\bytewords.c %S%\bbqr.c %S%\sd_files.c %S%\ff_ascii.c %S%\fatfs\ff.c %S%\QRCode-master\src\qrcode.c ^
  %S%\SSS\shamir.c %S%\SSS\memzero.c ^
  %S%\crypto\bip32.c %S%\crypto\bignum.c %S%\crypto\ecdsa.c %S%\crypto\secp256k1.c %S%\crypto\ripemd160.c ^
  %S%\crypto\segwit_addr.c %S%\crypto\consteq.c %S%\crypto\aes\aescrypt.c %S%\crypto\aes\aeskey.c ^
  %S%\crypto\aes\aestab.c %S%\crypto\aes\aesgcm.c %S%\crypto\aes\gf128mul.c
if errorlevel 1 exit /b 1
gcc -std=c99 -O1 -Wall -DSD_FILES_HOST_TEST -DFF_USE_MKFS=1 -I%S% -o fat_card.exe fat_card.c ^
  %S%\sd_files.c %S%\fatfs\ff.c %S%\ff_ascii.c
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
.\fat_card.exe make out\fat_test.img 16 "%P%\abandon testnet.psbt" "%P%\abandon high r.psbt"
if errorlevel 1 exit /b 1
.\ur_frames.exe "%P%\abandon high r.psbt" 100 out\ur_high_r.txt
if errorlevel 1 exit /b 1
python bbqr_frames.py "%P%\abandon taproot.psbt" Z P 224 out\bbqr_taproot.txt
if errorlevel 1 exit /b 1
set FAILED=0
for %%s in (smoke sd sd_load settings_1 settings_2 sign_sd sign_taproot qr recovery sign_qr ms bbqr desc_qr faults ^
            sign_legacy sign_nested hostile seed_card battery idle bip85 derive coins xor kef kef_load ^
            shamir shamir_merge testnet tools wipe obfus_not obfus_swap cards seedqr vault_desc vault_desc_load) do (
  if "%1"=="accept" (
    .\seedmate_sim.exe %%s.txt out 1
  ) else (
    .\seedmate_sim.exe %%s.txt out 1 ref
  )
  if errorlevel 1 set FAILED=1
)
rem The encrypted slot kef.txt wrote, opened with the Python reference of test\kef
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
