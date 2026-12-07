@echo off
rem Builds the Seedmate simulator: the firmware sources, unchanged, on the PC
rem hardware layer of sim.c (definitions.h of this folder stands in for the
rem generated one), then runs the smoke script and compares its screenshots
rem with the references in ref\.
rem
rem   build_sim.bat          build, run, compare with ref\
rem   build_sim.bat accept   build, run, and make the screenshots the references
rem                          (only after looking at each one in out\)
rem
rem The image is linked below 4 GB without address randomization: the firmware
rem keeps addresses in 32 bits (its stack measurement), as on the device.
setlocal
set S=..\..\src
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
if not exist out mkdir out
if not exist ref mkdir ref
rem The scripts, in this order: sd_load uses the card image sd leaves in out\,
rem settings_2 the settings file of settings_1
del /q out\*.png out\settings.txt out\sd_card.img 2>nul
set FAILED=0
for %%s in (smoke sd sd_load settings_1 settings_2) do (
  if "%1"=="accept" (
    .\seedmate_sim.exe %%s.txt out 1
  ) else (
    .\seedmate_sim.exe %%s.txt out 1 ref
  )
  if errorlevel 1 set FAILED=1
)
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
