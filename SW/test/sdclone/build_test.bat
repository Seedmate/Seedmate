@echo off
:: Host test of CLONE SEED CARD (sd_clone.c and vault.c on cards in memory).
:: Optional: number of random cards and first seed (3000 1).
pushd ..\opsec
python extract_opsec.py
if errorlevel 1 exit /b 1
popd
set S=..\..\src
gcc -std=c99 -O1 -g -Wall -Wextra -Wno-unused-function -Wno-unused-parameter -Wno-sign-compare -fsanitize=undefined,bounds -fsanitize-undefined-trap-on-error ^
  -I%S% -I%S%\SSS -I%S%\crypto -o test_sdclone.exe test_sdclone.c %S%\sd_clone.c %S%\vault.c %S%\bip85.c %S%\kdf.c %S%\sha512.c ^
  %S%\sha256.c %S%\SSS\memzero.c %S%\ur_encode.c %S%\bytewords.c %S%\crypto\consteq.c %S%\crypto\fault_handler_noop.c ^
  %S%\crypto\aes\aescrypt.c %S%\crypto\aes\aeskey.c %S%\crypto\aes\aestab.c %S%\crypto\aes\aesgcm.c %S%\crypto\aes\gf128mul.c
if errorlevel 1 exit /b 1
.\test_sdclone.exe %*
