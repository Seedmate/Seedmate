@echo off
:: Host test of SEED RECOVERY (src/recovery.c). gen_recovery.py rebuilds
:: recovery_vectors.h from an independent Python implementation.
python gen_recovery.py
if errorlevel 1 exit /b 1
gcc -std=c99 -O1 -Wall -Wextra -Wno-unused-parameter -I..\..\src -I..\..\src\SSS -o test_recovery.exe test_recovery.c ..\..\src\recovery.c ..\..\src\psbt_sign.c ..\..\src\psbt.c ..\..\src\EFF_short.c ..\..\src\kdf.c ..\..\src\sha256.c ..\..\src\sha512.c ..\..\src\SSS\memzero.c ..\..\src\crypto\bip32.c ..\..\src\crypto\bignum.c ..\..\src\crypto\ecdsa.c ..\..\src\crypto\secp256k1.c ..\..\src\crypto\ripemd160.c ..\..\src\crypto\segwit_addr.c
if errorlevel 1 exit /b 1
.\test_recovery.exe
