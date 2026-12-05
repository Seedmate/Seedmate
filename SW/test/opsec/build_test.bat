@echo off
:: Host test of the XOR, TRIPLE MNEMONIC and SD seed slot code of main.c
:: (extract_opsec.py copies it into opsec_extract.inc).
python extract_opsec.py
if errorlevel 1 exit /b 1
gcc -std=c99 -O1 -Wall -Werror -I..\..\src -o test_opsec.exe test_opsec.c ..\..\src\sha256.c ..\..\src\SSS\memzero.c
if errorlevel 1 exit /b 1
.\test_opsec.exe
