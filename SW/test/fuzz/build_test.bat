@echo off
rem Mutated inputs through the readers of outside data (fuzz_parsers.c), and the
rem PSBT parser and signing decision (..\psbt\test_malicious.c --fuzz), each
rem input against a page that cannot be read, undefined behaviour as traps.
rem Needs gcc (64 bit Windows) and Python, and the frames build_sim.bat writes in
rem ..\sim\out. Optional: number of inputs per reader and PSBTs (default 200000, 20000).
setlocal
set S=..\..\src
set N=%1
if "%N%"=="" set N=200000
set P=%2
if "%P%"=="" set P=20000
set F=-std=c99 -O1 -g -Wall -Wextra -Wno-unused-parameter -fsanitize=undefined,bounds -fsanitize-undefined-trap-on-error -I%S% -I%S%\crypto -I%S%\SSS
gcc %F% fuzz_parsers.c %S%\descriptor.c %S%\ur_encode.c %S%\bytewords.c %S%\kef.c %S%\bbqr.c %S%\psbt.c %S%\recovery.c ^
    %S%\kdf.c %S%\sha256.c %S%\sha512.c %S%\SSS\memzero.c %S%\crypto\aes\aescrypt.c %S%\crypto\aes\aeskey.c ^
    %S%\crypto\aes\aestab.c %S%\crypto\aes\aesgcm.c %S%\crypto\aes\gf128mul.c %S%\crypto\consteq.c ^
    %S%\crypto\fault_handler_noop.c %S%\crypto\ripemd160.c %S%\crypto\segwit_addr.c %S%\crypto\bip32.c ^
    %S%\crypto\bignum.c %S%\crypto\ecdsa.c %S%\crypto\secp256k1.c %S%\psbt_sign.c -o fuzz_parsers.exe 2>nul
if errorlevel 1 exit /b 1
.\fuzz_parsers.exe %N% 1
if errorlevel 1 exit /b 1
pushd ..\psbt
python extract_plan.py >nul
gcc %F% -Wno-unused-function -DFUZZ_GUARD -I..\..\src -I..\..\src\crypto -I..\..\src\SSS test_malicious.c %S%\psbt.c ^
    %S%\psbt_sign.c %S%\descriptor.c %S%\ur_encode.c %S%\bytewords.c %S%\sha256.c %S%\sha512.c %S%\kdf.c ^
    %S%\SSS\memzero.c %S%\crypto\bip32.c %S%\crypto\bignum.c %S%\crypto\ecdsa.c %S%\crypto\secp256k1.c ^
    %S%\crypto\ripemd160.c %S%\crypto\segwit_addr.c -o fuzz_psbt.exe 2>nul
if errorlevel 1 (popd & exit /b 1)
.\fuzz_psbt.exe --fuzz %P% 1 *.psbt *.PSB malicious\*.psbt
set R=%errorlevel%
popd
exit /b %R%
