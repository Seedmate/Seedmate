@echo off
:: Checks the backup HTML page (Seedmate_HTML_backup) against the firmware.
:: extract_backup.py copies the firmware's obfuscation, card and Shamir code out
:: of src/main.c, gen_backup_vectors.exe writes what it computes, and
:: check_page.js runs the page's core script (needs Node) on the same inputs.
:: The page defaults to C:\Seedmate\HTMLbackup\index.html; give another path as
:: the first argument, and a text file of shares from the page as the second.
:: Then the vectors of the "Build your own" tab must be the current ones (after
:: a change, node gen_user_vectors.js writes them into the page and build-your-own/),
:: and check_spec.py, written only from the specification, must pass them.
cd /d %~dp0
python extract_backup.py
if errorlevel 1 exit /b 1
if not exist out mkdir out
pushd ..\sim
python ms_big.py ..\backup\out
popd
if not exist out\MS7.TXT exit /b 1
set S=..\..\src
gcc -std=c99 -Wall -Wextra -Wno-unused-function -Wno-unused-variable -O1 -I%S% -I%S%\crypto -I%S%\SSS gen_backup_vectors.c %S%\sha256.c %S%\sha512.c %S%\kdf.c %S%\bip85.c %S%\vault.c %S%\kef.c %S%\descriptor.c %S%\ur_encode.c %S%\bytewords.c %S%\SSS\shamir.c %S%\SSS\memzero.c %S%\crypto\consteq.c %S%\crypto\fault_handler_noop.c %S%\crypto\aes\aescrypt.c %S%\crypto\aes\aeskey.c %S%\crypto\aes\aestab.c %S%\crypto\aes\aesgcm.c %S%\crypto\aes\gf128mul.c -o gen_backup_vectors.exe
if errorlevel 1 exit /b 1
.\gen_backup_vectors.exe backup_vectors.json
if errorlevel 1 exit /b 1
node check_page.js %1 %2
if errorlevel 1 exit /b 1
node gen_user_vectors.js --check
if errorlevel 1 exit /b 1
python check_spec.py
if errorlevel 1 exit /b 1
node check_cards.js %1
if errorlevel 1 exit /b 1
