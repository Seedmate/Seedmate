@echo off
rem The update flow of the bootloader on the PC (test_boot_flow.c), with a signed
rem release of ..\..\signatures: build_test.bat FOLDER (its UPDATE.HEX and UPDATE.SIG)
setlocal
set B=..\..\..\bootloader\src
gcc -std=gnu99 -O2 -w -DHEXFLASH_HOST_TEST -Istub -I%B% -o test_boot_flow.exe test_boot_flow.c %B%\hex_flash.c %B%\boot_sha.c
if errorlevel 1 exit /b 1
.\test_boot_flow.exe %1\UPDATE.HEX %1\UPDATE.SIG ..\bootfiles\lab\BOOT-22.unified.hex
