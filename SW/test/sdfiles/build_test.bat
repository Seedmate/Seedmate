@echo off
rem Host tests of the SD files: sd_files.c with FatFs on RAM cards, and FORMAT
rem FILES CARD on cards of 512 MB to 1 TB, whose result is checked against the
rem FAT specification (check_fat32.py) and read with the bootloader's reader.
setlocal enabledelayedexpansion
set S=..\..\src
set B=..\..\..\bootloader\src
set F=-std=c99 -Wall -Wextra -O1 -DSD_FILES_HOST_TEST -DFF_USE_MKFS=1 -I%S% -I%S%\SSS
if not exist out mkdir out
gcc %F% -o test_sd_files.exe test_sd_files.c %S%\sd_files.c %S%\fatfs\ff.c %S%\ff_ascii.c %S%\SSS\memzero.c
if errorlevel 1 exit /b 1
gcc %F% -Wno-format-truncation -o test_format.exe test_format.c %S%\sd_files.c %S%\fatfs\ff.c %S%\ff_ascii.c %S%\SSS\memzero.c
if errorlevel 1 exit /b 1
gcc -std=c99 -Wall -O1 -I%B% -o test_format_boot.exe test_format_boot.c %B%\pff.c
if errorlevel 1 exit /b 1
.\test_sd_files.exe
if errorlevel 1 exit /b 1
.\test_format.exe
if errorlevel 1 exit /b 1
set CARDS=
for %%c in (out\*.card) do set CARDS=!CARDS! %%c
.\test_format_boot.exe %CARDS%
if errorlevel 1 exit /b 1
python check_fat32.py %CARDS%
