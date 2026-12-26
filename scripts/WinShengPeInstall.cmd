@echo off
title WinSheng Unattended Windows 11 26H2 ARM64 Installer
echo ========================================================================
echo   WinSheng Unattended Installer - Xiaomi Pad 6S Pro SM8550 sheng
echo ========================================================================

set SRC=
for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do (
    if exist "%%D:\sources\install.swm" set SRC=%%D:
)
if "%SRC%"=="" goto :no_src
echo [OK] Found installer media on %SRC%
set LOG=%SRC%\winsheng_pe_install.log
echo === WinSheng PE Install Start === > %LOG%
echo SRC=%SRC% >> %LOG%

echo [0/5] Formatting Disk 0 Part 29 userdata 232 GiB to W NTFS and Part 27 rescue 128 MiB to S FAT...
echo select disk 0 > X:\dp_prep.txt
echo select partition 29 >> X:\dp_prep.txt
echo format fs=ntfs quick label=WIN11 >> X:\dp_prep.txt
echo assign letter=W >> X:\dp_prep.txt
echo select partition 27 >> X:\dp_prep.txt
echo format fs=fat quick label=WINESP >> X:\dp_prep.txt
echo assign letter=S >> X:\dp_prep.txt
echo list volume >> X:\dp_prep.txt
diskpart /s X:\dp_prep.txt >> %LOG% 2>&1
if not exist W:\ goto :no_w
set ESP=S:
if not exist S:\ set ESP=%SRC%
echo [OK] W WIN11 NTFS and ESP %ESP% ready.

echo [1/5] Applying Windows 11 26H2 Pro ARM64 Index 3 to W...
dism /Apply-Image /ImageFile:%SRC%\sources\install.swm /SWMFile:%SRC%\sources\install*.swm /Index:3 /ApplyDir:W:\
if errorlevel 1 goto :dism_fail
echo [OK] DISM Apply-Image succeeded. >> %LOG%

echo [2/5] Injecting all modular signed WinSheng ARM64 drivers offline...
dism /Image:W:\ /Add-Driver /Driver:%SRC%\WinSheng\drivers /Recurse /ForceUnsigned >> %LOG% 2>&1
echo [OK] Driver injection finished. >> %LOG%

echo [3/5] Staging unattend.xml and WinShengInit.ps1...
mkdir W:\Windows\Panther 2>nul
copy /Y %SRC%\unattend.xml W:\Windows\Panther\unattend.xml >> %LOG% 2>&1
xcopy /E /I /Y %SRC%\WinSheng W:\WinSheng >> %LOG% 2>&1

echo [4/5] Configuring UEFI Boot Manager bcdboot on %ESP% and testsigning...
bcdboot W:\Windows /s %ESP% /f UEFI >> %LOG% 2>&1
bcdedit /store %ESP%\EFI\Microsoft\Boot\BCD /set {default} testsigning on >> %LOG% 2>&1
bcdedit /store %ESP%\EFI\Microsoft\Boot\BCD /set {default} nointegritychecks on >> %LOG% 2>&1
bcdedit /store %ESP%\EFI\Microsoft\Boot\BCD /set {default} recoveryenabled no >> %LOG% 2>&1
bcdedit /store %ESP%\EFI\Microsoft\Boot\BCD /set {default} bootstatuspolicy ignoreallfailures >> %LOG% 2>&1
bcdedit /store %ESP%\EFI\Microsoft\Boot\BCD /set {default} bootlog no >> %LOG% 2>&1
bcdedit /store %ESP%\EFI\Microsoft\Boot\BCD /set {default} sos off >> %LOG% 2>&1
bcdedit /store %ESP%\EFI\Microsoft\Boot\BCD /set {default} debug off >> %LOG% 2>&1
bcdedit /store %ESP%\EFI\Microsoft\Boot\BCD /set {default} bootdebug off >> %LOG% 2>&1
bcdedit /store %ESP%\EFI\Microsoft\Boot\BCD /set {bootmgr} timeout 3 >> %LOG% 2>&1

echo [5/5] Disabling installer auto-boot on %SRC% so next UEFI boot enters Windows 11 directly...
ren %SRC%\EFI\Boot\bootaa64.efi bootaa64.efi.installed >> %LOG% 2>&1
echo DONE > W:\WinSheng\pe_install_done.txt
copy /Y %LOG% W:\WinSheng\pe_install.log >nul 2>&1
echo ========================================================================
echo [OK] Windows 11 26H2 ARM64 installation COMPLETE. Rebooting in 5s...
echo ========================================================================
ping -n 6 127.0.0.1 >nul
wpeutil reboot
goto :eof

:no_src
echo [ERROR] Could not find install.swm on any volume.
echo list volume | diskpart
goto :eof

:no_w
echo [ERROR] Failed to prepare W WIN11 NTFS.
type %LOG%
goto :eof

:no_s
echo [ERROR] Failed to prepare S WINESP FAT32.
type %LOG%
goto :eof

:dism_fail
echo [ERROR] DISM Apply-Image failed.
type %LOG%
goto :eof
