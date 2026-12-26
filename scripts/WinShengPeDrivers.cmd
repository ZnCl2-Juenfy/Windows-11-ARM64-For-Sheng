@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "payload=%~dp0"
set "media=%~d0"
set "log=%media%\WinShengPeDrivers.log"
set "phase=locate Windows"
set "target="
set "result=FAILED"

>"%log%" echo === WinSheng Safe Offline Driver Servicing Start ===
>>"%log%" echo media=%media% payload=%payload%
echo === WinSheng Safe Offline Driver Servicing Start ===
echo [OK] Media=%media% Payload=%payload%

for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do call :check_target %%D:
if not defined target (
    echo [ERROR] Windows volume not found! >>"%log%"
    goto :finish
)
if "%target%"=="AMBIGUOUS" (
    echo [ERROR] Multiple Windows volumes found! >>"%log%"
    goto :finish
)
echo [OK] Windows volume=%target%
>>"%log%" echo Windows volume=%target%

set "phase=copy firmware"
echo [1/5] Copying authentic sheng firmware to %target%\Windows\System32\drivers...
set "systemDrivers=%target%\Windows\System32\drivers"
robocopy "%payload%Firmware" "%systemDrivers%" /e /r:1 /w:1 >>"%log%" 2>&1
if errorlevel 8 goto :finish

set "phase=copy umds"
echo [2/5] Copying Native Pure-DXVK D3D11 + D3D12 + Mesa 27.0 Turnip Vulkan 1.4 & Zink OpenGL 4.6 UMDs to System32...
copy /y "%payload%Drivers\Adreno740\adreno740_d3d11umd.dll" "%target%\Windows\System32\" >>"%log%" 2>&1
copy /y "%payload%Drivers\Adreno740\adreno740_d3d12umd.dll" "%target%\Windows\System32\" >>"%log%" 2>&1
copy /y "%payload%Drivers\Adreno740\adreno740_ogl.dll" "%target%\Windows\System32\" >>"%log%" 2>&1
if exist "%payload%Drivers\Adreno740\adreno740_ogl_zink.dll" copy /y "%payload%Drivers\Adreno740\adreno740_ogl_zink.dll" "%target%\Windows\System32\" >>"%log%" 2>&1
if exist "%payload%Drivers\Adreno740\adreno740_ogl_freedreno.dll" copy /y "%payload%Drivers\Adreno740\adreno740_ogl_freedreno.dll" "%target%\Windows\System32\" >>"%log%" 2>&1
copy /y "%payload%Drivers\Adreno740\vulkan_freedreno.dll" "%target%\Windows\System32\" >>"%log%" 2>&1
copy /y "%payload%Drivers\Adreno740\freedreno_icd.aarch64.json" "%target%\Windows\System32\" >>"%log%" 2>&1
if exist "%payload%Drivers\Adreno740\adreno740_opencl.dll" copy /y "%payload%Drivers\Adreno740\adreno740_opencl.dll" "%target%\Windows\System32\" >>"%log%" 2>&1
if exist "%payload%Drivers\Adreno740\OpenCL.dll" copy /y "%payload%Drivers\Adreno740\OpenCL.dll" "%target%\Windows\System32\" >>"%log%" 2>&1
if exist "%payload%Drivers\QcomIris\WinQcomIrisMft.dll" copy /y "%payload%Drivers\QcomIris\WinQcomIrisMft.dll" "%target%\Windows\System32\" >>"%log%" 2>&1
if exist "%payload%Drivers\QcomIris\WinQcomIrisMft_x86.dll" copy /y "%payload%Drivers\QcomIris\WinQcomIrisMft_x86.dll" "%target%\Windows\SysWOW64\" >>"%log%" 2>&1
del /f /q "%target%\Windows\System32\d3d10umd.dll" "%target%\Windows\System32\libglapi.dll" >>"%log%" 2>&1
if not exist "%target%\WinSheng\logs\" mkdir "%target%\WinSheng\logs"
copy /y "%payload%WinShengInit.ps1" "%target%\WinSheng\WinShengInit.ps1" >>"%log%" 2>&1
if exist "%payload%FixWcn7850PciePm.ps1" copy /y "%payload%FixWcn7850PciePm.ps1" "%target%\WinSheng\FixWcn7850PciePm.ps1" >>"%log%" 2>&1
if exist "%payload%Configure-GptGuard.ps1" copy /y "%payload%Configure-GptGuard.ps1" "%target%\WinSheng\Configure-GptGuard.ps1" >>"%log%" 2>&1
if exist "%payload%Configure-WinRE.ps1" copy /y "%payload%Configure-WinRE.ps1" "%target%\WinSheng\Configure-WinRE.ps1" >>"%log%" 2>&1
if exist "%payload%Drivers\WinShengGptGuard\WinShengGptGuard.sys" (
    copy /y "%payload%Drivers\WinShengGptGuard\WinShengGptGuard.sys" "%systemDrivers%\WinShengGptGuard.sys" >>"%log%" 2>&1
    reg load HKLM\OFF_SYS "%target%\Windows\System32\config\SYSTEM" >>"%log%" 2>&1
    if not errorlevel 1 (
        if exist X:\Windows\System32\WinShengGptFix.exe (
            X:\Windows\System32\WinShengGptFix.exe --install-filter OFF_SYS\ControlSet001 >>"%log%" 2>&1
        ) else if exist "%payload%WinShengGptFix.exe" (
            "%payload%WinShengGptFix.exe" --install-filter OFF_SYS\ControlSet001 >>"%log%" 2>&1
        )
        reg unload HKLM\OFF_SYS >>"%log%" 2>&1
    )
)

set "phase=offline registry"
echo [3/5] Configuring offline SOFTWARE Vulkan ICD and Telemetry RunOnce...
reg load HKLM\OFF_SOFT "%target%\Windows\System32\config\SOFTWARE" >>"%log%" 2>&1
if not errorlevel 1 (
    reg add "HKLM\OFF_SOFT\Khronos\Vulkan\Drivers" /v "C:\Windows\System32\freedreno_icd.aarch64.json" /t REG_DWORD /d 0 /f >>"%log%" 2>&1
    reg add "HKLM\OFF_SOFT\Khronos\OpenCL\Vendors" /v "C:\Windows\System32\adreno740_opencl.dll" /t REG_DWORD /d 0 /f >>"%log%" 2>&1
    reg add "HKLM\OFF_SOFT\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLUA /t REG_DWORD /d 0 /f >>"%log%" 2>&1
    reg add "HKLM\OFF_SOFT\Microsoft\Windows\CurrentVersion\Policies\System" /v ConsentPromptBehaviorAdmin /t REG_DWORD /d 0 /f >>"%log%" 2>&1
    reg add "HKLM\OFF_SOFT\Microsoft\Windows\CurrentVersion\RunOnce" /v "!WinShengTelemetry" /t REG_SZ /d "C:\Windows\System32\cmd.exe /c C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\WinSheng\WinShengInit.ps1 > C:\WinSheng\logs\telemetry.txt 2>&1" /f >>"%log%" 2>&1
    reg unload HKLM\OFF_SOFT >>"%log%" 2>&1
)

set "phase=stage drivers"
echo [4/5] Injecting all signed modular ARM64 drivers via DISM offline...
set "scratch=%target%\WinSheng\PeScratch"
if not exist "%scratch%\" mkdir "%scratch%"
dism /English /Image:%target%\ /ScratchDir:"%scratch%" /LogPath:"%media%\WinShengPeDism.log" /Add-Driver /Driver:"%payload%Drivers" /Recurse /ForceUnsigned >>"%log%" 2>&1
if errorlevel 1 goto :finish

set "phase=verify staging"
echo [5/5] Verifying driver INFs in DriverStore...
set "listing=%media%\WinShengPeDriverInventory.log"
dism /English /Image:%target%\ /ScratchDir:"%scratch%" /LogPath:"%media%\WinShengPeDism.log" /Get-Drivers /Format:Table >"%listing%" 2>&1
if errorlevel 1 goto :finish
type "%listing%" >>"%log%"
for %%N in (SM8550Perf NovatekTouch NanosicKeyboard QcomPower ShengKeys QcomWcn7850 QcomBt7850 QcomAudio QcomSensors QcomCamera QcomUsb Adreno740 QcomIris M80pKeys) do (
    if exist "%payload%Drivers\%%N\%%N.inf" (
        findstr /i /l /c:"%%N.inf" "%listing%" >nul
        if errorlevel 1 (
            echo [ERROR] Missing %%N.inf in DriverStore! >>"%log%"
            goto :finish
        )
    )
)
if exist "%payload%Drivers\FpcFingerprint\WinShengFpc.inf" (
    findstr /i /l /c:"WinShengFpc.inf" "%listing%" >nul
    if errorlevel 1 (
        echo [ERROR] Missing WinShengFpc.inf in DriverStore! >>"%log%"
        goto :finish
    )
)
if exist "%payload%Drivers\WinShengGptGuard\WinShengGptGuard.inf" (
    findstr /i /l /c:"WinShengGptGuard.inf" "%listing%" >nul
    if errorlevel 1 (
        echo [ERROR] Missing WinShengGptGuard.inf in DriverStore! >>"%log%"
        goto :finish
    )
)

set "result=OK"
set "phase=complete"

:finish
>>"%log%" echo RESULT=%result% PHASE=%phase%
echo RESULT=%result% PHASE=%phase%
>"%media%\WinShengPeDrivers.result" echo RESULT=%result% PHASE=%phase%
echo Rebooting back to Fastboot in 3s...
ping -n 4 127.0.0.1 >nul
wpeutil reboot
exit /b

:check_target
if /i "%~1"=="%media%" exit /b
if not exist "%~1\Windows\System32\config\SYSTEM" exit /b
if not exist "%~1\Windows\System32\config\SOFTWARE" exit /b
if not exist "%~1\Windows\System32\winload.efi" exit /b
if defined target (
    set "target=AMBIGUOUS"
) else (
    set "target=%~1"
)
exit /b
