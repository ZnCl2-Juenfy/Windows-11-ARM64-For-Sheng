# Windows 11 ARM64 for Xiaomi Pad 6S Pro 12.4 (sheng, SM8550).

English | [中文](README.md)

> [!CAUTION]
> **分发声明：请勿将本项目及其发布文件发布或转载至酷安，严禁使用任何中国的网盘进行分发。**

Windows 11 ARM64 UEFI, ACPI, signed drivers, GPU/video UMDs, and installer for Xiaomi Pad 6S Pro 12.4 (`sheng`, Qualcomm SM8550).

## Quick Start

- **Update on tablet**: extract the release archive and run `Update-OnTablet.bat` as Administrator.
- **Fresh install / restore Android** (Dual-Boot, Single-Boot, or Restore Android):
  - macOS / Linux: `./installer/install.sh`
  - Windows: `installer\install.bat`

## Windows recovery

After a fresh install or a WinPE driver update, the first Windows session configures **WinRE** in the boot menu. Select it to open Microsoft's graphical recovery tools. Windows remains the default. The recovery entry never runs the unattended installer or driver updater.

The standard layout requires `WINSTAGE` and an unencrypted `C:\Recovery\WindowsRE\Winre.wim`. Damage to the Windows volume can also make this entry unavailable. Setup backs up boot settings and the original image under `C:\Recovery\ShengBackup-*` and adds GPT protection and touch support to the recovery image. A custom recovery location, disk encryption or pending setup media will skip provisioning and log the reason in `C:\WinSheng\logs\init_ckpt.log`.

## Clone

```bash
git clone --recurse-submodules https://github.com/ZnCl2-Juenfy/SharkyWoA-sheng.git
```

## Components

- **UEFI & Kit**: [UEFI-sheng](https://github.com/ZnCl2-Juenfy/UEFI-sheng), [SM8550Kit](https://github.com/SharkyWoA/SM8550Kit)
- **GPU & Display**: [Adreno740-KMD](https://github.com/SharkyWoA/Adreno740-KMD), [Adreno740-UMD-Mesa](https://github.com/SharkyWoA/Adreno740-UMD-Mesa), [Adreno740-D3D11-DXVK](https://github.com/SharkyWoA/Adreno740-D3D11-DXVK), [Adreno740-D3D12-VKD3D](https://github.com/SharkyWoA/Adreno740-D3D12-VKD3D), [Adreno740-OpenCL](https://github.com/ZnCl2-Juenfy/Adreno740-OpenCL)
- **Drivers**: [QcomAudio](https://github.com/SharkyWoA/QcomAudio), [QcomIris](https://github.com/SharkyWoA/QcomIris), [QcomCamera](https://github.com/ZnCl2-Juenfy/QcomCamera), [QcomPower](https://github.com/ZnCl2-Juenfy/QcomPower), [QcomSensors](https://github.com/SharkyWoA/QcomSensors), [QcomUsb](https://github.com/SharkyWoA/QcomUsb), [QcomWcn7850](https://github.com/SharkyWoA/QcomWcn7850), [SM8550Perf](https://github.com/SharkyWoA/SM8550Perf), [NovatekTouch](https://github.com/ZnCl2-Juenfy/NovatekTouch), [NanosicKeyboard](https://github.com/SharkyWoA/NanosicKeyboard), [FpcFingerprint](https://github.com/SharkyWoA/FpcFingerprint), [GptGuard](https://github.com/SharkyWoA/GptGuard)

## Fingerprint wake on touch

Update `WinShengFpc` 1.0.50.6 and `ShengKeys` 2.3.1.5 together. During Modern Standby, touch and hold the sensor to wake the display and let Windows Hello verify the same touch. A closed lid blocks wake outside tablet mode. If the fingerprint interrupt is already high at screen-off, the driver can rearm touch detection up to twice while power and sensor state permit.

## Automatic bypass charging

Turn on **Auto bypass** below **Flashlight** in Control Center. When plugged in, Control Center requests bypass **as soon as the battery level is below the slider setting**. At or above that setting, it requests normal charging.

- **80% setting**: At 79%, Control Center requests bypass. At 80% or higher, normal charging applies.
- **100% setting**: Charging can stop even at 60%. **Turn off Auto bypass to keep charging to 100%.**

The driver cancels bypass when the screen is off, the battery level is below 25%, or the battery temperature is below 0°C or at least 42°C. The panel shows the request status and cannot confirm the actual power source.

## License

Licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [LICENSE](LICENSE).
