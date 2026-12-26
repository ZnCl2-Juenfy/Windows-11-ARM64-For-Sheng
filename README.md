# Windows 11 ARM64 for Xiaomi Pad 6S Pro 12.4 (sheng, SM8550).

[English](README.en.md) | 中文

> [!CAUTION]
> **分发声明：请勿将本项目及其发布文件发布或转载至酷安，严禁使用任何中国的网盘进行分发。**

小米平板 6S Pro 12.4（`sheng`，高通 SM8550）的 Windows 11 ARM64 UEFI、ACPI、签名驱动、GPU/视频用户态驱动与安装工具。

## 快速开始

- **平板内更新**：解压 Release 压缩包，以管理员身份运行 `Update-OnTablet.bat`。
- **全新安装 / 恢复安卓单系统**（双系统、单系统、恢复安卓）：
  - macOS / Linux：`./installer/install.sh`
  - Windows：`installer\install.bat`

## Windows 恢复环境

全新安装或通过 WinPE 更新后，首次进入 Windows 时会配置 **WinRE**。在开机菜单中选择它即可进入微软图形恢复环境。默认仍启动 Windows。此入口不会运行安装或驱动更新脚本。

标准分区布局需要保留 `WINSTAGE` 和未加密的 `C:\Recovery\WindowsRE\Winre.wim`。系统分区损坏时，此入口也可能无法使用。脚本会备份启动配置和原镜像到 `C:\Recovery\ShengBackup-*`，并向恢复镜像添加 GPT 保护和触摸驱动。若检测到自定义恢复位置、加密卷或待安装介质，脚本会跳过配置并记录到 `C:\WinSheng\logs\init_ckpt.log`。

## 克隆仓库

```bash
git clone --recurse-submodules https://github.com/ZnCl2-Juenfy/SharkyWoA-sheng.git
```

## 组件仓库

- **UEFI 与基础工具**：[UEFI-sheng](https://github.com/ZnCl2-Juenfy/UEFI-sheng)、[SM8550Kit](https://github.com/SharkyWoA/SM8550Kit)
- **GPU 与显示**：[Adreno740-KMD](https://github.com/SharkyWoA/Adreno740-KMD)、[Adreno740-UMD-Mesa](https://github.com/SharkyWoA/Adreno740-UMD-Mesa)、[Adreno740-D3D11-DXVK](https://github.com/SharkyWoA/Adreno740-D3D11-DXVK)、[Adreno740-D3D12-VKD3D](https://github.com/SharkyWoA/Adreno740-D3D12-VKD3D)、[Adreno740-OpenCL](https://github.com/ZnCl2-Juenfy/Adreno740-OpenCL)
- **驱动**：[QcomAudio](https://github.com/SharkyWoA/QcomAudio)、[QcomIris](https://github.com/SharkyWoA/QcomIris)、[QcomCamera](https://github.com/ZnCl2-Juenfy/QcomCamera)、[QcomPower](https://github.com/ZnCl2-Juenfy/QcomPower)、[QcomSensors](https://github.com/SharkyWoA/QcomSensors)、[QcomUsb](https://github.com/SharkyWoA/QcomUsb)、[QcomWcn7850](https://github.com/SharkyWoA/QcomWcn7850)、[SM8550Perf](https://github.com/SharkyWoA/SM8550Perf)、[NovatekTouch](https://github.com/ZnCl2-Juenfy/NovatekTouch)、[NanosicKeyboard](https://github.com/SharkyWoA/NanosicKeyboard)、[FpcFingerprint](https://github.com/SharkyWoA/FpcFingerprint)、[GptGuard](https://github.com/SharkyWoA/GptGuard)

## 指纹触摸唤醒

请同时更新 `WinShengFpc` 1.0.50.6 和 `ShengKeys` 2.3.1.5。现代待机息屏时，轻触并保持手指可点亮屏幕，Windows Hello 随后验证同一次触摸。非平板模式下合盖会阻止唤醒。若息屏时指纹中断已处于高电平，驱动会在供电和传感器状态允许时，最多重新启用两次触摸检测。

## 自动直供电

在控制中心的「手电筒」下方打开「自动直供电」，用 20%–100% 滑条设置触发点。接入电源后，**电量达到或超过设定值时，控制中心就会请求直供电**。电量低于设定值时，控制中心请求恢复正常充电。

- **设为 80%** 时，电量到 80% 才请求直供电。低于 80% 时，系统按正常充电策略运行。
- **设为 100%** 时，系统会正常充到 100%，达到 100% 后才请求直供电。

息屏、电量低于 25%、电池温度低于 0°C 或达到 42°C 时，驱动会取消直供电请求。面板显示的是请求状态，不能据此确认实际供电方式。

## 许可证

本项目采用 **GNU Affero General Public License v3.0 或更高版本（`AGPL-3.0-or-later`）** 开源，详见 [LICENSE](LICENSE)。
