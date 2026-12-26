#!/usr/bin/env python3
"""
verify_release_package.py - Authoritative release package gatekeeper for SharkyWoA-sheng.

Enforces before any release archive is shipped:
  1. All 19 required ARM64 driver packages under dist/drivers/ are present, contain
     syntactically valid non-empty .inf files with [Version], CatalogFile*, and
     [SourceDisksFiles*], every declared catalog and source file (including optional
     source subdirectories) exists, and every mandatory primary driver binary is present
     and valid PE32+ ARM64.
     Verify pinned PKCS#7 signatures, exact dual-hash CTL membership and project PE signatures.
  2. All winsheng_test.cer copies under dist/ are byte-identical (and match expected SHA-256).
  3. Exact required UMD/MFT sets exist in dist/umd/ (ARM64) and dist/umd_x86/ (x86) with
     zero extra/unmatched files and 100% SHA-256 byte equality with dist/drivers/{Adreno740,QcomIris}/.
  4. FpcFingerprint companion files (fpcsheng.elf, create_root_dev.ps1, WinShengFpcEngine.dll)
     are present and consistent.
  5. All 5 prebuilt Focus Pen EXEs under dist/tools/pen/ are valid PE binaries whose actual
     embedded Win32 RT_MANIFEST XML declares <supportedArchitectures>arm64</supportedArchitectures>,
     and carry matching <SHA256>:arm64manifest_v1 sidecars.
  6. Bundled Windows Android Platform-Tools r37.0.4 (fastboot.exe, AdbWinApi.dll,
     AdbWinUsbApi.dll) under dist/tools/platform-tools/ are valid PEs and match the
     exact pinned official Google SHA-256 hashes.
  7. Native ARM64 PE binaries (WinShengGptFix.exe, WinShengGpuVerify.exe,
     WinShengUefiFlash.exe, ShengControlCenter.exe, PresentMon.exe) are valid complete
     ARM64 PE32+ images.
  8. Required UEFI images (valid ANDROID! boot v4), UEFI FDs (valid _FVH signature),
     dualboot shim (valid ARM64 branch header), firmware, and host/tablet scripts exist.
  9. Zero macOS metadata junk (.DS_Store, ._*) exists anywhere under dist/.
 10. dist/SHA256SUMS.txt matches 100% of files under dist/ (0 missing, 0 extra, 0 mismatches);
     --write-sums regenerates dist/SHA256SUMS.txt only after checks 1-9 pass and then
     immediately re-reads and verifies the written manifest.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import shutil
import os
import re
import subprocess
import tempfile
import struct
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

CANONICAL_TEST_CERT_SHA256 = "20e5add347cb79a9c02da875fd1f183ec365316bf69519935f4fc18305deab83"

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM64 = 0xAA64
PE32_MAGIC = 0x010B
PE32PLUS_MAGIC = 0x020B
RT_MANIFEST = 24

PINNED_PLATFORM_TOOLS_SHA256: dict[str, str] = {
    "fastboot.exe": "1dd7b2c68d9a7196388fcb8e8394c3bc4c2a04139cd46696c5f89af032a3cc2c",
    "AdbWinApi.dll": "440711d973a1bec0aa50ba6cc9092c6b20fcc9cabbd96774630ef1eaa3f93e9f",
    "AdbWinUsbApi.dll": "fbdd4b8e9646df7c8bfbefae742727feb0ec23a364c33885de62dab86af902a5",
}

REQUIRED_DRIVER_BINARIES: dict[str, tuple[str, ...]] = {
    "AndroidUsb": (),
    "Adreno740": (
        "Adreno740.sys",
        "adreno740_d3d11umd.dll",
        "adreno740_d3d11umd_x86.dll",
        "adreno740_d3d12umd.dll",
        "adreno740_d3d12umd_x86.dll",
        "adreno740_ogl.dll",
        "adreno740_ogl_x86.dll",
        "adreno740_ogl_freedreno.dll",
        "adreno740_ogl_freedreno_x86.dll",
        "adreno740_ogl_zink.dll",
        "adreno740_ogl_zink_x86.dll",
        "vulkan_freedreno.dll",
        "vulkan_freedreno_x86.dll",
        "freedreno_icd.aarch64.json",
        "freedreno_icd.x86.json",
        "adreno740_opencl.dll",
        "adreno740_opencl_x86.dll",
        "OpenCL.dll",
        "OpenCL_x86.dll",
    ),
    "FpcFingerprint": ("WinShengFpc.sys", "WinShengFpcEngine.dll", "fpcsheng.elf", "create_root_dev.ps1"),
    "M80pKeys": ("M80pKeys.sys",),
    "NanosicKeyboard": ("NanosicKeyboard.sys", "NanosicKeyboardHid.sys"),
    "NovatekTouch": ("NovatekTouch.sys",),
    "QcomAudio": ("QcomAudio.sys",),
    "QcomBt7850": ("QcomBt7850.sys",),
    "QcomCamera": ("QcomCamera.sys",),
    "QcomCpuPerf": ("QcomCpuPerf.sys",),
    "QcomIris": ("QcomIris.sys", "WinQcomIrisMft.dll", "WinQcomIrisMft_x86.dll"),
    "QcomPower": ("QcomPower.sys",),
    "QcomSensors": ("QcomSensors.sys",),
    "QcomUsb": ("QcomUsb.sys",),
    "QcomWcn7850": ("QcomWcn7850.sys",),
    "QcomWcn7850Wifi": ("qcwlanhmt8380.sys", "wlanfw20.mbn", "bdwlan.elf"),
    "SM8550Perf": ("SM8550Perf.sys",),
    "ShengKeys": ("ShengKeys.sys",),
    "WinShengGptGuard": ("WinShengGptGuard.sys",),
}

REQUIRED_DRIVERS = tuple(REQUIRED_DRIVER_BINARIES.keys())

OPENCL_ICDS = {"adreno740_opencl.dll", "adreno740_opencl_x86.dll"}
OPENCL_DRIVER_VERSION = b"1.0.8-a740-native\0"

REQUIRED_UMD_ARM64: dict[str, str] = {
    "WinQcomIrisMft.dll": "QcomIris",
    "adreno740_d3d11umd.dll": "Adreno740",
    "adreno740_d3d12umd.dll": "Adreno740",
    "adreno740_ogl.dll": "Adreno740",
    "adreno740_ogl_freedreno.dll": "Adreno740",
    "adreno740_ogl_zink.dll": "Adreno740",
    "freedreno_icd.aarch64.json": "Adreno740",
    "vulkan_freedreno.dll": "Adreno740",
    "adreno740_opencl.dll": "Adreno740",
    "OpenCL.dll": "Adreno740",
}

REQUIRED_UMD_X86: dict[str, str] = {
    "WinQcomIrisMft_x86.dll": "QcomIris",
    "adreno740_d3d11umd_x86.dll": "Adreno740",
    "adreno740_d3d12umd_x86.dll": "Adreno740",
    "adreno740_ogl_x86.dll": "Adreno740",
    "adreno740_ogl_freedreno_x86.dll": "Adreno740",
    "adreno740_ogl_zink_x86.dll": "Adreno740",
    "freedreno_icd.x86.json": "Adreno740",
    "vulkan_freedreno_x86.dll": "Adreno740",
    "adreno740_opencl_x86.dll": "Adreno740",
    "OpenCL_x86.dll": "Adreno740",
}

REQUIRED_PEN_TOOLS = (
    ("M80pPressureBridge.cs", "M80pPressureBridge.exe"),
    ("M80pPenButtons.cs", "M80pPenButtons.exe"),
    ("M80pPenDock.cs", "M80pPenDock.exe"),
    ("FindFocusPen.cs", "FindFocusPen.exe"),
    ("ReadPenBattery.cs", "ReadPenBattery.exe"),
)

REQUIRED_UEFI_IMGS = (
    "UEFI-sheng.img",
    "UEFI-sheng-12gb.img",
    "UEFI-sheng-16gb.img",
)

REQUIRED_UEFI_FDS = (
    "SILICIUM_UEFI.fd",
    "SILICIUM_UEFI_12GB.fd",
    "SILICIUM_UEFI_16GB.fd",
)

REQUIRED_UEFI_SHIM = "BootShim.Dualboot.bin"

NATIVE_TOOLS = ("WinShengGptFix.exe", "WinShengPeAudit.exe", "WinShengGpuVerify.exe", "WinShengUefiFlash.exe", "WinShengRebootFastboot.exe")

REQUIRED_ARM64_PE_TOOLS = (
    *(f"tools/{name}" for name in NATIVE_TOOLS),
    "tools/PresentMon.exe",
    "tools/surface-mode-winui3/ShengControlCenter.exe",
    "tools/surface-mode-winui3/PresentMon.exe",
)

REQUIRED_ROOT_FILES = (
    "Update-OnTablet.bat",
    "scripts/Update-OnTablet.ps1",
    "scripts/WinShengInit.ps1",
    "scripts/FixWcn7850PciePm.ps1",
    "scripts/Configure-GptGuard.ps1",
    "scripts/Configure-WinRE.ps1",
    "installer/install.sh",
    "installer/install.bat",
    "installer/ensure_fastboot.py",
    "installer/restore_android.py",
    "installer/generate_payload.py",
    "installer/pe_guard.py",
    "installer/flash_raw_sparse.py",
    "installer/gen_dual_gpt.py",
    "installer/patch_dualboot.py",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def parse_pe_image(path: Path) -> tuple[dict | None, str | None]:
    """Strictly validate DOS, COFF, Optional Header, Data Directories, and Section Table."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        return None, f"unreadable file ({exc})"
    n = len(data)
    if n < 0x80 or data[:2] != b"MZ":
        return None, "missing MZ header or file too small"
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off < 0x40 or pe_off + 24 > n or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return None, "invalid PE signature or e_lfanew"
    machine, num_sections, _ts, _sym, _nsym, opt_size, _chars = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    if num_sections == 0 or num_sections > 96:
        return None, f"invalid PE section count ({num_sections})"
    opt_off = pe_off + 24
    sec_off = opt_off + opt_size
    if opt_size < 0x60 or sec_off + num_sections * 40 > n:
        return None, "truncated optional header or section table"
    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    if opt_magic == PE32_MAGIC:
        if opt_size < 0xE0:
            return None, f"truncated PE32 optional header ({opt_size} < 224)"
        sec_align, file_align = struct.unpack_from("<II", data, opt_off + 32)
        size_of_image, size_of_headers = struct.unpack_from("<II", data, opt_off + 56)
        num_rva = struct.unpack_from("<I", data, opt_off + 92)[0]
        dd_off = opt_off + 96
    elif opt_magic == PE32PLUS_MAGIC:
        if opt_size < 0xF0:
            return None, f"truncated PE32+ optional header ({opt_size} < 240)"
        sec_align, file_align = struct.unpack_from("<II", data, opt_off + 32)
        size_of_image, size_of_headers = struct.unpack_from("<II", data, opt_off + 56)
        num_rva = struct.unpack_from("<I", data, opt_off + 108)[0]
        dd_off = opt_off + 112
    else:
        return None, f"unknown PE optional header magic 0x{opt_magic:04x}"

    if machine in (IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_AMD64) and opt_magic != PE32PLUS_MAGIC:
        return None, f"64-bit machine 0x{machine:04x} requires PE32+ optional header"
    if machine == IMAGE_FILE_MACHINE_I386 and opt_magic != PE32_MAGIC:
        return None, "i386 machine requires PE32 optional header"

    if file_align < 512 or file_align > 65536 or (file_align & (file_align - 1)) != 0:
        return None, f"invalid PE FileAlignment ({file_align})"
    if sec_align < file_align or (sec_align & (sec_align - 1)) != 0:
        return None, f"invalid PE SectionAlignment ({sec_align} < {file_align})"
    if size_of_headers < sec_off + num_sections * 40 or size_of_headers > n or size_of_headers >= size_of_image:
        return None, f"invalid PE SizeOfHeaders/SizeOfImage ({size_of_headers}/{size_of_image}, file={n})"
    if num_rva < 16 or num_rva > 64 or dd_off + num_rva * 8 > sec_off:
        return None, f"invalid PE data directory count/bounds (num_rva={num_rva})"

    sections: list[tuple[int, int, int, int]] = []
    virt_intervals: list[tuple[int, int, int]] = []
    raw_intervals: list[tuple[int, int, int]] = []
    valid_raw_section = False
    for i in range(num_sections):
        off = sec_off + i * 40
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        vspan = max(vsize, raw_size)
        if vspan == 0 or vaddr < size_of_headers or vaddr + vspan > size_of_image:
            return None, f"section {i} virtual bounds invalid or outside SizeOfImage"
        virt_intervals.append((vaddr, vaddr + vspan, i))
        if raw_size > 0:
            if raw_ptr < size_of_headers or raw_ptr + raw_size > n:
                return None, f"section {i} raw bounds overlap headers or extend past EOF"
            raw_intervals.append((raw_ptr, raw_ptr + raw_size, i))
            valid_raw_section = True
        sections.append((vaddr, vspan, raw_ptr, raw_size))
    if not valid_raw_section:
        return None, "PE contains no populated raw sections"

    # Pairwise overlap check across virtual and raw section ranges
    virt_intervals.sort()
    for (s1, e1, i1), (s2, e2, i2) in zip(virt_intervals, virt_intervals[1:]):
        if e1 > s2:
            return None, f"PE sections {i1} and {i2} overlap virtually ([0x{s1:x},0x{e1:x}) vs [0x{s2:x},0x{e2:x}))"
    raw_intervals.sort()
    for (s1, e1, i1), (s2, e2, i2) in zip(raw_intervals, raw_intervals[1:]):
        if e1 > s2:
            return None, f"PE sections {i1} and {i2} overlap on disk ([0x{s1:x},0x{e1:x}) vs [0x{s2:x},0x{e2:x}))"

    if num_rva > 4:
        cert_off, cert_size = struct.unpack_from("<II", data, dd_off + 4 * 8)
        if cert_off != 0 or cert_size != 0:
            if cert_off < size_of_headers or cert_size == 0 or cert_off + cert_size > n:
                return None, f"invalid PE certificate table bounds (off=0x{cert_off:x}, size={cert_size}, file={n})"
            for s1, e1, i1 in raw_intervals:
                if cert_off < e1 and cert_off + cert_size > s1:
                    return None, f"PE certificate table overlaps raw section {i1}"

    res_rva = res_size = 0
    if num_rva > 2:
        res_rva, res_size = struct.unpack_from("<II", data, dd_off + 2 * 8)

    os_version = struct.unpack_from("<HH", data, opt_off + 40)
    subsystem_version = struct.unpack_from("<HH", data, opt_off + 48)

    return {
        "data": data,
        "machine": machine,
        "opt_magic": opt_magic,
        "os_version": os_version,
        "subsystem_version": subsystem_version,
        "sections": sections,
        "res_rva": res_rva,
        "res_size": res_size,
    }, None


def _rva_to_offset(sections: list[tuple[int, int, int, int]], rva: int) -> int | None:
    return _rva_range_to_offset(sections, rva, 1)


def _rva_range_to_offset(sections: list[tuple[int, int, int, int]], rva: int, size: int) -> int | None:
    if size <= 0:
        return None
    for vaddr, span, raw_ptr, raw_size in sections:
        if raw_size <= 0:
            continue
        if vaddr <= rva and (rva - vaddr) + size <= raw_size and (rva - vaddr) + size <= max(span, raw_size):
            return raw_ptr + (rva - vaddr)
    return None


def extract_embedded_manifests(pe: dict) -> list[bytes]:
    """Walk the Win32 PE resource directory (IMAGE_DIRECTORY_ENTRY_RESOURCE) and return all RT_MANIFEST(24)/ID(1) blobs."""
    res_rva = pe["res_rva"]
    res_size = pe["res_size"]
    if res_rva == 0 or res_size < 16:
        return []
    res_base = _rva_range_to_offset(pe["sections"], res_rva, res_size)
    if res_base is None:
        return []
    data: bytes = pe["data"]
    n = len(data)
    res_end = res_base + res_size
    if res_end > n:
        return []
    manifests: list[bytes] = []

    def walk_dir(dir_off: int, depth: int) -> None:
        if depth > 2 or dir_off < res_base or dir_off + 16 > res_end:
            return
        num_named, num_id = struct.unpack_from("<HH", data, dir_off + 12)
        total = num_named + num_id
        if dir_off + 16 + total * 8 > res_end:
            return
        for idx in range(total):
            name_or_id, offset_to_data = struct.unpack_from("<II", data, dir_off + 16 + idx * 8)
            is_dir = bool(offset_to_data & 0x80000000)
            rel = offset_to_data & 0x7FFFFFFF
            if depth == 0:
                # Level 0: Resource Type == RT_MANIFEST (24) directory
                if (name_or_id & 0x80000000) != 0 or name_or_id != RT_MANIFEST or not is_dir:
                    continue
                walk_dir(res_base + rel, 1)
            elif depth == 1:
                # Level 1: Resource Name/ID == CREATEPROCESS_MANIFEST_RESOURCE_ID (1) directory
                if (name_or_id & 0x80000000) != 0 or name_or_id != 1 or not is_dir:
                    continue
                walk_dir(res_base + rel, 2)
            else:
                # Level 2: Language leaf data entry (must be numeric LangID <= 0xFFFF or valid in-bounds named string)
                if is_dir:
                    continue
                if (name_or_id & 0x80000000) != 0:
                    str_off = res_base + (name_or_id & 0x7FFFFFFF)
                    if str_off < res_base or str_off + 2 > res_end:
                        continue
                    str_len = struct.unpack_from("<H", data, str_off)[0]
                    if str_len == 0 or str_off + 2 + str_len * 2 > res_end:
                        continue
                elif name_or_id > 0xFFFF:
                    continue
                entry_off = res_base + rel
                if entry_off < res_base or entry_off + 16 > res_end:
                    continue
                data_rva, data_sz, _cp, _res = struct.unpack_from("<IIII", data, entry_off)
                if data_sz == 0:
                    continue
                raw_off = _rva_range_to_offset(pe["sections"], data_rva, data_sz)
                if raw_off is not None and raw_off + data_sz <= n:
                    manifests.append(data[raw_off:raw_off + data_sz])

    walk_dir(res_base, 0)
    return manifests


def verify_arm64_preferred_manifest(path: Path) -> str | None:
    """
    Verify path is a valid PE with a real Win32 application manifest XML:
      <assembly xmlns="urn:schemas-microsoft-com:asm.v1">
        <asmv3:application>
          <asmv3:windowsSettings>
            <supportedArchitectures xmlns="http://schemas.microsoft.com/SMI/2024/WindowsSettings">arm64 ...</supportedArchitectures>
    """
    pe, err = parse_pe_image(path)
    if err or pe is None:
        return f"invalid PE binary ({err})"
    manifests = extract_embedded_manifests(pe)
    if not manifests:
        return "missing embedded Win32 RT_MANIFEST resource"
    asm_v1 = "urn:schemas-microsoft-com:asm.v1"
    asm_v3 = "urn:schemas-microsoft-com:asm.v3"
    smi_2024 = "http://schemas.microsoft.com/SMI/2024/WindowsSettings"
    for blob in manifests:
        try:
            text = blob.decode("utf-8-sig")
            root = ET.fromstring(text)
        except Exception:
            continue
        if root.tag != f"{{{asm_v1}}}assembly":
            continue
        for app in root.findall(f"{{{asm_v3}}}application"):
            for ws in app.findall(f"{{{asm_v3}}}windowsSettings"):
                for sa in ws.findall(f"{{{smi_2024}}}supportedArchitectures"):
                    if sa.text and "arm64" in [t.strip().lower() for t in sa.text.split()]:
                        return None
    return "embedded RT_MANIFEST XML does not declare a valid Win32 assembly/application/windowsSettings/supportedArchitectures (SMI/2024) containing 'arm64'"


_OID_PKCS7_SIGNED_DATA = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"  # 1.2.840.113549.1.7.2
_OID_MS_CTL = b"\x2b\x06\x01\x04\x01\x82\x37\x0a\x01"              # 1.3.6.1.4.1.311.10.1
_OID_MS_CATALOG_LIST = b"\x2b\x06\x01\x04\x01\x82\x37\x0c\x01\x01" # 1.3.6.1.4.1.311.12.1.1


def _der_read_tlv(data: bytes, offset: int, end: int) -> tuple[int, int, int, int]:
    """Read one strict DER TLV within data[offset:end]. Returns (tag, val_start, val_end, next_off)."""
    if offset + 2 > end:
        raise ValueError("truncated ASN.1 DER TLV header")
    tag = data[offset]
    if (tag & 0x1F) == 0x1F:
        raise ValueError(f"unsupported high-tag-number form 0x{tag:02x}")
    lb = data[offset + 1]
    if lb == 0x80:
        raise ValueError("indefinite-length BER encoding is not valid DER")
    if (lb & 0x80) == 0:
        val_start = offset + 2
        length = lb
    else:
        nlen = lb & 0x7F
        if nlen == 0 or nlen > 4 or offset + 2 + nlen > end:
            raise ValueError("invalid ASN.1 DER length octets")
        length = int.from_bytes(data[offset + 2:offset + 2 + nlen], "big")
        # Enforce canonical DER minimal length encoding
        if length < 0x80 or data[offset + 2] == 0:
            raise ValueError("non-canonical ASN.1 DER length encoding")
        val_start = offset + 2 + nlen
    val_end = val_start + length
    if val_end > end:
        raise ValueError("ASN.1 DER TLV extends past container boundary")
    return tag, val_start, val_end, val_end


def _der_read_children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    children: list[tuple[int, int, int]] = []
    pos = start
    while pos < end:
        tag, vs, ve, pos = _der_read_tlv(data, pos, end)
        children.append((tag, vs, ve))
    return children


def _der_validate_recursive(data: bytes, start: int, end: int, depth: int = 0) -> None:
    """Recursively validate every DER TLV inside data[start:end], rejecting any malformed nested element."""
    if depth > 64:
        raise ValueError("ASN.1 DER nesting depth exceeded")
    pos = start
    while pos < end:
        tag, vs, ve, pos = _der_read_tlv(data, pos, end)
        if (tag & 0x20) != 0:
            _der_validate_recursive(data, vs, ve, depth + 1)
        elif tag == 0x06:  # OBJECT IDENTIFIER (ITU-T X.690 §8.19)
            if ve <= vs or (data[ve - 1] & 0x80) != 0:
                raise ValueError("malformed ASN.1 OID encoding")
            # Every base-128 subidentifier (including the first one at vs) MUST NOT start with 0x80.
            p = vs
            while p < ve:
                if data[p] == 0x80:
                    raise ValueError("non-canonical ASN.1 OID subidentifier (leading 0x80)")
                while p < ve and (data[p] & 0x80) != 0:
                    p += 1
                p += 1
        elif tag == 0x02:  # INTEGER
            if ve <= vs:
                raise ValueError("empty ASN.1 INTEGER")
            if (ve - vs) > 1:
                b0, b1 = data[vs], data[vs + 1]
                if (b0 == 0x00 and (b1 & 0x80) == 0) or (b0 == 0xFF and (b1 & 0x80) != 0):
                    raise ValueError("non-canonical ASN.1 INTEGER encoding")
        elif tag == 0x05:  # NULL
            if ve != vs:
                raise ValueError("non-empty ASN.1 NULL")
        elif tag == 0x01:  # BOOLEAN
            if (ve - vs) != 1 or data[vs] not in (0x00, 0xFF):
                raise ValueError("invalid ASN.1 BOOLEAN")


def _der_validate_alg_id(data: bytes, start: int, end: int, label: str) -> None:
    """Validate X.509/CMS AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }."""
    kids = _der_read_children(data, start, end)
    if not (1 <= len(kids) <= 2):
        raise ValueError(f"{label} AlgorithmIdentifier expected 1..2 elements, got {len(kids)}")
    if kids[0][0] != 0x06 or kids[0][2] <= kids[0][1]:
        raise ValueError(f"{label} AlgorithmIdentifier missing valid algorithm OID")


def _der_validate_attrs(data: bytes, start: int, end: int, label: str) -> None:
    """Validate CMS/PKCS#7 Attributes (SEQUENCE OF Attribute { attrType OID, attrValues SET })."""
    attrs = _der_read_children(data, start, end)
    if not attrs:
        raise ValueError(f"{label} is empty")
    for a in attrs:
        if a[0] != 0x30:
            raise ValueError(f"{label} entry must be a SEQUENCE")
        ak = _der_read_children(data, a[1], a[2])
        if len(ak) != 2 or ak[0][0] != 0x06 or ak[1][0] != 0x31:
            raise ValueError(f"{label} entry must be {{ OID, SET }}")


# Microsoft Windows Hardware Compatibility Publisher, from the v1.9.2 WHQL package.
WIFI_SIGNER_SHA256 = "2e8072ded075c6b6c0df8c364e9d12319577114991f2455ebc4b364b367f7dba"
WIFI = "QcomWcn7850Wifi"
_OID_NAME_VALUE = bytes.fromhex("2b0601040182370c0201")
_OID_INDIRECT = bytes.fromhex("2b060104018237020104")
_OID_SHA256 = bytes.fromhex("608648016503040201")


def member_hashes(path: Path) -> dict[int, bytes]:
    """Hash both algorithms in one pass. Omit PE checksum, security directory and WIN_CERTIFICATE."""
    if path.suffix.lower() not in (".sys", ".dll", ".exe"):
        chunks = [path.read_bytes()]
    else:
        image, err = parse_pe_image(path)
        if err:
            raise ValueError(f"{path.name}: {err}")
        data = memoryview(image["data"])
        opt = struct.unpack_from("<I", data, 60)[0] + 24
        security = opt + (112 if image["opt_magic"] == PE32PLUS_MAGIC else 96) + 32
        offset, size = struct.unpack_from("<II", data, security)
        if size and offset + size != len(data):
            raise ValueError(f"{path.name}: trailing data after PE signature")
        end = len(data) - size
        headers = struct.unpack_from("<I", data, opt + 60)[0]
        chunks = [data[:opt + 64], data[opt + 68:security], data[security + 8:headers]]
        cursor = headers
        for raw, length in sorted((p, n) for _, _, p, n in image["sections"] if n):
            chunks.append(data[raw:raw + length])
            cursor = raw + length
        chunks.append(data[cursor:end])
    digests = (hashlib.sha1(), hashlib.sha256())
    for chunk in chunks:
        for digest in digests:
            digest.update(chunk)
    return {h.digest_size: h.digest() for h in digests}


def _verify_members(path: Path, data: bytes, subjects: list) -> None:
    def children(node, *tags):
        items = _der_read_children(data, node[1], node[2])
        if tags and tuple(item[0] for item in items) != tags:
            raise ValueError("invalid CTL member attribute layout")
        return items

    def value(node):
        return data[node[1]:node[2]]

    files = {}
    for p in path.parent.rglob("*"):
        if p == path or p.is_dir():
            continue
        name = p.relative_to(path.parent).as_posix().casefold()
        if name in ("winsheng_test.cer", "winsheng_fpc_test.cer"):
            continue  # Signer certificates are pinned separately, never CTL subjects.
        if name in files or p.is_symlink():
            raise ValueError(f"ambiguous member {name}")
        files[name] = p
    pending = {(name, size) for name in files for size in (20, 32)}
    hashes = {}
    previous = b""
    for subject in subjects:
        identifier, attrs = children(subject, 4, 0x31)
        sid = value(identifier)
        if sid < previous:
            raise ValueError("unsorted CTL subjects")
        previous = sid
        labels = {}
        indirect = None
        for attr in children(attrs):
            oid, values = children(attr, 6, 0x31)
            if value(oid) == _OID_NAME_VALUE:
                for item in children(values):
                    key, _, raw = children(item, 0x1E, 2, 4)
                    key = value(key).decode("utf-16-be")
                    if key in ("File", "FilePath"):
                        label = value(raw).decode("utf-16-le")
                        if key in labels or not label.endswith("\0") or "\0" in label[:-1]:
                            raise ValueError("invalid or duplicate catalog filename")
                        labels[key] = label[:-1].replace("\\", "/").casefold()
            elif value(oid) == _OID_INDIRECT:
                if indirect is not None:
                    raise ValueError("duplicate indirect digest")
                item, = children(values, 0x30)
                _, info = children(item, 0x30, 0x30)
                alg, digest = children(info, 0x30, 4)
                if value(children(alg)[0]) != _OID_SHA256 or len(sid) != 32:
                    raise ValueError("invalid indirect digest algorithm")
                indirect = value(digest)
        if len(set(labels.values())) != 1:
            raise ValueError(f"missing or inconsistent catalog filename {labels}")
        name = next(iter(labels.values()))
        pair = (name, len(sid))
        if pair not in pending:
            raise ValueError(f"stale, duplicate or unexpected CTL member {name} ({len(sid)} bytes)")
        if name not in hashes:
            hashes[name] = member_hashes(files[name])
        if hashes[name][len(sid)] != sid or (len(sid) == 32 and indirect != sid):
            raise ValueError(f"{name}: catalog SHA-{1 if len(sid) == 20 else 256} mismatch")
        pending.remove(pair)
    if pending:
        raise ValueError(f"missing catalog hashes (file, digest size): {sorted(pending)}")


_OID_CONTENT_TYPE = bytes.fromhex("2a864886f70d010903")
_OID_MESSAGE_DIGEST = bytes.fromhex("2a864886f70d010904")
_OID_SHA1 = bytes.fromhex("2b0e03021a")
_OID_SHA384 = bytes.fromhex("608648016503040202")
_OID_SHA512 = bytes.fromhex("608648016503040203")
_DIGEST_ALGS = {
    _OID_SHA256: "sha256",
    _OID_SHA384: "sha384",
    _OID_SHA512: "sha512",
    _OID_SHA1: "sha1",
}


def _verify_catalog_signature(path: Path, expected: str) -> None:
    """Verify PKCS#7 / RFC 5652 SignedData catalog signature portable across LibreSSL and OpenSSL 1.1/3.0/3.x.

    OpenSSL 3.0 (Ubuntu 24.04) and LibreSSL fail `openssl smime -verify` with digest failure on
    Microsoft Authenticode catalogs because the CTL eContent omits the OCTET STRING wrapper.
    Verify directly per RFC 5652 §5.4/§5.6: match SignerInfo issuerAndSerialNumber to the embedded
    X.509 certificate, pin SHA-256(cert_der) == expected, verify contentType == szOID_CTL and
    messageDigest == H(CTL content octets), then verify the signature over the re-tagged SET OF
    authenticatedAttributes via `openssl dgst -verify`.
    """
    data = path.read_bytes()
    top = _der_read_children(data, 0, len(data))[0]
    ci = _der_read_children(data, top[1], top[2])
    sd = _der_read_children(data, ci[1][1], ci[1][2])[0]
    sd_kids = _der_read_children(data, sd[1], sd[2])

    # encapContentInfo -> [0] EXPLICIT CTL SEQUENCE; Microsoft Authenticode hashes CTL content octets
    eci_kids = _der_read_children(data, sd_kids[2][1], sd_kids[2][2])
    ctl_wrap = _der_read_children(data, eci_kids[1][1], eci_kids[1][2])[0]
    ctl_content = data[ctl_wrap[1]:ctl_wrap[2]]

    # Index embedded X.509 certificates by (raw issuer TLV, raw serial content bytes)
    certs_node = next((k for k in sd_kids[3:] if k[0] == 0xA0), None)
    if certs_node is None:
        raise ValueError(f"{path.name}: SignedData missing embedded certificates")
    cert_by_ias: dict[tuple[bytes, bytes], bytes] = {}
    pos = certs_node[1]
    while pos < certs_node[2]:
        tag, cs, ce, nxt = _der_read_tlv(data, pos, certs_node[2])
        if tag == 0x30:
            cert_der = data[pos:nxt]
            tbs = _der_read_children(data, cs, ce)[0]
            tbs_kids = _der_read_children(data, tbs[1], tbs[2])
            idx = 1 if tbs_kids[0][0] == 0xA0 else 0
            serial_bytes = data[tbs_kids[idx][1]:tbs_kids[idx][2]]
            tp = tbs[1]
            issuer_tlv = b""
            for k_i in range(idx + 3):
                _, _, _, tp_next = _der_read_tlv(data, tp, tbs[2])
                if k_i == idx + 2:
                    issuer_tlv = data[tp:tp_next]
                tp = tp_next
            cert_by_ias[(issuer_tlv, serial_bytes)] = cert_der
        pos = nxt

    si_node = _der_read_children(data, sd_kids[-1][1], sd_kids[-1][2])[0]
    sf = _der_read_children(data, si_node[1], si_node[2])
    if sf[1][0] != 0x30:
        raise ValueError(f"{path.name}: unsupported SignerIdentifier tag 0x{sf[1][0]:02x}")
    ias_p = sf[1][1]
    _, _, _, ias_n1 = _der_read_tlv(data, ias_p, sf[1][2])
    si_issuer_tlv = data[ias_p:ias_n1]
    _, s_cs, s_ce, _ = _der_read_tlv(data, ias_n1, sf[1][2])
    si_serial = data[s_cs:s_ce]
    signer_cert = cert_by_ias.get((si_issuer_tlv, si_serial))
    if signer_cert is None:
        raise ValueError(f"{path.name}: signer certificate not found in SignedData.certificates")
    if hashlib.sha256(signer_cert).hexdigest() != expected.lower():
        raise ValueError(f"{path.name}: unexpected PKCS#7 signer")

    dalg_kids = _der_read_children(data, sf[2][1], sf[2][2])
    dalg_oid = data[dalg_kids[0][1]:dalg_kids[0][2]]
    alg_name = _DIGEST_ALGS.get(dalg_oid)
    if alg_name is None:
        raise ValueError(f"{path.name}: unsupported SignerInfo digestAlgorithm OID {dalg_oid.hex()}")

    if sf[3][0] == 0xA0:
        # Walk SignerInfo TLVs to capture exact DER slice of authenticatedAttributes [0] and re-tag as SET (0x31)
        sp = si_node[1]
        auth_attrs_set = b""
        auth_kids: list[tuple[int, int, int]] = []
        for k_i in range(4):
            t, cs, ce, sp_next = _der_read_tlv(data, sp, si_node[2])
            if k_i == 3:
                auth_attrs_set = b"\x31" + data[sp + 1:sp_next]
                auth_kids = _der_read_children(data, cs, ce)
            sp = sp_next
        found_ct: list[bytes] = []
        found_md: list[bytes] = []
        for a in auth_kids:
            ak = _der_read_children(data, a[1], a[2])
            aoid = data[ak[0][1]:ak[0][2]]
            avals = _der_read_children(data, ak[1][1], ak[1][2])
            if aoid == _OID_CONTENT_TYPE:
                if len(avals) != 1 or avals[0][0] != 0x06:
                    raise ValueError(f"{path.name}: malformed contentType attribute")
                found_ct.append(data[avals[0][1]:avals[0][2]])
            elif aoid == _OID_MESSAGE_DIGEST:
                if len(avals) != 1 or avals[0][0] != 0x04:
                    raise ValueError(f"{path.name}: malformed messageDigest attribute")
                found_md.append(data[avals[0][1]:avals[0][2]])
        if found_ct != [_OID_MS_CTL]:
            raise ValueError(f"{path.name}: authenticatedAttributes contentType mismatch")
        exp_digest = hashlib.new(alg_name, ctl_content).digest()
        if found_md != [exp_digest]:
            raise ValueError(f"{path.name}: authenticatedAttributes messageDigest mismatch")
        signed_payload = auth_attrs_set
        sig_bytes = data[sf[5][1]:sf[5][2]]
    else:
        signed_payload = ctl_content
        sig_bytes = data[sf[4][1]:sf[4][2]]

    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)
        cder = td / "signer.der"
        pub = td / "pub.pem"
        msg = td / "payload.bin"
        sig = td / "sig.bin"
        cder.write_bytes(signer_cert)
        msg.write_bytes(signed_payload)
        sig.write_bytes(sig_bytes)
        pub_bytes = subprocess.check_output(["openssl", "x509", "-inform", "DER", "-in", cder, "-pubkey", "-noout"], stderr=subprocess.PIPE)
        pub.write_bytes(pub_bytes)
        subprocess.run(
            ["openssl", "dgst", f"-{alg_name}", "-verify", pub, "-signature", sig, msg],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            check=True,
        )


def verify_signed_pe(path: Path, cert: Path, expected: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        pem = Path(tmp) / "signer.pem"
        subprocess.run(["openssl", "x509", "-inform", "DER", "-in", cert, "-out", pem], check=True)
        result = subprocess.run([os.environ.get("OSSLSIGNCODE") or shutil.which("osslsigncode") or "/opt/homebrew/bin/osslsigncode", "verify",
                                 "-CAfile", pem, "-require-leaf-hash", f"sha256:{expected.lower()}",
                                 "-in", path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if result.returncode:
            raise ValueError(f"{path.name}: Authenticode verification failed: {result.stdout[-500:]}")


def verify_pkcs7_catalog(path: Path, expected_cert_sha256: str | None = None) -> str | None:
    """Strictly parse and recursively validate ASN.1 DER PKCS#7 SignedData Microsoft Catalog (.cat)."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        return f"unreadable catalog ({exc})"
    n = len(data)
    if n < 64:
        return "catalog file too small"
    try:
        # 0. Full recursive DER syntax validation across the entire file
        _der_validate_recursive(data, 0, n)

        # 1. Outer ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT SignedData }
        tag, ci_s, ci_e, ci_next = _der_read_tlv(data, 0, n)
        if tag != 0x30 or ci_next != n:
            return "outer ContentInfo must be a single DER SEQUENCE spanning the entire file"
        ci_kids = _der_read_children(data, ci_s, ci_e)
        if len(ci_kids) != 2:
            return f"ContentInfo expected 2 elements, got {len(ci_kids)}"
        ct_tag, ct_s, ct_e = ci_kids[0]
        if ct_tag != 0x06 or data[ct_s:ct_e] != _OID_PKCS7_SIGNED_DATA:
            return "ContentInfo.contentType is not PKCS#7 signedData (1.2.840.113549.1.7.2)"
        c0_tag, c0_s, c0_e = ci_kids[1]
        if c0_tag != 0xA0:
            return "ContentInfo.content missing [0] EXPLICIT wrapper"

        # 2. SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo, [0] certs?, [1] crls?, signerInfos }
        sd_kids_wrap = _der_read_children(data, c0_s, c0_e)
        if len(sd_kids_wrap) != 1 or sd_kids_wrap[0][0] != 0x30:
            return "SignedData must be a single SEQUENCE inside ContentInfo.content"
        sd_kids = _der_read_children(data, sd_kids_wrap[0][1], sd_kids_wrap[0][2])
        if len(sd_kids) < 4:
            return f"SignedData truncated ({len(sd_kids)} elements)"
        if sd_kids[0][0] != 0x02 or sd_kids[0][1] == sd_kids[0][2]:
            return "SignedData.version missing/invalid INTEGER"
        if sd_kids[1][0] != 0x31:
            return "SignedData.digestAlgorithms must be a SET"
        da_kids = _der_read_children(data, sd_kids[1][1], sd_kids[1][2])
        if not da_kids:
            return "SignedData.digestAlgorithms is empty"
        for k in da_kids:
            if k[0] != 0x30:
                return "SignedData.digestAlgorithms entry must be AlgorithmIdentifier SEQUENCE"
            _der_validate_alg_id(data, k[1], k[2], "SignedData.digestAlgorithms")

        # 3. encapContentInfo ::= SEQUENCE { eContentType OID (szOID_CTL), eContent [0] EXPLICIT CTL }
        if sd_kids[2][0] != 0x30:
            return "SignedData.encapContentInfo must be a SEQUENCE"
        eci_kids = _der_read_children(data, sd_kids[2][1], sd_kids[2][2])
        if len(eci_kids) != 2:
            return f"encapContentInfo expected 2 elements, got {len(eci_kids)}"
        if eci_kids[0][0] != 0x06 or data[eci_kids[0][1]:eci_kids[0][2]] != _OID_MS_CTL:
            return "encapContentInfo.eContentType is not Microsoft CTL (1.3.6.1.4.1.311.10.1)"
        if eci_kids[1][0] != 0xA0:
            return "encapContentInfo.eContent missing [0] EXPLICIT wrapper"

        ctl_wrap = _der_read_children(data, eci_kids[1][1], eci_kids[1][2])
        if len(ctl_wrap) != 1 or ctl_wrap[0][0] != 0x30:
            return "encapContentInfo.eContent must wrap a single CTL SEQUENCE"
        ctl_kids = _der_read_children(data, ctl_wrap[0][1], ctl_wrap[0][2])
        if len(ctl_kids) < 4:
            return f"Microsoft CTL truncated ({len(ctl_kids)} elements)"

        # CTL[0] = subjectUsage SEQUENCE OF OID containing szOID_CATALOG_LIST
        if ctl_kids[0][0] != 0x30:
            return "CTL.subjectUsage must be a SEQUENCE"
        su_kids = _der_read_children(data, ctl_kids[0][1], ctl_kids[0][2])
        if not su_kids or any(k[0] != 0x06 for k in su_kids):
            return "CTL.subjectUsage must be a non-empty SEQUENCE OF OID"
        if not any(data[k[1]:k[2]] == _OID_MS_CATALOG_LIST for k in su_kids):
            return "CTL.subjectUsage missing szOID_CATALOG_LIST (1.3.6.1.4.1.311.12.1.1)"

        # Walk CTL optional listIdentifier/sequenceNumber -> thisUpdate -> subjectAlgorithm -> trustedSubjects
        ci_idx = 1
        if ci_idx < len(ctl_kids) and ctl_kids[ci_idx][0] == 0x04:
            ci_idx += 1  # listIdentifier OCTET STRING
        if ci_idx < len(ctl_kids) and ctl_kids[ci_idx][0] == 0x02:
            ci_idx += 1  # sequenceNumber INTEGER
        if ci_idx >= len(ctl_kids) or ctl_kids[ci_idx][0] not in (0x17, 0x18):
            return "CTL missing ctlThisUpdate (UTCTime/GeneralizedTime)"
        ci_idx += 1
        if ci_idx < len(ctl_kids) and ctl_kids[ci_idx][0] in (0x17, 0x18):
            ci_idx += 1  # optional nextUpdate
        if ci_idx >= len(ctl_kids) or ctl_kids[ci_idx][0] != 0x30:
            return "CTL missing subjectAlgorithm SEQUENCE"
        _der_validate_alg_id(data, ctl_kids[ci_idx][1], ctl_kids[ci_idx][2], "CTL.subjectAlgorithm")
        ci_idx += 1
        if ci_idx >= len(ctl_kids) or ctl_kids[ci_idx][0] != 0x30:
            return "CTL missing trustedSubjects SEQUENCE"
        ts_kids = _der_read_children(data, ctl_kids[ci_idx][1], ctl_kids[ci_idx][2])
        if not ts_kids:
            return "CTL.trustedSubjects is empty (catalog signs 0 files)"
        for subj in ts_kids:
            if subj[0] != 0x30:
                return "CTL.trustedSubjects entry must be a SEQUENCE"
            sk = _der_read_children(data, subj[1], subj[2])
            if not (1 <= len(sk) <= 2) or sk[0][0] != 0x04 or sk[0][1] == sk[0][2]:
                return "CTL.trustedSubjects entry missing subjectIdentifier OCTET STRING"
            if len(sk) == 2:
                if sk[1][0] != 0x31:
                    return "CTL.trustedSubjects attributes must be a SET"
                _der_validate_attrs(data, sk[1][1], sk[1][2], "CTL.trustedSubjects.attributes")
        ci_idx += 1
        # Optional [0] ctlExtensions EXPLICIT Extensions SEQUENCE; reject any unexpected trailing elements
        if ci_idx < len(ctl_kids) and ctl_kids[ci_idx][0] == 0xA0:
            ext_wrap = _der_read_children(data, ctl_kids[ci_idx][1], ctl_kids[ci_idx][2])
            if len(ext_wrap) != 1 or ext_wrap[0][0] != 0x30:
                return "CTL.ctlExtensions [0] must wrap a single Extensions SEQUENCE"
            ext_list = _der_read_children(data, ext_wrap[0][1], ext_wrap[0][2])
            for ext in ext_list:
                if ext[0] != 0x30:
                    return "CTL.ctlExtensions entry must be an Extension SEQUENCE"
                ek = _der_read_children(data, ext[1], ext[2])
                if not (2 <= len(ek) <= 3) or ek[0][0] != 0x06 or ek[-1][0] != 0x04:
                    return "CTL.ctlExtensions entry must be { OID, BOOLEAN?, OCTET STRING }"
                if len(ek) == 3 and ek[1][0] != 0x01:
                    return "CTL.ctlExtensions 3-element entry must have BOOLEAN critical flag"
            ci_idx += 1
        if ci_idx != len(ctl_kids):
            return f"CTL contains unexpected trailing elements ({len(ctl_kids) - ci_idx})"

        # 4. SignedData optional [0] certificates, [1] crls, then mandatory non-empty signerInfos SET
        sd_idx = 3
        if sd_idx < len(sd_kids) and sd_kids[sd_idx][0] == 0xA0:
            certs = _der_read_children(data, sd_kids[sd_idx][1], sd_kids[sd_idx][2])
            if not certs or any(c[0] != 0x30 for c in certs):
                return "SignedData.certificates [0] must contain >= 1 X.509 SEQUENCE"
            sd_idx += 1
        if sd_idx < len(sd_kids) and sd_kids[sd_idx][0] == 0xA1:
            _der_read_children(data, sd_kids[sd_idx][1], sd_kids[sd_idx][2])
            sd_idx += 1
        if sd_idx != len(sd_kids) - 1 or sd_kids[sd_idx][0] != 0x31:
            return "SignedData missing terminal signerInfos SET"
        si_kids = _der_read_children(data, sd_kids[sd_idx][1], sd_kids[sd_idx][2])
        if not si_kids:
            return "SignedData.signerInfos is empty (unsigned catalog)"
        for si in si_kids:
            if si[0] != 0x30:
                return "SignerInfo entry must be a SEQUENCE"
            sf = _der_read_children(data, si[1], si[2])
            if len(sf) < 5 or sf[0][0] != 0x02:
                return "SignerInfo truncated or missing version INTEGER"
            si_ver = int.from_bytes(data[sf[0][1]:sf[0][2]], "big", signed=True)
            # sf[1] = SignerIdentifier ::= CHOICE { issuerAndSerialNumber SEQUENCE (v1), [0] subjectKeyIdentifier (v3) }
            if sf[1][0] == 0x30:
                if si_ver != 1:
                    return f"SignerInfo with issuerAndSerialNumber must have version=1 (RFC 5652), got {si_ver}"
                ias = _der_read_children(data, sf[1][1], sf[1][2])
                if len(ias) != 2 or ias[0][0] != 0x30 or ias[1][0] != 0x02:
                    return "SignerInfo.issuerAndSerialNumber must be SEQUENCE { Name SEQUENCE, serialNumber INTEGER }"
            elif sf[1][0] == 0x80:
                if si_ver != 3:
                    return f"SignerInfo with subjectKeyIdentifier must have version=3 (RFC 5652), got {si_ver}"
                if sf[1][2] <= sf[1][1]:
                    return "SignerInfo.subjectKeyIdentifier is empty"
            else:
                return f"SignerInfo.sid unexpected tag 0x{sf[1][0]:02x}"
            # sf[2] = digestAlgorithm AlgorithmIdentifier
            if sf[2][0] != 0x30:
                return "SignerInfo.digestAlgorithm must be AlgorithmIdentifier SEQUENCE"
            _der_validate_alg_id(data, sf[2][1], sf[2][2], "SignerInfo.digestAlgorithm")
            # Optional authenticatedAttributes [0] -> digestEncryptionAlgorithm -> encryptedDigest -> optional unauthenticatedAttributes [1]
            sig_idx = 3
            if sig_idx < len(sf) and sf[sig_idx][0] == 0xA0:
                _der_validate_attrs(data, sf[sig_idx][1], sf[sig_idx][2], "SignerInfo.authenticatedAttributes")
                sig_idx += 1
            if sig_idx + 1 >= len(sf) or sf[sig_idx][0] != 0x30 or sf[sig_idx + 1][0] != 0x04:
                return "SignerInfo missing digestEncryptionAlgorithm or encryptedDigest OCTET STRING"
            _der_validate_alg_id(data, sf[sig_idx][1], sf[sig_idx][2], "SignerInfo.digestEncryptionAlgorithm")
            if sf[sig_idx + 1][1] == sf[sig_idx + 1][2]:
                return "SignerInfo encryptedDigest OCTET STRING is empty"
            tail_idx = sig_idx + 2
            if tail_idx < len(sf) and sf[tail_idx][0] == 0xA1:
                _der_validate_attrs(data, sf[tail_idx][1], sf[tail_idx][2], "SignerInfo.unauthenticatedAttributes")
                tail_idx += 1
            if tail_idx != len(sf):
                return f"SignerInfo contains unexpected trailing elements ({len(sf) - tail_idx})"
        if len(si_kids) != 1:
            return "expected exactly one catalog signer"
        _verify_members(path, data, ts_kids)
        if path.parent.name == WIFI:
            expected = WIFI_SIGNER_SHA256
        else:
            expected = sha256_file(path.parent / "winsheng_test.cer")
            if expected_cert_sha256 and expected != expected_cert_sha256.lower():
                return "unexpected package certificate"
        _verify_catalog_signature(path, expected)
    except subprocess.CalledProcessError as exc:
        return f"PKCS#7 signature verification failed ({exc})"
    except (OSError, ValueError, IndexError) as exc:
        return f"invalid DER or catalog contents ({exc})"
    return None


def _inf_section_deco(section: str, base: str) -> str | None:
    if section == base:
        return ""
    prefix = base + "."
    if section.startswith(prefix) and not section.endswith("."):
        return section[len(prefix):]
    return None


def _is_arm64_inf_deco(deco: str) -> bool:
    """Return True iff INF SourceDisks* decoration applies to Windows ARM64 (neutral or .arm64 per Microsoft INF spec)."""
    return deco in ("", "arm64")


def _is_arm64_catalog_deco(deco: str) -> bool:
    """Return True iff [Version] CatalogFile* decoration applies to Windows ARM64 (neutral, .nt, or .ntarm64*)."""
    return deco in ("", "nt", "ntarm64") or deco.startswith("ntarm64.")


def _split_inf_csv(val: str) -> list[str]:
    """Split an INF comma-separated field list while respecting double-quoted strings."""
    parts: list[str] = []
    buf: list[str] = []
    in_quote = False
    i = 0
    n = len(val)
    while i < n:
        ch = val[i]
        if ch == '"':
            if in_quote and i + 1 < n and val[i + 1] == '"':
                buf.append('"')
                i += 2
                continue
            in_quote = not in_quote
            buf.append(ch)
        elif ch == "," and not in_quote:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def parse_inf_requirements(inf_path: Path) -> tuple[bool, list[tuple[str, str]], list[tuple[str, str, str]], list[str]]:
    """
    Parse a Windows INF and return:
      (has_version_section, list_of_(deco, catalog_file), list_of_(deco, subdir, filename)_entries, unresolved_tokens)
    Honors multi-pass [Strings] substitution, architecture-aware CatalogFile* decorations, and per-architecture
    [SourceDisksNames*]/[SourceDisksFiles*] scoping (so x86/amd64 sections never overwrite arm64).
    """
    raw = inf_path.read_bytes()
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        text = raw.decode("utf-16", errors="replace")
    else:
        text = raw.decode("utf-8-sig", errors="replace")

    lines_by_section: list[tuple[str, str, str]] = []
    strings_map: dict[str, str] = {}
    has_version = False
    unresolved: list[str] = []
    section = ""
    for raw_line in text.splitlines():
        in_quote = False
        cleaned_chars: list[str] = []
        for ch in raw_line:
            if ch == '"':
                in_quote = not in_quote
                cleaned_chars.append(ch)
            elif ch == ";" and not in_quote:
                break
            else:
                cleaned_chars.append(ch)
        line = "".join(cleaned_chars).strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            if section.startswith(("sourcedisksfiles.", "sourcedisksnames.")) and section.endswith("."):
                unresolved.append(f"invalid decoration: [{section}]")
            if section == "version":
                has_version = True
            continue
        if "=" not in line:
            continue
        k, _, v = line.partition("=")
        key = k.strip()
        val = v.strip()
        if section == "strings" or section.startswith("strings."):
            strings_map[key.lower()] = val.strip('"')
        else:
            lines_by_section.append((section, key, val))

    token_re = re.compile(r"%([^%]+)%")

    def _expand(s: str) -> str:
        cur = s
        for _ in range(8):
            changed = False

            def repl(m: re.Match) -> str:
                nonlocal changed
                tok = m.group(1)
                val = strings_map.get(tok.lower())
                if val is None:
                    return m.group(0)
                if val != m.group(0):
                    changed = True
                return val

            nxt = token_re.sub(repl, cur)
            cur = nxt
            if not changed:
                break
        for m in token_re.finditer(cur):
            unresolved.append(f"%{m.group(1)}%")
        return cur

    catalogs: list[tuple[str, str]] = []
    disk_subdirs_by_deco: dict[str, dict[str, str]] = {}
    raw_src_entries: list[tuple[str, str, str, str]] = []
    for sec, key, val in lines_by_section:
        if sec == "version":
            klow = key.lower()
            if klow.startswith("catalogfile.") and klow.endswith("."):
                unresolved.append(f"invalid decoration: {key}")
                continue
            cat_deco = _inf_section_deco(klow, "catalogfile")
            if cat_deco is not None:
                cat = _expand(val.strip('"').strip()).strip('"').strip()
                if cat and (cat_deco, cat) not in catalogs:
                    catalogs.append((cat_deco, cat))
        else:
            sdn_deco = _inf_section_deco(sec, "sourcedisksnames")
            if sdn_deco is not None:
                parts = [_expand(p.strip().strip('"')).strip('"') for p in _split_inf_csv(val)]
                subdir = parts[3] if len(parts) >= 4 else ""
                disk_subdirs_by_deco.setdefault(sdn_deco, {})[key] = subdir.strip("\\/")
                continue
            sdf_deco = _inf_section_deco(sec, "sourcedisksfiles")
            if sdf_deco is not None:
                fname = _expand(key.strip('"').strip()).strip('"').strip()
                if not fname:
                    continue
                parts = [_expand(p.strip().strip('"')).strip('"') for p in _split_inf_csv(val)]
                disk_id = parts[0] if parts else ""
                file_subdir = parts[1].strip("\\/") if len(parts) >= 2 else ""
                raw_src_entries.append((sdf_deco, disk_id, file_subdir, fname))

    resolved_files: list[tuple[str, str, str]] = []
    for deco, disk_id, file_subdir, fname in raw_src_entries:
        # Per Microsoft INF rules on ARM64, [SourceDisksNames.arm64] takes precedence over neutral
        # [SourceDisksNames] for both .arm64 and neutral [SourceDisksFiles].
        base_sub = ""
        found_disk = False
        lookup_chain: list[str] = []
        if deco:
            lookup_chain.append(deco)
        if _is_arm64_inf_deco(deco) and "arm64" not in lookup_chain:
            lookup_chain.append("arm64")
        if "" not in lookup_chain:
            lookup_chain.append("")
        for cand_deco in lookup_chain:
            dmap = disk_subdirs_by_deco.get(cand_deco)
            if dmap is not None and disk_id in dmap:
                base_sub = dmap[disk_id]
                found_disk = True
                break
        if not found_disk:
            unresolved.append(f"disk_id:{disk_id}({fname})")
            continue
        if base_sub and file_subdir:
            combined = f"{base_sub}/{file_subdir}"
        else:
            combined = file_subdir or base_sub
        resolved_files.append((deco, combined.replace("\\", "/").strip("/"), fname))

    return has_version, catalogs, resolved_files, unresolved


def find_ci_path(directory: Path, rel_path: str) -> Path | None:
    """Case-insensitive lookup of a relative file path strictly contained inside directory."""
    if not rel_path or "\x00" in rel_path:
        return None
    norm = rel_path.replace("\\", "/")
    if norm.startswith("/"):
        return None
    parts = [p for p in norm.split("/") if p and p != "."]
    if not parts or any(p == ".." or ":" in p for p in parts):
        return None
    base_res = directory.resolve()
    cur = directory
    for part in parts:
        direct = cur / part
        if direct.exists():
            cur = direct
            continue
        target = part.lower()
        found = None
        if cur.is_dir():
            for child in cur.iterdir():
                if child.name.lower() == target:
                    found = child
                    break
        if found is None:
            return None
        cur = found
    try:
        res = cur.resolve()
    except (OSError, ValueError):
        return None
    if res != base_res and base_res not in res.parents:
        return None
    return cur if res.is_file() else None


def verify_uefi_artifacts(dist: Path, errors: list[str]) -> None:
    """Enforce exact bit-for-bit agreement with tools/WinShengUefiCore.h constants & validation rules."""
    shim = dist / REQUIRED_UEFI_SHIM
    if not shim.is_file():
        errors.append(f"Missing required UEFI dualboot shim: dist/{REQUIRED_UEFI_SHIM}")
    else:
        data = shim.read_bytes()
        if len(data) < 112 or len(data) > 512 or (len(data) & 3) != 0:
            errors.append(f"Invalid size for dist/{REQUIRED_UEFI_SHIM}: {len(data)} bytes (expected 112..512, 4-byte aligned)")
        else:
            code0 = struct.unpack_from("<I", data, 0)[0]
            fd_base = struct.unpack_from("<Q", data, 0x20)[0]
            fd_size = struct.unpack_from("<Q", data, 0x28)[0]
            if (code0 & 0xFC000000) != 0x14000000 or (code0 & 0x03FFFFFF) == 0:
                errors.append(f"Invalid ARM64 branch header in dist/{REQUIRED_UEFI_SHIM}")
            elif data[0x38:0x3C] != b"ARM\x64" or data[0x40:0x48] != b"EDK2-MSM" or data[0x60:0x68] != b"SHKYDB01":
                errors.append(f"Missing BootShim.Dualboot signatures (ARMd/EDK2-MSM/SHKYDB01) in dist/{REQUIRED_UEFI_SHIM}")
            elif fd_base == 0 or fd_size < 65536 or fd_size > 16 * 1024 * 1024:
                errors.append(f"Invalid BootShim.Dualboot fd_base/fd_size in dist/{REQUIRED_UEFI_SHIM}: base=0x{fd_base:x} size={fd_size}")

    for fd_name in REQUIRED_UEFI_FDS:
        fpath = dist / fd_name
        if not fpath.is_file():
            errors.append(f"Missing required UEFI FD: dist/{fd_name}")
            continue
        data = fpath.read_bytes()
        if len(data) < 65536 or len(data) > 16 * 1024 * 1024:
            errors.append(f"UEFI FD size out of range ({len(data)} bytes): dist/{fd_name}")
        elif data[0x28:0x2C] != b"_FVH":
            errors.append(f"UEFI FD missing _FVH Firmware Volume signature at 0x28: dist/{fd_name}")

    for img_name in REQUIRED_UEFI_IMGS:
        fpath = dist / img_name
        if not fpath.is_file():
            errors.append(f"Missing required UEFI boot image: dist/{img_name}")
            continue
        data = fpath.read_bytes()
        if len(data) < 4096 or len(data) > 8 * 1024 * 1024:
            errors.append(f"UEFI boot image size out of range ({len(data)} bytes): dist/{img_name}")
        elif data[:8] != b"ANDROID!":
            errors.append(f"UEFI boot image missing ANDROID! magic: dist/{img_name}")
        else:
            ksz, rsz = struct.unpack_from("<II", data, 8)
            hdr_sz = struct.unpack_from("<I", data, 20)[0]
            hdr_ver = struct.unpack_from("<I", data, 40)[0]
            aligned_k = (ksz + 4095) & ~4095
            if (
                hdr_ver != 4
                or rsz != 0
                or hdr_sz < 1584
                or hdr_sz > 4096
                or ksz < 65536
                or ksz >= 4 * 1024 * 1024
                or 4096 + aligned_k > len(data)
            ):
                errors.append(
                    f"Invalid Sharky UEFI boot v4 header in dist/{img_name} "
                    f"(ver={hdr_ver}, hdr_sz={hdr_sz}, ksz={ksz}, rsz={rsz}, size={len(data)})"
                )


def _stmt_list_calls_main(stmts: list[ast.stmt]) -> bool:
    """Return True iff executing `stmts` unconditionally invokes `main(...)` before any unconditional termination."""
    def _is_terminating_call(node: ast.AST | None) -> bool:
        if not isinstance(node, ast.Call):
            return False
        fn = node.func
        if isinstance(fn, ast.Name) and fn.id in ("exit", "quit"):
            return True
        if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
            if (fn.value.id == "sys" and fn.attr == "exit") or (fn.value.id == "os" and fn.attr == "_exit"):
                return True
        return False

    def _expr_effect(node: ast.AST | None) -> str | None:
        # Follow eager evaluation order. A terminating argument prevents even the
        # enclosing call from running, while sys.exit(main()) calls main first.
        if isinstance(node, ast.Call):
            for child in (node.func, *node.args, *(kw.value for kw in node.keywords)):
                effect = _expr_effect(child)
                if effect:
                    return effect
            if isinstance(node.func, ast.Name) and node.func.id == "main":
                return "main"
            if _is_terminating_call(node):
                return "stop"
        elif isinstance(node, ast.UnaryOp):
            return _expr_effect(node.operand)
        elif isinstance(node, ast.BinOp):
            return _expr_effect(node.left) or _expr_effect(node.right)
        elif isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            for el in node.elts:
                effect = _expr_effect(el)
                if effect:
                    return effect
        elif isinstance(node, (ast.Starred, ast.NamedExpr, ast.Attribute)):
            return _expr_effect(node.value)
        return None

    def _constant_truth(test: ast.expr) -> bool | None:
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            value = _constant_truth(test.operand)
            return None if value is None else not value
        try:
            return bool(ast.literal_eval(test))
        except (ValueError, TypeError, SyntaxError):
            return None

    def _block_effect(body: list[ast.stmt]) -> str | None:
        # Use the same reachability rules for nested blocks and the entry point.
        for stmt in body:
            effect = None
            if isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign, ast.AugAssign)):
                effect = _expr_effect(stmt.value)
            elif isinstance(stmt, ast.Raise):
                return _expr_effect(stmt.exc) or "stop"
            elif isinstance(stmt, ast.Return):
                return _expr_effect(stmt.value) or "stop"
            elif isinstance(stmt, (ast.Break, ast.Continue)):
                return "stop"
            elif isinstance(stmt, ast.If):
                effect = _expr_effect(stmt.test)
                if effect:
                    return effect
                truth = _constant_truth(stmt.test)
                if truth is not None:
                    effect = _block_effect(stmt.body if truth else stmt.orelse)
                else:
                    left, right = _block_effect(stmt.body), _block_effect(stmt.orelse)
                    if left == right:
                        effect = left
                    elif "stop" in (left, right):
                        # A conditional exit can bypass a later main().
                        return "stop"
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    effect = _expr_effect(item.context_expr)
                    if effect:
                        return effect
                effect = _block_effect(stmt.body)
            elif isinstance(stmt, ast.Try):
                # The normal path enters else only on fallthrough. An exception
                # handler alone cannot establish an unconditional call to main.
                normal = _block_effect(stmt.body) or _block_effect(stmt.orelse)
                if normal == "main":
                    return normal
                effect = _block_effect(stmt.finalbody) or normal
            if effect:
                return effect
        return None

    return _block_effect(stmts) == "main"


def _strip_ps1_comments_and_decls(text: str) -> str:
    """
    Strip PowerShell comments (nested <# ... #> and line #...), top-level param(...) blocks,
    and [Attribute(...)] declarations while respecting single/double-quoted strings and here-strings.
    """
    def _skip_here_string(s: str, pos: int) -> int:
        if not s.startswith(("@'", '@"'), pos):
            return pos
        nl = s.find("\n", pos + 2)
        if nl < 0 or s[pos + 2:nl].strip():
            return pos
        # The closing marker must start a line. A comma, ')' or comment
        # following the marker belongs to the surrounding declaration.
        end = s.find("\n" + s[pos + 1] + "@", nl)
        return len(s) if end < 0 else end + 3

    # Pass 1: String-aware removal of nested <# ... #> block comments and # line comments
    out1: list[str] = []
    i = 0
    n = len(text)
    block_depth = 0
    while i < n:
        if block_depth > 0:
            if i + 1 < n and text[i] == "<" and text[i + 1] == "#":
                block_depth += 1
                i += 2
                continue
            if i + 1 < n and text[i] == "#" and text[i + 1] == ">":
                block_depth -= 1
                i += 2
                continue
            if text[i] == "\n":
                out1.append("\n")
            i += 1
            continue
        if text[i] == "@":
            end = _skip_here_string(text, i)
            if end > i:
                out1.append(text[i:end])
                i = end
                continue
        # Single-quoted string ('' escapes ')
        if text[i] == "'":
            out1.append("'")
            i += 1
            while i < n:
                ch = text[i]
                out1.append(ch)
                i += 1
                if ch == "'":
                    if i < n and text[i] == "'":
                        out1.append("'")
                        i += 1
                    else:
                        break
            continue
        # Double-quoted string (` escapes next char)
        if text[i] == '"':
            out1.append('"')
            i += 1
            while i < n:
                ch = text[i]
                out1.append(ch)
                i += 1
                if ch == "`" and i < n:
                    out1.append(text[i])
                    i += 1
                elif ch == '"':
                    break
            continue
        # Nested block comment start
        if i + 1 < n and text[i] == "<" and text[i + 1] == "#":
            block_depth = 1
            i += 2
            continue
        # Single-line comment
        if text[i] == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        out1.append(text[i])
        i += 1

    code = "".join(out1)

    # Pass 2: Strip leading [Attribute(...)] declarations and param(...) block (string-aware balanced delimiters)
    def _skip_quoted(s: str, pos: int) -> int:
        q = s[pos]
        pos += 1
        slen = len(s)
        while pos < slen:
            ch = s[pos]
            pos += 1
            if q == "'":
                if ch == "'":
                    if pos < slen and s[pos] == "'":
                        pos += 1
                    else:
                        break
            else:
                if ch == "`" and pos < slen:
                    pos += 1
                elif ch == '"':
                    break
        return pos

    def _skip_balanced(s: str, pos: int, open_ch: str, close_ch: str) -> int:
        depth = 1
        pos += 1
        slen = len(s)
        while pos < slen and depth > 0:
            ch = s[pos]
            if ch == "@":
                end = _skip_here_string(s, pos)
                if end > pos:
                    pos = end
                    continue
            if ch in ("'", '"'):
                pos = _skip_quoted(s, pos)
                continue
            if ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
            pos += 1
        return pos

    pos = 0
    clen = len(code)
    while pos < clen:
        # Skip whitespace and standalone semicolons
        while pos < clen and (code[pos].isspace() or code[pos] == ";"):
            pos += 1
        if pos >= clen:
            break
        # Strip leading [Attribute(...)] blocks (e.g. [CmdletBinding()], [OutputType([void])])
        if code[pos] == "[":
            end_pos = _skip_balanced(code, pos, "[", "]")
            # Only treat as standalone attribute declaration if followed by whitespace, ';', '[', or param(
            tail = code[end_pos:].lstrip()
            if not tail or tail.startswith("[") or tail.startswith(";") or re.match(r"^param\s*\(", tail, re.IGNORECASE):
                pos = end_pos
                continue
            break
        # Strip top-level param(...) block
        m = re.match(r"param\s*\(", code[pos:], flags=re.IGNORECASE)
        if m:
            pos = _skip_balanced(code, pos + m.end() - 1, "(", ")")
            continue
        break

    return code[pos:]


def _has_executable_non_py_lines(rel: str, text: str) -> bool:
    """Return True iff a .sh, .bat, or .ps1 script contains at least one non-comment executable statement."""
    clean = text.lstrip("\ufeff")
    if rel.endswith(".ps1"):
        rem = _strip_ps1_comments_and_decls(clean)
        # Reject whitespace-only and semicolon-only (e.g. "; ; ;") bodies
        return bool(re.sub(r"[\s;]+", "", rem))
    if rel.endswith(".sh"):
        for line in clean.splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                return True
        return False
    if rel.endswith(".bat"):
        for line in clean.splitlines():
            s = line.strip()
            if not s:
                continue
            low = s.lower()
            # Exclude comments (:: and rem), labels (:main, :eof), and echo off/on
            if low.startswith(":") or re.match(r"^@?rem(?:\s|$)", low):
                continue
            if re.match(r"^@?echo\s+(?:off|on)$", low):
                continue
            return True
        return False
    return bool(clean.strip())


def _validate_ps1_file(path: Path, label: str, errors: list[str]) -> None:
    raw = path.read_bytes()
    if b"\x00" in raw:
        errors.append(f"Packaged PowerShell script contains NUL bytes: {label}")
        return
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"Packaged PowerShell script is not valid UTF-8 ({label}): {exc}")
        return
    if not _has_executable_non_py_lines(".ps1", decoded):
        errors.append(f"Packaged PowerShell script has no executable statements: {label}")


def project_binaries(dist: Path):
    for p in (dist / "drivers").glob("*/*"):
        if p.parent.name != WIFI and p.suffix.lower() in (".dll", ".exe", ".sys"):
            yield p
    for name in NATIVE_TOOLS:
        yield dist / "tools" / name
    for _, name in REQUIRED_PEN_TOOLS:
        yield dist / "tools/pen" / name
    tray = dist / "tools/surface-mode/ShengSurfaceMode.exe"
    if tray.is_file():
        yield tray
    for suffix in (".exe", ".dll"):
        yield dist / "tools/surface-mode-winui3" / ("ShengControlCenter" + suffix)


def verify_package(root: Path, write_sums: bool = False, expected_cert_sha256: str = CANONICAL_TEST_CERT_SHA256) -> list[str]:
    errors: list[str] = []
    dist = root / "dist"
    if not dist.is_dir():
        return [f"Missing dist/ directory at {dist}"]

    # 1. Check required top-level scripts (non-empty, NUL-free, syntactically valid, and runnable)
    for rel in REQUIRED_ROOT_FILES:
        rp = root / rel
        if not rp.is_file():
            errors.append(f"Missing required script/file: {rel}")
            continue
        raw = rp.read_bytes()
        if b"\x00" in raw:
            errors.append(f"Required script/file contains embedded NUL bytes (corrupt or UTF-16): {rel}")
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"Required script/file is not valid UTF-8 ({rel}): {exc}")
            continue
        if not decoded.lstrip("\ufeff").strip():
            errors.append(f"Required script/file is empty, BOM-only, or whitespace-only: {rel}")
            continue
        if rel.endswith(".py"):
            try:
                tree = ast.parse(decoded, filename=rel)
                compile(tree, rel, "exec")
                has_exec = any(
                    not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str))
                    for node in tree.body
                )
                if not has_exec:
                    errors.append(f"Required Python script has no executable statements: {rel}")
                elif rel == "installer/pe_guard.py":
                    helpers = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
                    required = {"boot_index", "prepare_pe_boot", "inject_mounted", "inject_wimlib",
                                "has_offline_registry_backend"}
                    if required - helpers:
                        errors.append(f"Missing WinPE helpers in {rel}: {sorted(required - helpers)}")
                elif rel.startswith("installer/"):
                    has_main_def = any(
                        isinstance(node, ast.FunctionDef) and node.name == "main" for node in tree.body
                    )
                    has_main_entry = False
                    for node in tree.body:
                        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
                            left = node.test.left
                            ops = node.test.ops
                            comps = node.test.comparators
                            if (
                                isinstance(left, ast.Name)
                                and left.id == "__name__"
                                and len(ops) == 1
                                and isinstance(ops[0], ast.Eq)
                                and len(comps) == 1
                                and isinstance(comps[0], ast.Constant)
                                and comps[0].value == "__main__"
                            ):
                                if _stmt_list_calls_main(node.body):
                                    has_main_entry = True
                    if not has_main_def or not has_main_entry:
                        errors.append(
                            f"Required installer Python helper missing def main() or __main__ -> main() entry point: {rel}"
                        )
            except SyntaxError as exc:
                errors.append(f"Required Python script failed parse/compile ({rel}): {exc}")
        elif rel.endswith(".sh"):
            if not raw.startswith(b"#!/"):
                errors.append(f"Required shell script missing shebang: {rel}")
            elif not _has_executable_non_py_lines(rel, decoded):
                errors.append(f"Required shell script has no executable statements: {rel}")
        elif rel.endswith(".ps1"):
            if not _has_executable_non_py_lines(rel, decoded):
                errors.append(f"Required PowerShell script has no executable statements: {rel}")
        elif rel.endswith(".bat"):
            if rel == "installer/install.bat" and (raw.startswith(b"\xef\xbb\xbf") or any(b >= 0x80 for b in raw)):
                errors.append("installer/install.bat must be pure ASCII without UTF-8 BOM")
            elif not _has_executable_non_py_lines(rel, decoded):
                errors.append(f"Required batch script has no executable statements: {rel}")

    # 2. Zero macOS metadata junk and zero case-colliding paths anywhere in dist/ (Windows target is case-insensitive)
    seen_dist_ci: dict[str, str] = {}
    for entry in sorted(dist.rglob("*")):
        if entry.is_symlink() or entry.name in (".DS_Store", "__pycache__") or entry.name.startswith("._") or entry.suffix == ".pyc":
            errors.append(f"metadata or symlink found in dist/: {entry.relative_to(dist)}")
        rel_ci = entry.relative_to(dist).as_posix()
        low_ci = rel_ci.lower()
        if low_ci in seen_dist_ci:
            errors.append(f"Case-colliding paths in dist/: '{seen_dist_ci[low_ci]}' vs '{rel_ci}'")
        else:
            seen_dist_ci[low_ci] = rel_ci

    # 3. Verify all 19 required driver packages (INF structure, catalogs, SourceDisksFiles, primary binaries)
    drivers_dir = dist / "drivers"
    if drivers_dir.is_dir():
        for child in drivers_dir.iterdir():
            if child.name not in REQUIRED_DRIVERS:
                errors.append(f"Unexpected driver package or file: {child.name}")
    verified = 0
    for drv, req_bins in REQUIRED_DRIVER_BINARIES.items():
        ddir = drivers_dir / drv
        if not ddir.is_dir():
            errors.append(f"Missing required driver package: dist/drivers/{drv}/")
            continue
        infs = sorted(p for p in ddir.iterdir() if p.is_file() and p.suffix.lower() == ".inf")
        if not infs:
            errors.append(f"Driver package has no .inf file: dist/drivers/{drv}/")
            continue
        declared_arm64_resolved_paths: set[Path] = set()
        declared_cats = set()
        for inf in infs:
            has_version, catalogs, src_files, unresolved = parse_inf_requirements(inf)
            rel_inf = inf.relative_to(dist).as_posix()
            if not has_version:
                errors.append(f"Invalid/empty INF missing [Version]: dist/{rel_inf}")
            if unresolved:
                errors.append(f"Invalid or unresolved INF declarations in dist/{rel_inf}: {sorted(set(unresolved))}")
            if not catalogs:
                errors.append(f"INF missing required CatalogFile declaration: dist/{rel_inf}")
            else:
                has_arm64_cat = False
                for cat_deco, cat_name in catalogs:
                    if _is_arm64_catalog_deco(cat_deco):
                        has_arm64_cat = True
                    cat_path = find_ci_path(ddir, cat_name)
                    if cat_path is None:
                        errors.append(f"Missing CatalogFile '{cat_name}' declared by dist/{rel_inf}")
                    else:
                        declared_cats.add(cat_path)
                if not has_arm64_cat:
                    errors.append(
                        f"INF has no ARM64-applicable CatalogFile (CatalogFile / CatalogFile.NT / CatalogFile.NTARM64): dist/{rel_inf}"
                    )
            if not src_files:
                errors.append(f"INF missing required [SourceDisksFiles] entries: dist/{rel_inf}")
            for deco, subdir, sf in src_files:
                rel_sf = f"{subdir}/{sf}" if subdir else sf
                sf_path = find_ci_path(ddir, rel_sf)
                if sf_path is None:
                    errors.append(f"Missing SourceDisksFiles entry '{rel_sf}' declared by dist/{rel_inf}")
                elif sf_path.stat().st_size == 0:
                    errors.append(f"Zero-byte SourceDisksFiles entry '{rel_sf}' in dist/drivers/{drv}/")
                elif _is_arm64_inf_deco(deco):
                    declared_arm64_resolved_paths.add(sf_path.resolve())

        actual_cats = {p for p in ddir.rglob("*") if p.suffix.lower() == ".cat"}
        if len(actual_cats) != 1 or actual_cats != declared_cats:
            errors.append(f"Expected exactly one declared catalog in {drv}")
        for cat in actual_cats:
            cat_err = verify_pkcs7_catalog(cat, expected_cert_sha256)
            if cat_err:
                errors.append(f"Invalid PKCS#7 catalog {drv}/{cat.name}: {cat_err}")
            else:
                verified += 1

        for req_bin in req_bins:
            bpath = find_ci_path(ddir, req_bin)
            if bpath is None:
                errors.append(f"Missing mandatory driver binary dist/drivers/{drv}/{req_bin}")
            else:
                if bpath.suffix.lower() == ".sys":
                    if bpath.resolve() not in declared_arm64_resolved_paths:
                        errors.append(
                            f"Mandatory driver binary 'dist/drivers/{drv}/{req_bin}' is NOT bound to the exact resolved "
                            f"path declared in an ARM64/neutral INF [SourceDisksFiles] under dist/drivers/{drv}/"
                        )
                    pe, perr = parse_pe_image(bpath)
                    if perr or pe is None or pe["machine"] != IMAGE_FILE_MACHINE_ARM64:
                        errors.append(f"Invalid ARM64 .sys binary dist/drivers/{drv}/{req_bin}: {perr or hex(pe['machine'])}")

    print(f"Verified {verified}/{len(REQUIRED_DRIVERS)} signed catalogs and SHA-1/SHA-256 member sets")

    # 3b. Enforce exact filenames referenced directly by WinShengInit.ps1 & unattend cert install (P1-R4-09, P2-R7-05)
    for req_init_rel in (
        "drivers/M80pKeys/M80pKeys.inf",
        "drivers/FpcFingerprint/WinShengFpc.inf",
        "drivers/FpcFingerprint/winsheng_test.cer",
        "drivers/SM8550Perf/winsheng_test.cer",
    ):
        if find_ci_path(dist, req_init_rel) is None:
            errors.append(f"Missing mandatory WinShengInit/unattend-referenced file: dist/{req_init_rel}")

    # 4. Verify FpcFingerprint companion files (case-insensitive lookup to match Windows NTFS)
    fpc_dir = drivers_dir / "FpcFingerprint"
    if fpc_dir.is_dir():
        fw_elf = find_ci_path(dist / "firmware", "fpcsheng.elf") if (dist / "firmware").is_dir() else None
        drv_elf = find_ci_path(fpc_dir, "fpcsheng.elf")
        if fw_elf is None:
            errors.append("Missing dist/firmware/fpcsheng.elf")
        elif drv_elf is not None and sha256_file(fw_elf) != sha256_file(drv_elf):
            errors.append("SHA-256 mismatch between dist/drivers/FpcFingerprint/fpcsheng.elf and dist/firmware/fpcsheng.elf")
        eng_dll = find_ci_path(fpc_dir, "WinShengFpcEngine.dll")
        if eng_dll is not None:
            pe, perr = parse_pe_image(eng_dll)
            if perr or pe is None or pe["machine"] != IMAGE_FILE_MACHINE_ARM64:
                errors.append(f"Invalid ARM64 PE dist/drivers/FpcFingerprint/WinShengFpcEngine.dll: {perr or hex(pe['machine'])}")
        reload_bat = find_ci_path(fpc_dir, "reload_driver.bat")
        if reload_bat is not None:
            txt = reload_bat.read_text(encoding="utf-8", errors="replace")
            if "install_on_tablet.bat" in txt.lower():
                errors.append("dist/drivers/FpcFingerprint/reload_driver.bat still references obsolete 'install_on_tablet.bat'")
        create_root_ps1 = find_ci_path(fpc_dir, "create_root_dev.ps1")
        if create_root_ps1 is not None:
            _validate_ps1_file(create_root_ps1, "dist/drivers/FpcFingerprint/create_root_dev.ps1", errors)

    # 5. Certificate consistency across all winsheng_test.cer copies (case-insensitive to match Windows NTFS)
    cer_files = [p for p in sorted(dist.rglob("*")) if p.is_file() and p.name.lower() in ("winsheng_test.cer", "winsheng_fpc_test.cer")]
    if not cer_files:
        errors.append("No winsheng_test.cer found under dist/")
    else:
        cer_hashes = {p.relative_to(dist).as_posix(): sha256_file(p) for p in cer_files}
        unique_hashes = set(cer_hashes.values())
        if len(unique_hashes) > 1:
            errors.append(f"Inconsistent winsheng_test.cer hashes across dist/: {sorted(unique_hashes)}")
        elif expected_cert_sha256 and next(iter(unique_hashes)) != expected_cert_sha256.lower():
            errors.append(
                f"winsheng_test.cer SHA-256 {next(iter(unique_hashes))} != canonical {expected_cert_sha256.lower()}"
            )

    if not re.fullmatch("[a-fA-F0-9]{64}", expected_cert_sha256):
        errors.append("Expected a 64-digit certificate SHA-256 pin")
    elif cer_files:
        for binary in project_binaries(dist):
            try:
                verify_signed_pe(binary, cer_files[0], expected_cert_sha256)
            except (ValueError, OSError, subprocess.CalledProcessError) as exc:
                errors.append(f"{binary.relative_to(dist)}: {exc}")
    ui = dist / "tools/surface-mode-winui3"
    for name in ("ShengControlCenter.deps.json", "ShengControlCenter.runtimeconfig.json",
                 "coreclr.dll", "hostfxr.dll", "hostpolicy.dll", "resources.pri"):
        if not (ui / name).is_file() or not (ui / name).stat().st_size:
            errors.append(f"Missing or empty WinUI runtime file {name}")
    present = dist / "tools/PresentMon.exe"
    mirror = dist / "tools/surface-mode-winui3/PresentMon.exe"
    if present.is_file() and mirror.is_file() and sha256_file(present) != sha256_file(mirror):
        errors.append("PresentMon.exe mirror mismatch")

    # 6. Exact bidirectional 100% SHA-256 parity for dist/umd/ (ARM64), dist/umd_x86/ (x86),
    #    and ALL .dll/.json files inside dist/drivers/{Adreno740,QcomIris}/
    all_expected_umd_by_drv: dict[str, set[str]] = {"Adreno740": set(), "QcomIris": set()}
    for loose_name, required_map, expected_machine in (
        ("umd", REQUIRED_UMD_ARM64, IMAGE_FILE_MACHINE_ARM64),
        ("umd_x86", REQUIRED_UMD_X86, IMAGE_FILE_MACHINE_I386),
    ):
        loose_dir = dist / loose_name
        if not loose_dir.is_dir():
            errors.append(f"Missing required directory: dist/{loose_name}/")
            continue
        actual_loose_rel = {p.relative_to(loose_dir).as_posix(): p for p in loose_dir.rglob("*") if p.is_file()}
        expected_names = set(required_map.keys())
        for extra in sorted(set(actual_loose_rel.keys()) - expected_names):
            errors.append(f"Unexpected extra/nested file in dist/{loose_name}/: {extra}")
        for fname, src_drv in sorted(required_map.items()):
            all_expected_umd_by_drv[src_drv].add(fname.lower())
            loose_file = actual_loose_rel.get(fname)
            drv_file = find_ci_path(drivers_dir / src_drv, fname) if (drivers_dir / src_drv).is_dir() else None
            if loose_file is None:
                errors.append(f"Missing required UMD/MFT copy: dist/{loose_name}/{fname}")
                continue
            if fname in OPENCL_ICDS and OPENCL_DRIVER_VERSION not in loose_file.read_bytes():
                errors.append(f"Unexpected OpenCL driver version in dist/{loose_name}/{fname}")
            if loose_file.suffix.lower() == ".dll":
                pe, perr = parse_pe_image(loose_file)
                if perr or pe is None or pe["machine"] != expected_machine:
                    errors.append(
                        f"Invalid PE architecture for dist/{loose_name}/{fname}: "
                        f"expected 0x{expected_machine:04x}, got {perr or hex(pe['machine'])}"
                    )
            if drv_file is None:
                errors.append(f"Missing driver package counterpart: dist/drivers/{src_drv}/{fname}")
                continue
            h_drv = sha256_file(drv_file)
            h_loose = sha256_file(loose_file)
            if h_drv != h_loose:
                errors.append(
                    f"UMD/MFT DRIFT DETECTED: dist/{loose_name}/{fname} ({h_loose[:12]}) "
                    f"!= dist/drivers/{src_drv}/{drv_file.name} ({h_drv[:12]})"
                )
    for src_drv, expected_lower in all_expected_umd_by_drv.items():
        sdir = drivers_dir / src_drv
        if not sdir.is_dir():
            continue
        seen_umd_ci: dict[str, str] = {}
        for p in sorted(sdir.rglob("*")):
            if p.is_file() and p.suffix.lower() in (".dll", ".json"):
                rel_p = p.relative_to(sdir).as_posix()
                low_p = rel_p.lower()
                if low_p in seen_umd_ci:
                    errors.append(f"Case-colliding UMD/ICD file in dist/drivers/{src_drv}/: '{seen_umd_ci[low_p]}' vs '{rel_p}'")
                else:
                    seen_umd_ci[low_p] = rel_p
                if low_p not in expected_lower:
                    errors.append(f"Unmirrored driver UMD/ICD file in dist/drivers/{src_drv}/{rel_p} (not mirrored to dist/umd*)")

    # 7. Verify all 5 prebuilt ARM64-manifested Focus Pen EXEs + matching .cs.sha256 sidecars
    pen_dir = dist / "tools" / "pen"
    if not pen_dir.is_dir():
        errors.append("Missing required directory: dist/tools/pen/")
    else:
        for req_pen in ("arm64-preferred.manifest", "Build-PenTools.ps1", "Pair-FocusPen.ps1"):
            req_pen_path = pen_dir / req_pen
            if not req_pen_path.is_file():
                errors.append(f"Missing Focus Pen helper file: dist/tools/pen/{req_pen}")
            elif req_pen.endswith(".ps1"):
                _validate_ps1_file(req_pen_path, f"dist/tools/pen/{req_pen}", errors)
        for cs_name, exe_name in REQUIRED_PEN_TOOLS:
            cs_path = pen_dir / cs_name
            exe_path = pen_dir / exe_name
            sha_path = pen_dir / f"{cs_name}.sha256"
            if not cs_path.is_file():
                errors.append(f"Missing Focus Pen source: dist/tools/pen/{cs_name}")
                continue
            if not exe_path.is_file():
                errors.append(f"Missing prebuilt Focus Pen binary: dist/tools/pen/{exe_name}")
            else:
                m_err = verify_arm64_preferred_manifest(exe_path)
                if m_err:
                    errors.append(f"Focus Pen binary dist/tools/pen/{exe_name}: {m_err}")
            expected_sidecar = f"{sha256_file(cs_path).upper()}:arm64manifest_v1"
            if not sha_path.is_file():
                errors.append(f"Missing Focus Pen hash sidecar: dist/tools/pen/{cs_name}.sha256")
            else:
                actual_sidecar = sha_path.read_text(encoding="ascii", errors="replace").strip()
                if actual_sidecar != expected_sidecar:
                    errors.append(
                        f"Stale Focus Pen sidecar dist/tools/pen/{cs_name}.sha256: "
                        f"got '{actual_sidecar}', expected '{expected_sidecar}'"
                    )

    # 8. Verify bundled Windows Android Platform-Tools r37.0.4 against exact pinned SHA-256 hashes
    pt_dir = dist / "tools" / "platform-tools"
    if not pt_dir.is_dir():
        errors.append("Missing bundled platform-tools directory: dist/tools/platform-tools/")
    else:
        for fname, expected_sha in PINNED_PLATFORM_TOOLS_SHA256.items():
            fpath = pt_dir / fname
            if not fpath.is_file():
                errors.append(f"Missing bundled platform-tools binary: dist/tools/platform-tools/{fname}")
                continue
            pe, perr = parse_pe_image(fpath)
            if perr or pe is None:
                errors.append(f"Invalid PE binary dist/tools/platform-tools/{fname}: {perr}")
            actual_sha = sha256_file(fpath)
            if actual_sha != expected_sha:
                errors.append(
                    f"Bundled platform-tools SHA-256 mismatch for dist/tools/platform-tools/{fname}: "
                    f"got {actual_sha}, expected pinned r37.0.4 {expected_sha}"
                )

    # 9. Verify native ARM64 PE tools, UEFI artifacts, and firmware
    for rel in REQUIRED_ARM64_PE_TOOLS:
        fpath = dist / rel
        if not fpath.is_file():
            errors.append(f"Missing required ARM64 tool: dist/{rel}")
        else:
            pe, perr = parse_pe_image(fpath)
            if perr or pe is None or pe["machine"] != IMAGE_FILE_MACHINE_ARM64:
                errors.append(
                    f"Invalid ARM64 (0xAA64) PE for dist/{rel}: {perr or hex(pe['machine'])}"
                )
            else:
                if rel.startswith("tools/") and rel.split("/", 1)[1] in NATIVE_TOOLS:
                    if pe["os_version"] != (6, 0) or pe["subsystem_version"] != (6, 0):
                        errors.append(
                            f"Freestanding ARM64 native tool dist/{rel} must use OS/Subsystem 6.0 "
                            f"(got os={pe['os_version']} subsys={pe['subsystem_version']}; "
                            f"10.0 causes STATUS_INVALID_IMAGE_FORMAT 0xC000007B on Windows 11 ARM64)"
                        )
                if rel == "tools/WinShengGptFix.exe":
                    raw_tool = fpath.read_bytes()
                    missing_toks = [
                        t.decode("ascii")
                        for t in (b"--verify-part", b"--verify-vol", b"--verify-single-boot", b"SINGLE_BOOT_OK=", b"VERIFY_VOL_OK=", b"--find-vol", b"--fix-disk", b"--install-filter")
                        if t not in raw_tool
                    ]
                    if missing_toks:
                        errors.append(
                            f"dist/tools/WinShengGptFix.exe is outdated (missing verification tokens: {', '.join(missing_toks)})"
                        )

    verify_uefi_artifacts(dist, errors)

    if not (dist / "firmware").is_dir() or not any((dist / "firmware").rglob("*")):
        errors.append("Missing or empty dist/firmware/ directory")

    # 10. Regenerate (when requested & checks 1-9 passed) AND ALWAYS read back & verify dist/SHA256SUMS.txt
    sums_path = dist / "SHA256SUMS.txt"
    actual_files = sorted(
        p.relative_to(dist).as_posix()
        for p in dist.rglob("*")
        if p.is_file() and p != sums_path
    )
    if write_sums:
        if errors:
            errors.append("Refusing to rewrite dist/SHA256SUMS.txt while structural verification errors exist.")
            return errors
        # Reject any pre-existing case-colliding checksum filename (e.g. sha256sums.txt) on case-sensitive filesystems
        for p in sorted(dist.iterdir()):
            if p.name != "SHA256SUMS.txt" and p.name.lower() == "sha256sums.txt":
                errors.append(f"Case-colliding checksum file exists in dist/: '{p.name}' vs 'SHA256SUMS.txt'")
        if errors:
            return errors
        lines = [f"{sha256_file(dist / rel)}  {rel}\n" for rel in actual_files]
        sums_path.write_bytes("".join(lines).encode("utf-8"))
        print(f"[OK] Regenerated {sums_path} ({len(lines)} entries); verifying read-back...")

    # Re-scan dist/ for case collisions AFTER any --write-sums write so SHA256SUMS.txt is included
    post_seen_ci: dict[str, str] = {}
    for entry in sorted(dist.rglob("*")):
        rel_ci = entry.relative_to(dist).as_posix()
        low_ci = rel_ci.lower()
        if low_ci in post_seen_ci:
            msg = f"Case-colliding paths in dist/: '{post_seen_ci[low_ci]}' vs '{rel_ci}'"
            if msg not in errors:
                errors.append(msg)
        else:
            post_seen_ci[low_ci] = rel_ci

    if not sums_path.is_file():
        errors.append("Missing dist/SHA256SUMS.txt")
        return errors

    recorded: dict[str, str] = {}
    line_re = re.compile(r"^([0-9a-fA-F]{64})\s{2}(.+)$")
    for idx, line in enumerate(sums_path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if not line.strip():
            continue
        m = line_re.match(line)
        if not m:
            errors.append(f"Malformed line {idx} in dist/SHA256SUMS.txt: {line!r}")
            continue
        digest, rel = m.group(1).lower(), m.group(2)
        if rel in recorded:
            errors.append(f"Duplicate entry in dist/SHA256SUMS.txt: {rel}")
        recorded[rel] = digest

    actual_set = set(actual_files)
    recorded_set = set(recorded.keys())
    for missing in sorted(actual_set - recorded_set):
        errors.append(f"File missing from dist/SHA256SUMS.txt: {missing}")
    for extra in sorted(recorded_set - actual_set):
        errors.append(f"Stale entry in dist/SHA256SUMS.txt (file absent): {extra}")
    for rel in sorted(actual_set & recorded_set):
        got = sha256_file(dist / rel)
        if got != recorded[rel]:
            errors.append(f"SHA-256 mismatch for dist/{rel}: recorded={recorded[rel][:12]} actual={got[:12]}")

    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify SharkyWoA-sheng release package integrity")
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1], help="Release root directory containing dist/, scripts/, installer/")
    ap.add_argument("--write-sums", action="store_true", help="Regenerate dist/SHA256SUMS.txt after all structural/parity checks pass, then verify read-back")
    ap.add_argument("--expected-cert-sha256", default=CANONICAL_TEST_CERT_SHA256, help="Expected SHA-256 of canonical winsheng_test.cer")
    args = ap.parse_args()

    errors = verify_package(args.root.resolve(), write_sums=args.write_sums, expected_cert_sha256=args.expected_cert_sha256)
    if errors:
        print(f"[FAIL] Release package verification failed with {len(errors)} error(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"[PASS] Release package verification passed cleanly ({args.root.resolve()}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
