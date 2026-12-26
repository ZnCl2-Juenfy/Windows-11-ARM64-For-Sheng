# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for Issue #70 WinPE GptGuard, 6-LUN audit, and ABL N-7 8192B validation."""
import os
import re
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "installer"))

import generate_payload  # noqa: E402
import pe_guard  # noqa: E402
import restore_android  # noqa: E402


class PeGuardTests(unittest.TestCase):
    def test_filter_order_places_guard_before_partmgr(self):
        self.assertEqual(pe_guard.filter_order(["partmgr"]), ["WinShengGptGuard", "partmgr"])
        self.assertEqual(
            pe_guard.filter_order(["other", "partmgr", "WinShengGptGuard", "tail"]),
            ["other", "WinShengGptGuard", "partmgr", "tail"],
        )
        with self.assertRaises(ValueError):
            pe_guard.filter_order(["other"])

    def test_boot_index_reads_wim_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            wim = Path(tmp) / "boot.wim"
            hdr = bytearray(124)
            hdr[:8] = b"MSWIM\0\0\0"
            struct.pack_into("<I", hdr, 44, 2)
            struct.pack_into("<I", hdr, 120, 2)
            wim.write_bytes(hdr)
            self.assertEqual(pe_guard.boot_index(wim), 2)

    def test_generated_pe_script_runs_audit_and_blocks_unsafe_reboot(self):
        cmd = generate_payload.generate_pe_install_cmd("dual", 30, 31, 32, 1)
        self.assertIn("WinShengPeAudit.exe", cmd)
        self.assertIn("call :check_ufs || goto :stop_unsafe", cmd)
        self.assertIn("call :check_ufs final || goto :stop_unsafe", cmd)
        self.assertIn(":stop_unsafe", cmd)
        self.assertIn("WinShengPeDrivers.cmd", cmd)

    def test_recovery_is_never_suppressed_by_pe(self):
        scripts = [(ROOT / 'scripts/WinShengPeInstall.cmd').read_text()]
        for mode, esp in (('dual', 30), ('single', 27)):
            args = mode, esp, esp + 1, esp + 2
            scripts += [generate_payload.generate_pe_install_cmd(*args, 1),
                        generate_payload.generate_pe_update_drivers_cmd(*args)]
        for script in scripts:
            self.assertNotRegex(script.lower(), r'recoveryenabled\s+(no|off)|ignoreallfailures|reagentc.*?/disable')
            self.assertEqual(script.count('winre_pending.flag'), 1)
            self.assertIn('winre_pending.flag', script.split('exit 0', 1)[0])
        setup = (ROOT / 'scripts/Configure-WinRE.ps1').read_text()
        self.assertIn(r'\Recovery\WindowsRE\Winre.wim', setup)
        self.assertNotIn('/boottore', setup.lower())
        self.assertLess(setup.index('if ($ValidateOnly)'), setup.index("@('/export'"))
        self.assertLess(setup.index('WINSTAGE BCD readback'), setup.index('Copy($loader, $entry'))

    def test_all_winpe_labels_and_final_audit(self):
        for mode, esp in (("dual", 30), ("single", 27)):
            args = mode, esp, esp + 1, esp + 2
            for flash in ("auto", "dualboot", "no", "legacy-slot"):
                for cmd in (generate_payload.generate_pe_install_cmd(*args, 1, flash_uefi=flash),
                            generate_payload.generate_pe_update_drivers_cmd(*args, flash_uefi=flash)):
                    with self.subTest(mode=mode, flash=flash, title=cmd.splitlines()[2]):
                        labels = re.findall(r"(?mi)^:([a-z0-9_]+)", cmd)
                        used = re.findall(r"(?i)\b(?:call|goto)\s+:([a-z0-9_]+)", cmd)
                        self.assertEqual(len(labels), len(set(labels)))
                        self.assertEqual(set(used) - set(labels) - {"eof"}, set())
                        success = cmd.split("exit 0", 1)[0]
                        last_fix = success.rindex("--fix-disk")
                        self.assertIn("call :check_ufs final || goto :stop_unsafe", success[last_fix:])
                        self.assertIn("goto :hold_winpe", cmd.split("\r\n:stop_unsafe\r\n", 1)[1])

    def test_reused_payload_does_not_inherit_mode_or_stress(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            argv = ["generate_payload.py", "--mode", "dual", "--skip-iso", "--allow-partial-dist",
                    "--flash-uefi", "no", "--out", str(out), "--action"]
            for action, stress in (("update-drivers", "1"), ("install", "0"), ("update-drivers", "0")):
                # Avoid clearing/recreating the native Windows process environment.
                env = dict(os.environ, WINSHENG_E2E_STRESS_FLAG=stress)
                with patch.object(sys, "argv", argv + [action]), patch.object(os, "environ", env):
                    self.assertEqual(generate_payload.main(), 0)
                self.assertTrue((out / "WinSheng/Configure-WinRE.ps1").is_file())
                self.assertEqual((out / "WinShengPeDrivers.id").exists(), action == "update-drivers")
                self.assertEqual((out / "unattend.xml").exists(), action == "install")
                for parent in (out, out / "WinSheng"):
                    self.assertEqual((parent / "winsheng_e2e_stress.flag").exists(), stress == "1")

    def test_all_generated_pe_scripts_define_referenced_labels(self):
        scripts = {
            "install-dual": generate_payload.generate_pe_install_cmd("dual", 30, 31, 32, 1),
            "install-single": generate_payload.generate_pe_install_cmd("single", 27, 28, 29, 1),
            "update-dual": generate_payload.generate_pe_update_drivers_cmd("dual", 30, 31, 32),
            "update-single": generate_payload.generate_pe_update_drivers_cmd("single", 27, 28, 29),
        }
        for name, txt in scripts.items():
            labels = {m.group(1).lower() for m in re.finditer(r"^\s*:([A-Za-z0-9_]+)\s*$", txt, re.M)}
            refs = {m.group(1).lower() for m in re.finditer(r"\b(?:goto|call)\s+:([A-Za-z0-9_]+)\b", txt, re.I)}
            refs.discard("eof")
            missing = sorted(refs - labels)
            self.assertEqual(missing, [], f"{name} missing batch labels: {missing}")
            self.assertIn(":check_ufs", txt, f"{name} missing :check_ufs")
            self.assertIn(":stop_unsafe", txt, f"{name} missing :stop_unsafe")

    def test_abl_n7_8192_byte_tail_reservation_accepted_strictly(self):
        # Simulate Xiaomi Pad 6S Pro 256GB (stock userdata = 0x3A173BB000, 128 GiB Windows):
        # ABL places backup GPT array at N-7 -> win11 is 0x2000 (8192 B) smaller.
        stock_udata = 0x3A173BB000
        winesp = 300 * 1024 * 1024
        winstage = 9 * 1024 * 1024 * 1024
        win11_n7 = 0x20000F9000
        userdata_shrunk = stock_udata - winesp - winstage - (win11_n7 + 8192)
        super_sz = 0x240000000

        class FakeFb:
            def __init__(self, win11_sz):
                self.vars = {
                    "product": "sheng",
                    "unlocked": "yes",
                    "partition-size:userdata": f"{userdata_shrunk:#x}",
                    "partition-size:winesp": f"{winesp:#x}",
                    "partition-size:winstage": f"{winstage:#x}",
                    "partition-size:win11": f"{win11_sz:#x}",
                }
                for name, sz in restore_android.gen_dual_gpt.OFFICIAL_ANCHOR_SIZES.items():
                    self.vars[f"partition-size:{name}"] = f"{sz:#x}"

            def run(self, args, timeout_s=30):
                if args[-2] == "getvar":
                    key = args[-1]
                    if key == "all":
                        return 0, "", "\n".join(f"(bootloader) {k}: {v}" for k, v in self.vars.items()) + "\nFinished."
                    if key in self.vars:
                        return 0, "", f"{key}: {self.vars[key]}\nFinished."
                    return 1, "", f"getvar:{key} FAILED (remote: 'GetVar Variable Not found')\n"
                return 0, "", ""

        # Exact 8192 B ABL N-7 tail reservation -> ACCEPTED
        restore_android.verify_mode_partitions(
            FakeFb(win11_n7), "SER", "dual", expected_win_gb=128, expected_total_userdata=stock_udata
        )
        # Arbitrary mismatch (e.g. 12288 B) -> STILL REJECTED
        with self.assertRaises(RuntimeError):
            restore_android.verify_mode_partitions(
                FakeFb(win11_n7 - 4096), "SER", "dual", expected_win_gb=128, expected_total_userdata=stock_udata
            )


if __name__ == "__main__":
    unittest.main()
