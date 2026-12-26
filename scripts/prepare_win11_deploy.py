#!/usr/bin/env python3
"""Stage a Windows ARM64 deployment bundle from one local or CI installer."""
from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

if __package__:
    from . import verify_release_package as verify
else:
    import verify_release_package as verify

ROOT = Path(__file__).resolve().parents[1]
REPO = 'ZnCl2-Juenfy/SharkyWoA-sheng'
UEFI = (*verify.REQUIRED_UEFI_IMGS, *verify.REQUIRED_UEFI_FDS, verify.REQUIRED_UEFI_SHIM)


def pull_installer(work: Path) -> Path:
    run = subprocess.check_output([
        'gh', 'run', 'list', '--repo', REPO, '--workflow', 'release-ci.yml', '--branch', 'main',
        '--status', 'success', '--limit', '1', '--json', 'databaseId', '-q', '.[0].databaseId',
    ], text=True).strip()
    if not run.isdecimal():
        raise RuntimeError(f'No successful release packaging run on {REPO} main')
    subprocess.run(['gh', 'run', 'download', run, '--repo', REPO, '--name', 'verified-installer',
                    '--dir', str(work)], check=True)
    archives = list(work.glob('SharkyWoA-sheng-installer-*.zip'))
    if len(archives) != 1:
        raise RuntimeError(f'Expected one installer in run {run}, found {len(archives)}')
    archive = archives[0]
    checksum = archive.with_suffix('.zip.sha256').read_text(encoding='ascii').strip()
    if checksum != f'{verify.sha256_file(archive)}  {archive.name}':
        raise ValueError(f'Installer checksum mismatch in run {run}')
    with zipfile.ZipFile(archive) as package:
        package.extractall(work)
    source = work / 'SharkyWoA-sheng'
    cert = source / 'dist/drivers/QcomAudio/winsheng_test.cer'
    if verify.sha256_file(cert) != verify.CANONICAL_TEST_CERT_SHA256:
        raise ValueError(f'Run {run} does not use the fork release certificate. Check signing options.')
    print(f'[OK] Downloaded {archive.name} from {REPO} run {run}')
    return source


def stage(source: Path, bundle: Path) -> None:
    dist = source / 'dist'
    scripts = source / 'scripts'
    # Keep one matching set of drivers, firmware, user-mode libraries and boot files.
    for driver in verify.REQUIRED_DRIVERS:
        folder = dist / 'drivers' / driver
        if not any(folder.glob('*.inf')) or not any(folder.glob('*.cat')):
            raise FileNotFoundError(f'Missing driver package or catalog in {folder}')
    ws = bundle / 'WinSheng'
    for name in ('drivers', 'firmware', 'umd', 'umd_x86', 'tools', 'compat'):
        shutil.copytree(dist / name, ws / name)
    for name in ('WinShengInit.ps1', 'FixWcn7850PciePm.ps1', 'Configure-GptGuard.ps1', 'Configure-WinRE.ps1'):
        shutil.copy2(scripts / name, ws / name)
    boot = bundle / 'uefi'
    boot.mkdir()
    for name in UEFI:
        shutil.copy2(dist / name, boot / name)
    panther = bundle / 'Windows/Panther'
    panther.mkdir(parents=True)
    shutil.copy2(scripts / 'unattend.xml', panther / 'unattend.xml')


def prepare(root: Path, pull_ci: bool) -> Path:
    dist = root / 'dist'
    dist.mkdir(exist_ok=True)
    bundle = dist / 'deploy_bundle'
    if bundle.is_symlink() or (bundle.exists() and not bundle.is_dir()):
        raise ValueError(f'Invalid deployment directory {bundle}')
    with tempfile.TemporaryDirectory(dir=dist) as tmp:
        work = Path(tmp)
        source = pull_installer(work) if pull_ci else root
        staged = work / 'new'
        stage(source, staged)
        # Preserve the previous output if download, extraction or staging fails.
        old = root / 'out' / ('deploy-backup-' + work.name)
        if bundle.exists():
            old.parent.mkdir(exist_ok=True)
            bundle.rename(old)
        try:
            staged.rename(bundle)
        except OSError:
            if old.exists():
                old.rename(bundle)
            raise
        if old.exists():
            print(f'[INFO] Previous deployment bundle retained at {old}')
    return bundle


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--iso', type=Path, default=Path.home() / 'Downloads/Windows11_Client_arm64_en-us_26300_9457.iso')
    ap.add_argument('--pull-ci', action='store_true', help='Use the latest successful main release packaging run from ' + REPO)
    args = ap.parse_args()
    if not args.pull_ci and not args.iso.is_file():
        raise FileNotFoundError(f'Windows 11 ARM64 ISO not found: {args.iso}')
    print(f'[OK] Deployment bundle staged at {prepare(ROOT, args.pull_ci)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
