"""Offline checks for release downloads and Windows deployment staging."""
import io
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from scripts import gh_dl_mt as download
from scripts import prepare_win11_deploy as deploy


class Workspace(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)


class RangeTests(Workspace):
    data = bytes(range(251)) * 9000
    mode = 'ok'

    def serve(self, request, timeout):
        total = len(self.data)
        headers = {'Accept-Ranges': 'bytes', 'Content-Length': str(total)}
        status, data = 200, self.data
        if isinstance(request, str):
            if self.mode == 'short':
                data = data[:-1]
        elif request.get_method() == 'HEAD':
            data = b''
        elif self.mode not in ('ignored', 'short'):
            start, end = map(int, request.get_header('Range')[6:].split('-'))
            data = self.data[start:end + 1]
            if start:
                if self.mode == 'truncated':
                    data = data[:-1]
                if self.mode == 'long':
                    data += b'x'
                if self.mode == 'wrong':
                    start -= 1
            headers = {'Content-Range': f'bytes {start}-{end}/{total}'}
            status = 206
        resp = io.BytesIO(data)
        resp.headers = headers
        resp.status = status
        return resp

    def test_complete_and_ignored_ranges(self):
        path = self.root / 'artifact.zip'
        for self.mode in ('ok', 'ignored'):
            with self.subTest(mode=self.mode), patch.object(download.urllib.request, 'urlopen', self.serve):
                download.download_range_mt('https://example.invalid', path, 3)
                self.assertEqual(path.read_bytes(), self.data)

    def test_incomplete_download_preserves_previous_file(self):
        path = self.root / 'artifact.zip'
        path.write_bytes(b'previous')
        for self.mode in ('short', 'truncated', 'long', 'wrong'):
            with self.subTest(mode=self.mode), patch.object(download.urllib.request, 'urlopen', self.serve):
                with self.assertRaises(OSError):
                    download.download_range_mt('https://example.invalid', path, 3)
                self.assertEqual(path.read_bytes(), b'previous')
                self.assertEqual(list(self.root.iterdir()), [path])


class DeploymentTests(Workspace):
    def test_pull_ci_does_not_require_local_iso(self):
        args = ['prepare_win11_deploy.py', '--iso', str(self.root / 'missing.iso')]
        with patch.object(deploy, 'prepare') as prepare:
            with patch.object(deploy.sys, 'argv', args), self.assertRaises(FileNotFoundError):
                deploy.main()
            prepare.assert_not_called()
            with patch.object(deploy.sys, 'argv', args + ['--pull-ci']):
                self.assertEqual(deploy.main(), 0)
            prepare.assert_called_once_with(deploy.ROOT, True)

    def fixture(self):
        dist = self.root / 'dist'
        for driver in deploy.verify.REQUIRED_DRIVERS:
            d = dist / 'drivers' / driver
            d.mkdir(parents=True)
            for ext in ('inf', 'cat'):
                (d / (driver + '.' + ext)).write_bytes(b'fixture')
        for name in ('firmware', 'umd', 'umd_x86', 'tools', 'compat'):
            (dist / name).mkdir()
            (dist / name / 'sample').write_bytes(b'payload')
        for name in deploy.UEFI:
            (dist / name).write_bytes(b'boot image')
        scripts = self.root / 'scripts'
        scripts.mkdir()
        for name in ('WinShengInit.ps1', 'Configure-GptGuard.ps1', 'Configure-WinRE.ps1', 'FixWcn7850PciePm.ps1', 'unattend.xml'):
            (scripts / name).write_text('fixture')

    def test_bundle_refresh_and_failure(self):
        self.fixture()
        bundle = deploy.prepare(self.root, False)
        for path in ('WinSheng/Configure-GptGuard.ps1', 'WinSheng/Configure-WinRE.ps1', 'WinSheng/umd_x86/sample', 'WinSheng/umd/sample',
                     'WinSheng/firmware/sample', 'uefi/UEFI-sheng-16gb.img', 'Windows/Panther/unattend.xml'):
            self.assertTrue((bundle / path).is_file())
        (bundle / 'old').touch()
        deploy.prepare(self.root, False)
        self.assertFalse((bundle / 'old').exists())
        self.assertEqual(len(list((self.root / 'out').glob('*/old'))), 1)
        (self.root / 'dist/UEFI-sheng.img').unlink()
        with self.assertRaises(FileNotFoundError):
            deploy.prepare(self.root, False)
        self.assertTrue((bundle / 'uefi/UEFI-sheng.img').is_file())

    @patch.object(subprocess, 'run')
    @patch.object(subprocess, 'check_output')
    def test_exact_workflow_and_artifact(self, lookup, pull):
        lookup.return_value = '12345\n'
        archive = self.root / 'SharkyWoA-sheng-installer-test.zip'
        with zipfile.ZipFile(archive, 'w') as z:
            z.writestr('SharkyWoA-sheng/dist/drivers/QcomAudio/winsheng_test.cer', b'cert')
        sidecar = archive.with_suffix('.zip.sha256')
        sidecar.write_text('bad digest')
        with self.assertRaisesRegex(ValueError, 'checksum'):
            deploy.pull_installer(self.root)
        self.assertIn('release-ci.yml', lookup.call_args.args[0])
        self.assertIn('main', lookup.call_args.args[0])
        self.assertIn('verified-installer', pull.call_args.args[0])
        self.assertTrue(pull.call_args.kwargs['check'])
        sidecar.write_text(f'{deploy.verify.sha256_file(archive)}  {archive.name}\n')
        with self.assertRaisesRegex(ValueError, 'certificate'):
            deploy.pull_installer(self.root)

    @patch.object(subprocess, 'check_output', return_value='')
    def test_no_successful_run(self, lookup):
        with self.assertRaisesRegex(RuntimeError, 'No successful'):
            deploy.pull_installer(self.root)
