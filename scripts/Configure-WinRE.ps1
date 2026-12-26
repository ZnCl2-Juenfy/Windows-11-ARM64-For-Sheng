# SPDX-License-Identifier: AGPL-3.0-or-later
# Run from native Windows PowerShell, elevated. The boot menu scans EFI\<vendor>
# on every FAT volume AFTER Windows. Never expose the unattended setup PE.
[CmdletBinding()]
param([switch]$ValidateOnly)
$ErrorActionPreference = 'Stop'
$base = 'C:\Recovery\WindowsRE'
$target = "$base\Winre.wim"
$guard = 'WinShengGptGuard'
$guardFile = "C:\WinSheng\drivers\$guard\$guard.sys"
$fix = 'C:\WinSheng\tools\WinShengGptFix.exe'
$touch = 'C:\WinSheng\drivers\NovatekTouch\NovatekTouch'
$loader = "$env:windir\Boot\EFI\bootmgfw.efi"
$diskClass = 'Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}'

function Invoke-Checked([string]$Tool, [string[]]$Arguments) {
    $lines = & $Tool @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Tool $Arguments failed ($LASTEXITCODE): $lines" }
    return ($lines -join "`n")
}
function Get-Digest([string]$File) {
    $stream = [IO.File]::OpenRead($File)
    $hash = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-', '') }
    finally { $hash.Dispose(); $stream.Dispose() }
}
function Assert-RecoveryImage([string]$Mount, [switch]$Install) {
    $sys = "$Mount\Windows\System32"
    if (!(Test-Path "$Mount\sources\recovery\RecEnv.exe") -or
        !(Test-Path "$sys\boot\winload.efi") -or !(Test-Path "$sys\winload.efi") -or
        (Get-Content "$sys\winpeshl.ini" -Raw) -notmatch '(?im)^\s*AppPath\s*=\s*X:\\sources\\recovery\\recenv\.exe\s*$' -or
        (Test-Path "$Mount\WinShengPeInstall.cmd")) { throw 'Unexpected recovery shell' }
    if ($Install) {
        Copy-Item -LiteralPath $guardFile -Destination "$sys\drivers\$guard.sys" -Force
        if (!(Get-WindowsDriver -Path $Mount | Where-Object { $_.OriginalFileName -like '*\NovatekTouch.inf' })) {
            Add-WindowsDriver -Path $Mount -Driver "$touch.inf" -ForceUnsigned | Out-Null
        }
    }
    if ((Get-Digest "$sys\drivers\$guard.sys") -ne (Get-Digest $guardFile)) { throw 'GPT guard mismatch' }
    if (!(Get-WindowsDriver -Path $Mount | Where-Object { $_.OriginalFileName -like '*\NovatekTouch.inf' })) { throw 'Missing touch driver' }
    # Use a scratch copy when inspecting the saved read-only image.
    $system = "$sys\config\SYSTEM"
    if (!$Install) {
        [IO.File]::Copy($system, "$work\verify.hiv")
        $system = "$work\verify.hiv"
        [IO.File]::SetAttributes($system, 'Normal')
    }
    $key = "ShengRE_$PID"
    Invoke-Checked reg.exe @('load', "HKLM\$key", $system) | Out-Null
    try {
        $hklm = [Microsoft.Win32.Registry]::LocalMachine
        $select = $hklm.OpenSubKey("$key\Select")
        try { $sets = @($select.GetValue('Default'), $select.GetValue('Current')) | Sort-Object -Unique }
        finally { $select.Close() }
        foreach ($n in $sets) {
            if ($n -lt 1 -or $n -gt 999) { throw 'Bad recovery control set' }
            $cs = "$key\ControlSet{0:D3}" -f $n
            if ($Install) { Invoke-Checked $fix @('--install-filter', $cs) | Out-Null }
            $class = $hklm.OpenSubKey("$cs\$diskClass")
            $svc = $hklm.OpenSubKey("$cs\Services\$guard")
            try {
                $filters = $class.GetValue('UpperFilters')
                $i = [Array]::IndexOf($filters, $guard)
                if ($i -lt 0 -or $filters[$i+1] -ne 'partmgr' -or $svc.GetValue('Start') -ne 0 -or
                    $svc.GetValue('ImagePath') -ne "System32\drivers\$guard.sys") { throw 'Invalid recovery disk filter' }
            } finally { if ($class) { $class.Close() }; if ($svc) { $svc.Close() } }
        }
    } finally { Invoke-Checked reg.exe @('unload', "HKLM\$key") | Out-Null }
}
function New-RecoveryStore([string]$Store) {
    [IO.File]::Copy("$env:windir\Boot\DVD\EFI\BCD", $Store)
    [IO.File]::SetAttributes($Store, 'Normal')
    $opts = '{7619dcc8-fafe-11d9-b411-000476eba25f}'
    $ram = "ramdisk=[$env:SystemDrive]\Recovery\WindowsRE\Winre.wim,$opts"
    foreach ($setting in @(@('device',$ram), @('osdevice',$ram), @('description','WinRE'),
            @('testsigning','on'), @('winpe','yes'), @('displaymessage','Recovery'), @('locale','zh-CN'))) {
        Invoke-Checked bcdedit.exe (@('/store',$Store,'/set','{default}') + $setting) | Out-Null
    }
    Invoke-Checked bcdedit.exe @('/store',$Store,'/set','{bootmgr}','timeout','0') | Out-Null
    $dump = Invoke-Checked bcdedit.exe @('/store',$Store,'/enum','all')
    if ([regex]::Matches($dump, [regex]::Escape($ram), 'IgnoreCase').Count -ne 2 -or
        $dump -match 'sources\\boot\.wim' -or $dump -notmatch 'ramdisksdipath\s+\\boot\\boot\.sdi' -or
        $dump -notmatch 'ramdisksdidevice\s+boot' -or $dump -notmatch 'testsigning\s+Yes' -or
        $dump -notmatch 'winpe\s+Yes' -or $dump -notmatch 'winload\.efi') { throw "Wrong recovery BCD: $dump" }
}

if ($env:SystemDrive -ne 'C:' -or $env:PROCESSOR_ARCHITECTURE -ne 'ARM64') { throw 'Expected native ARM64 Windows on C:' }
$win = Get-Partition -DriveLetter C
$stage = Get-Partition -DiskNumber $win.DiskNumber -PartitionNumber ($win.PartitionNumber-1)
$vol = $stage | Get-Volume
if (!$win.IsBoot -or $win.PartitionNumber -notin 29,32 -or $stage.IsSystem -or $vol.FileSystemLabel -ne 'WINSTAGE' -or
    $vol.FileSystem -ne 'FAT32' -or !$vol.Path) { throw 'No adjacent sheng WINSTAGE volume' }
$root = $vol.Path
$bcd = $root+'EFI\Microsoft\Boot\BCD'
$menu = $root+'EFI\WinRE'
$entry = $menu+'\bootaa64.efi'
if ([IO.File]::Exists($root+'EFI\Boot\bootaa64.efi') -or [IO.File]::Exists($root+'EFI\Microsoft\Boot\bootmgfw.efi') -or
    ![IO.File]::Exists($root+'EFI\Boot\WinShengPe.efi') -or ![IO.File]::Exists($root+'boot\boot.sdi') -or
    ![IO.File]::Exists($bcd)) { throw 'Refusing to change pending or unknown setup media' }
if ([IO.Directory]::Exists($menu) -and ![IO.File]::Exists($menu+'\ShengRecovery.txt')) { throw 'Unmanaged WinRE menu' }
$enc = Get-BitLockerVolume -MountPoint C:
if ($enc.VolumeStatus -ne 'FullyDecrypted') { throw 'Cannot boot a standalone WIM from an encrypted OS volume' }
$cert = "C:\WinSheng\drivers\$guard\winsheng_test.cer"
if ((Get-Digest $cert) -ne '20e5add347cb79a9c02da875fd1f183ec365316bf69519935f4fc18305deab83') { throw 'Unexpected signing certificate' }
$thumb = ([Security.Cryptography.X509Certificates.X509Certificate2]::new($cert)).Thumbprint
foreach ($file in @($fix, $guardFile, "$touch.sys", "$touch.cat")) {
    $sig = Get-AuthenticodeSignature -LiteralPath $file
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $thumb) { throw "Invalid signature: $file" }
}
if ((Get-AuthenticodeSignature -LiteralPath $loader).Status -ne 'Valid') { throw 'Invalid EFI signature' }
$source = $target
if (![IO.File]::Exists($source)) { $source = "$env:windir\System32\Recovery\Winre.wim" }
$info = Get-WindowsImage -ImagePath $source -Index 1
if ($info.Architecture -ne 12 -or $info.ImageName -notmatch 'Recovery Environment') { throw 'Not an ARM64 Windows recovery image' }
$work = Join-Path $env:windir ('Temp\ShengRE-' + [guid]::NewGuid().ToString('N'))
$mount = (New-Item -Type Directory -Path "$work\mount" -Force).FullName
$wim = "$work\Winre.wim"
$store = "$work\BCD"
$mounted = $false
try {
    New-RecoveryStore $store
    [IO.File]::Copy($source, $wim)
    [IO.File]::SetAttributes($wim, 'Normal')
    Mount-WindowsImage -ImagePath $wim -Index 1 -Path $mount | Out-Null
    $mounted = $true
    Assert-RecoveryImage $mount -Install
    Dismount-WindowsImage -Path $mount -Save -CheckIntegrity | Out-Null
    $mounted = $false
    Mount-WindowsImage -ImagePath $wim -Index 1 -Path $mount -ReadOnly -CheckIntegrity | Out-Null
    $mounted = $true
    Assert-RecoveryImage $mount
    Dismount-WindowsImage -Path $mount -Discard | Out-Null
    $mounted = $false
    Write-Host '[OK] Offline WinRE shell, GPT filter order, touch driver and recovery BCD verified.'
    if ($ValidateOnly) { return }
    $before = Invoke-Checked bcdedit.exe @('/enum','{current}')
    $manager = Invoke-Checked bcdedit.exe @('/enum','{bootmgr}')
    if ($manager -notmatch 'default\s+\{current\}') { throw 'Custom boot default, skipping WinRE provisioning' }
    $previous = Invoke-Checked reagentc.exe @('/info')
    $currentPath = "harddisk$($win.DiskNumber)\partition$($win.PartitionNumber)\Recovery\WindowsRE"
    if ($previous -match 'GLOBALROOT' -and !$previous.ToLowerInvariant().Contains($currentPath.ToLowerInvariant())) {
        throw 'Keeping existing custom WinRE location'
    }
    $backup = 'C:\Recovery\ShengBackup-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
    [IO.Directory]::CreateDirectory($backup) | Out-Null
    Write-Host "[WinRE] Backup: $backup"
    Invoke-Checked bcdedit.exe @('/export', "$backup\System.bcd") | Out-Null
    [IO.File]::Copy($bcd, "$backup\Stage.bcd")
    [IO.File]::Copy($source, "$backup\Winre.wim")
    [IO.File]::Copy("$env:windir\System32\Recovery\ReAgent.xml", "$backup\ReAgent.xml")
    if ([IO.File]::Exists("$base\ReAgent.xml")) { [IO.File]::Copy("$base\ReAgent.xml", "$backup\Recovery.xml") }
    if ([IO.File]::Exists($entry)) { [IO.File]::Copy($entry, "$backup\bootaa64.efi") }
    # Enumerating a BCD hive also rewrites its header. Inspect a disposable copy.
    [IO.File]::Copy($bcd, "$work\inspect.bcd")
    $oldStage = Invoke-Checked bcdedit.exe @('/store', "$work\inspect.bcd", '/enum', '{default}')
    if ($oldStage -notmatch 'winpe\s+Yes' -or $oldStage -notmatch '\\sources\\boot\.wim|\\Recovery\\WindowsRE\\Winre\.wim') {
        throw 'Unrecognized WINSTAGE boot store'
    }
    if ((Get-Digest $source) -ne (Get-Digest "$backup\Winre.wim") -or (Get-Digest $bcd) -ne (Get-Digest "$backup\Stage.bcd")) {
        throw 'Recovery backup mismatch'
    }
    $previous | Out-File "$backup\status.txt" -Encoding utf8
    [IO.Directory]::CreateDirectory($base) | Out-Null
    $expected = Get-Digest $wim
    if ([IO.File]::Exists($target)) {
        [IO.File]::Replace($wim, $target, "$work\original.wim")
    } else { [IO.File]::Move($wim, $target) }
    if ($previous -notmatch 'GLOBALROOT') {
        Invoke-Checked reagentc.exe @('/setreimage','/path',$base) | Write-Host
        Invoke-Checked reagentc.exe @('/enable') | Write-Host
    }
    $status = Invoke-Checked reagentc.exe @('/info')
    if (!$status.ToLowerInvariant().Contains($currentPath.ToLowerInvariant()) -or (Get-Digest $target) -ne $expected) {
        throw "WinRE location or content changed: $status"
    }
    $current = Invoke-Checked bcdedit.exe @('/enum','{current}')
    if ($current -notmatch 'recoverysequence\s+(\{[0-9a-f-]{36}\})') { throw "No WinRE recovery sequence: $current" }
    $id = $Matches[1]
    $re = Invoke-Checked bcdedit.exe @('/enum',$id)
    if ($re -notmatch 'winpe\s+Yes' -or $re -notmatch '\\Recovery\\WindowsRE\\Winre\.wim') { throw "Unexpected recovery loader: $re" }
    Invoke-Checked bcdedit.exe @('/set',$id,'testsigning','on') | Out-Null
    Invoke-Checked bcdedit.exe @('/set','{current}','recoveryenabled','yes') | Out-Null
    if ($before -match 'bootstatuspolicy\s+IgnoreAllFailures') {
        Invoke-Checked bcdedit.exe @('/deletevalue','{current}','bootstatuspolicy') | Out-Null
    }
    $current = Invoke-Checked bcdedit.exe @('/enum','{current}')
    $re = Invoke-Checked bcdedit.exe @('/enum',$id)
    if ($current -notmatch 'recoveryenabled\s+Yes' -or $re -notmatch 'testsigning\s+Yes' -or
        (Invoke-Checked bcdedit.exe @('/enum','{bootmgr}')) -notmatch 'default\s+\{current\}') { throw 'Windows BCD readback failed' }
    Write-Host "[OK] Registered Windows recovery $id. Windows default retained."

    # Publish the discoverable .efi last. Keep the setup PE disabled throughout.
    [IO.Directory]::CreateDirectory($menu) | Out-Null
    [IO.File]::WriteAllText($menu+'\ShengRecovery.txt', 'WinRE v1')
    try {
        [IO.File]::Copy($store, $bcd, $true)
        if ((Get-Digest $store) -ne (Get-Digest $bcd)) { throw 'WINSTAGE BCD readback failed' }
        [IO.File]::Copy($loader, $entry, $true)
        if ((Get-Digest $entry) -ne (Get-Digest $loader)) { throw 'Recovery loader readback failed' }
    } catch {
        if ([IO.File]::Exists($entry)) { [IO.File]::Delete($entry) }
        [IO.File]::Copy("$backup\Stage.bcd", $bcd, $true)
        if ([IO.File]::Exists("$backup\bootaa64.efi")) { [IO.File]::Copy("$backup\bootaa64.efi", $entry) }
        throw
    }
    Write-Host '[OK] Published EFI\WinRE\bootaa64.efi on WINSTAGE. No boot override requested.'
} finally {
    if ($mounted) { Dismount-WindowsImage -Path $mount -Discard | Out-Null }
    if ($work -match '^C:\\Windows\\Temp\\ShengRE-[0-9a-f]{32}$' -and !(Get-ChildItem -LiteralPath $mount -Force)) {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
