# WinShengInit.ps1 - Unattended First-Logon Driver & Telemetry Finalizer
# Xiaomi Pad 6S Pro 12.4 (sheng, Qualcomm SM8550, Windows 11 26H2 ARM64)
param(
    [switch]$NoReboot,
    [switch]$RunAsSystemInternal,
    [switch]$IfPending,
    [switch]$CallerHoldsUpdateMutex,
    [string]$RunId = ''
)
$ErrorActionPreference = 'Continue'
$LogDir = 'C:\WinSheng\logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$PendingFlag = "$LogDir\init_pending.flag"
$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$InitLog = "$LogDir\init_$ts.log"
$CkptLog = "$LogDir\init_ckpt.log"
$ResultJson = "$LogDir\init_last_result.json"
$SystemWorkerLockPath = "$LogDir\system_worker.lock"
if ([string]::IsNullOrWhiteSpace($RunId)) {
    $RunId = [Guid]::NewGuid().ToString('N')
}
$RunResultFile = "$LogDir\init_run_$RunId.json"
$CancelRunFile = "$LogDir\init_cancel_$RunId.flag"

# Serialize concurrent boot-service vs RunOnce vs updater invocations with coordinated global mutexes
# AND an OS-held exclusive lock file on the SYSTEM worker process (fail-closed even if a parent times out).
$script:InitMutex = $null
$script:InitMutexOwned = $false
$script:UpdateMutexRef = $null
$script:UpdateMutexOwned = $false
$script:SystemWorkerLockStream = $null
function Test-SystemWorkerLockFree {
    try {
        $probe = New-Object System.IO.FileStream($SystemWorkerLockPath, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        $probe.Dispose()
        return $true
    } catch {
        return $false
    }
}
function Release-InitSyncLocks {
    if ($script:SystemWorkerLockStream) {
        try { $script:SystemWorkerLockStream.Dispose() } catch {}
        $script:SystemWorkerLockStream = $null
    }
    if ($script:InitMutexOwned -and $script:InitMutex) {
        try { $script:InitMutex.ReleaseMutex() } catch {}
        $script:InitMutexOwned = $false
    }
    if ($script:InitMutex) {
        try { $script:InitMutex.Dispose() } catch {}
        $script:InitMutex = $null
    }
    if ($script:UpdateMutexOwned -and $script:UpdateMutexRef) {
        try { $script:UpdateMutexRef.ReleaseMutex() } catch {}
        $script:UpdateMutexOwned = $false
    }
    if ($script:UpdateMutexRef) {
        try { $script:UpdateMutexRef.Dispose() } catch {}
        $script:UpdateMutexRef = $null
    }
}
function Initialize-WinShengNativeCancel {
    if ('WinShengNativeCancel' -as [type]) { return $true }
    $src = @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class WinShengNativeCancel {
    private static readonly IntPtr HKEY_LOCAL_MACHINE = new IntPtr(unchecked((int)0x80000002));
    private const uint KEY_QUERY_VALUE = 0x0001;
    private const uint KEY_SET_VALUE   = 0x0002;
    private const uint KEY_WOW64_64KEY = 0x0100;
    private const uint REG_SZ          = 1;
    private const int ERROR_SUCCESS        = 0;
    private const int ERROR_FILE_NOT_FOUND = 2;
    private const int ERROR_PATH_NOT_FOUND = 3;
    private const int ERROR_MORE_DATA      = 234;
    private const uint INVALID_FILE_ATTRIBUTES = 0xFFFFFFFFu;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFileAttributesW(string lpFileName);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegOpenKeyExW(
        IntPtr hKey, string lpSubKey, uint ulOptions, uint samDesired, out IntPtr phkResult);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegCreateKeyExW(
        IntPtr hKey, string lpSubKey, uint Reserved, string lpClass, uint dwOptions,
        uint samDesired, IntPtr lpSecurityAttributes, out IntPtr phkResult, out uint lpdwDisposition);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegQueryValueExW(
        IntPtr hKey, string lpValueName, IntPtr lpReserved, out uint lpType,
        byte[] lpData, ref uint lpcbData);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegSetValueExW(
        IntPtr hKey, string lpValueName, uint Reserved, uint dwType,
        byte[] lpData, uint cbData);

    [DllImport("advapi32.dll")]
    private static extern int RegFlushKey(IntPtr hKey);

    [DllImport("advapi32.dll")]
    private static extern int RegCloseKey(IntPtr hKey);

    // Returns: 0 = confirmed absent, 1 = confirmed present, 2 = indeterminate error (fail closed)
    public static int CheckCancelFile(string path, out int win32Err) {
        win32Err = 0;
        uint attrs = GetFileAttributesW(path);
        if (attrs != INVALID_FILE_ATTRIBUTES) {
            return 1;
        }
        int err = Marshal.GetLastWin32Error();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            return 0;
        }
        win32Err = err;
        return 2;
    }

    // Returns: 0 = confirmed absent, 1 = confirmed present, 2 = indeterminate error (fail closed)
    public static int CheckCancelReg(string subKey, string valueName, out int win32Err) {
        win32Err = 0;
        IntPtr hKey = IntPtr.Zero;
        int rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKey, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, out hKey);
        if (rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND) {
            return 0;
        }
        if (rc != ERROR_SUCCESS) {
            win32Err = rc;
            return 2;
        }
        int closeRc;
        try {
            uint vType;
            uint cb = 0;
            rc = RegQueryValueExW(hKey, valueName, IntPtr.Zero, out vType, null, ref cb);
        } finally {
            closeRc = RegCloseKey(hKey);
        }
        if (closeRc != ERROR_SUCCESS) {
            win32Err = closeRc;
            return 2;
        }
        if (rc == ERROR_FILE_NOT_FOUND) return 0;
        if (rc == ERROR_SUCCESS || rc == ERROR_MORE_DATA) return 1;
        win32Err = rc;
        return 2;
    }

    // Atomic RegCreateKeyExW + RegSetValueExW + checked RegFlushKey + exact readback verification
    public static bool WriteCancelReg(string subKey, string valueName, string reason, out int win32Err) {
        win32Err = 0;
        IntPtr hKey = IntPtr.Zero;
        uint disp = 0;
        int rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE, subKey, 0, null, 0,
            KEY_SET_VALUE | KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            IntPtr.Zero, out hKey, out disp);
        if (rc != ERROR_SUCCESS) {
            win32Err = rc;
            return false;
        }
        int closeRc;
        try {
            rc = WriteAndVerify(hKey, valueName, reason);
        } finally {
            closeRc = RegCloseKey(hKey);
        }
        win32Err = closeRc != ERROR_SUCCESS ? closeRc : rc;
        return win32Err == ERROR_SUCCESS;
    }

    private static int WriteAndVerify(IntPtr hKey, string valueName, string reason) {
        if (reason == null || reason.IndexOf('\0') >= 0) return -1;
        byte[] payload = Encoding.Unicode.GetBytes(reason + "\0");
        int rc = RegSetValueExW(hKey, valueName, 0, REG_SZ, payload, (uint)payload.Length);
        if (rc != ERROR_SUCCESS) return rc;
        rc = RegFlushKey(hKey);
        if (rc != ERROR_SUCCESS) return rc;

        uint vType;
        uint cb = 0;
        rc = RegQueryValueExW(hKey, valueName, IntPtr.Zero, out vType, null, ref cb);
        if (rc != ERROR_SUCCESS) return rc;
        if (vType != REG_SZ || cb != (uint)payload.Length) return -1;
        byte[] readBuf = new byte[cb];
        rc = RegQueryValueExW(hKey, valueName, IntPtr.Zero, out vType, readBuf, ref cb);
        if (rc != ERROR_SUCCESS) return rc;
        if (vType != REG_SZ || cb != (uint)payload.Length) return -2;
        for (int i = 0; i < payload.Length; i++) {
            if (readBuf[i] != payload[i]) return -3;
        }
        return ERROR_SUCCESS;
    }
}
'@
    Add-Type -TypeDefinition $src -Language CSharp -ErrorAction Stop
    return $true
}

function Write-Ckpt([string]$Msg) {
    try {
        $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff') $Msg`r`n"
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($line)
        $fs = New-Object System.IO.FileStream($CkptLog, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite, 4096, [System.IO.FileOptions]::WriteThrough)
        $fs.Write($bytes, 0, $bytes.Length)
        $fs.Flush($true)
        $fs.Dispose()
    } catch {}
}

function Test-PendingFlagStrict {
    [void](Initialize-WinShengNativeCancel)
    $fileErr = 0
    $status = [WinShengNativeCancel]::CheckCancelFile($PendingFlag, [ref]$fileErr)
    if ($status -eq 0) { return $false }
    if ($status -eq 1) { return $true }
    throw "Could not determine pending flag state (win32Err=$fileErr)"
}

function Remove-PendingFlagStrict {
    if (Test-PendingFlagStrict) {
        Remove-Item -LiteralPath $PendingFlag -Force -ErrorAction Stop
        if (Test-PendingFlagStrict) { throw "Pending flag still exists after removal" }
    }
}

function Test-RunCanceled([string]$TargetRunId, [string]$CancelPath) {
    try {
        [void](Initialize-WinShengNativeCancel)
        $fileErr = 0
        $fileSt = [WinShengNativeCancel]::CheckCancelFile($CancelPath, [ref]$fileErr)
        if ($fileSt -eq 1) { return $true }
        if ($fileSt -ne 0) {
            Write-Ckpt "CANCEL_FILE_READ_ERR runId=$TargetRunId win32Err=$fileErr"
            return $true
        }
        $regErr = 0
        $regSt = [WinShengNativeCancel]::CheckCancelReg('SOFTWARE\WinSheng\CanceledRuns', $TargetRunId, [ref]$regErr)
        if ($regSt -eq 1) { return $true }
        if ($regSt -ne 0) {
            Write-Ckpt "CANCEL_REG_READ_ERR runId=$TargetRunId win32Err=$regErr"
            return $true
        }
        return $false
    } catch {
        # Fail closed on ANY native/helper/access error so canceled workers never proceed
        Write-Ckpt "CANCEL_CHECK_ERR runId=$TargetRunId err=$($_.Exception.Message)"
        return $true
    }
}

function Write-CancelMarkerStrict([string]$TargetRunId, [string]$CancelPath, [string]$Reason) {
    $fileOk = $false
    $regOk = $false
    try {
        $payloadText = "$Reason`r`n"
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($payloadText)
        $fs = New-Object System.IO.FileStream($CancelPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read, 4096, [System.IO.FileOptions]::WriteThrough)
        try {
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Flush($true)
        } finally {
            $fs.Dispose()
        }
        $rbText = [System.IO.File]::ReadAllText($CancelPath, [System.Text.Encoding]::ASCII)
        if ($rbText -ceq $payloadText) { $fileOk = $true }
    } catch {
        Write-Ckpt "CANCEL_FILE_WRITE_ERR runId=$TargetRunId err=$($_.Exception.Message)"
    }
    try {
        [void](Initialize-WinShengNativeCancel)
        $regErr = 0
        if ([WinShengNativeCancel]::WriteCancelReg('SOFTWARE\WinSheng\CanceledRuns', $TargetRunId, $Reason, [ref]$regErr)) {
            $regOk = $true
        } else {
            Write-Ckpt "CANCEL_REG_WRITE_ERR runId=$TargetRunId win32Err=$regErr"
        }
    } catch {
        Write-Ckpt "CANCEL_REG_WRITE_ERR runId=$TargetRunId err=$($_.Exception.Message)"
    }
    return ($fileOk -or $regOk)
}

if ($IfPending) {
    try {
        if (-not (Test-PendingFlagStrict)) { exit 0 }
    } catch {
        Write-Ckpt "PENDING_CHECK_ERR runId=$RunId err=$($_.Exception.Message)"
        exit 1
    }
}

if ($RunAsSystemInternal) {
    try {
        $script:SystemWorkerLockStream = New-Object System.IO.FileStream($SystemWorkerLockPath, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    } catch {
        Write-Error "[ERROR] Failed to acquire exclusive SYSTEM worker lock '$SystemWorkerLockPath' (fail-closed): $($_.Exception.Message)"
        exit 1618
    }
    # Fail closed immediately if parent already timed out / canceled this RunId (file OR registry) before we started
    if (Test-RunCanceled $RunId $CancelRunFile) {
        Release-InitSyncLocks
        exit 1460
    }
} else {
    try {
        if (-not $CallerHoldsUpdateMutex) {
            $createdUpd = $false
            $script:UpdateMutexRef = New-Object System.Threading.Mutex($true, 'Global\WinShengUpdateMutex', [ref]$createdUpd)
            $script:UpdateMutexOwned = $createdUpd
            if (-not $createdUpd) {
                try {
                    if (-not $script:UpdateMutexRef.WaitOne(0)) {
                        Release-InitSyncLocks
                        if ($IfPending) { exit 0 }
                        Write-Warning "[WARN] Update-OnTablet.ps1 is currently running."
                        exit 1618
                    }
                    $script:UpdateMutexOwned = $true
                } catch [System.Threading.AbandonedMutexException] {
                    $script:UpdateMutexOwned = $true
                }
            }
        }
        $createdNew = $false
        $script:InitMutex = New-Object System.Threading.Mutex($true, 'Global\WinShengInitMutex', [ref]$createdNew)
        $script:InitMutexOwned = $createdNew
        if (-not $createdNew) {
            try {
                if (-not $script:InitMutex.WaitOne(0)) {
                    Release-InitSyncLocks
                    if ($IfPending) { exit 0 }
                    Write-Warning "[WARN] Another WinShengInit.ps1 or Update-OnTablet.ps1 instance is already running."
                    exit 1618
                }
                $script:InitMutexOwned = $true
            } catch [System.Threading.AbandonedMutexException] {
                $script:InitMutexOwned = $true
            }
        }
        # Fail closed if a previously timed-out SYSTEM worker is still alive holding system_worker.lock
        if (-not (Test-SystemWorkerLockFree)) {
            Release-InitSyncLocks
            if ($IfPending) { exit 0 }
            Write-Warning "[WARN] A previous SYSTEM WinShengInit worker is still running (system_worker.lock held); refusing concurrent execution."
            exit 1618
        }
    } catch {
        Release-InitSyncLocks
        Write-Error "[ERROR] Failed to acquire WinSheng synchronization mutexes (fail-closed): $($_.Exception.Message)"
        exit 1618
    }
    if ($IfPending) {
        try {
            if (-not (Test-PendingFlagStrict)) {
                Release-InitSyncLocks
                exit 0
            }
        } catch {
            Write-Ckpt "PENDING_CHECK_ERR runId=$RunId err=$($_.Exception.Message)"
            Release-InitSyncLocks
            exit 1
        }
    }
}

$curIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$curSid      = $curIdentity.User.Value
$isSystem    = ($curSid -eq 'S-1-5-18')
$isAdmin     = ([Security.Principal.WindowsPrincipal]$curIdentity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# Initialize script-scoped error/status counters BEFORE SYSTEM delegation so pre-fallback errors are never lost.
$script:PendingFileReboot = $false
$script:FileUpdateErrors  = 0
$script:CriticalErrors    = 0
$script:ActiveSanPolicy   = $null
$script:UfsPinnedSummary  = ''

function Convert-TaskResultToExitCode($RawResult) {
    if ($null -eq $RawResult) { return 1 }
    try {
        $u = [uint64]$RawResult
        if ($u -eq 0) { return 0 }
        if ($u -le [uint64][int]::MaxValue) { return [int]$u }
        return 1
    } catch {
        return 1
    }
}

function Get-SystemChildProcesses([string]$TargetRunId) {
    try {
        $procs = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction Stop |
            Where-Object { $_.CommandLine -and $_.CommandLine -like '*-RunAsSystemInternal*' -and $_.CommandLine -like "*$TargetRunId*" })
        return @{ Ok = $true; Procs = $procs; Error = $null }
    } catch {
        return @{ Ok = $false; Procs = @(); Error = $_.Exception.Message }
    }
}

function Get-SystemTaskState([string]$TaskName) {
    try {
        $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        try {
            $info = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction Stop
            return @{ Ok = $true; Exists = $true; InfoOk = $true; State = [string]$task.State; Task = $task; Info = $info; Error = $null }
        } catch {
            return @{ Ok = $false; Exists = $true; InfoOk = $false; State = [string]$task.State; Task = $task; Info = $null; Error = "TaskInfo query failed: $($_.Exception.Message)" }
        }
    } catch {
        $msg = $_.Exception.Message
        $fqid = $_.FullyQualifiedErrorId
        $isNotFound = $false
        if ($fqid -and $fqid -like '*CmdletizationQuery_NotFound_TaskName*') {
            $isNotFound = $true
        }
        try {
            if ($_.Exception -is [Microsoft.Management.Infrastructure.CimException] -and
                $_.Exception.NativeErrorCode -eq [Microsoft.Management.Infrastructure.NativeErrorCode]::NotFound -and
                ($fqid -like '*MSFT_ScheduledTask*' -or $fqid -like '*Get-ScheduledTask*')) {
                $isNotFound = $true
            }
        } catch {}
        if ($isNotFound) {
            return @{ Ok = $true; Exists = $false; InfoOk = $true; State = 'Absent'; Task = $null; Info = $null; Error = $null }
        }
        return @{ Ok = $false; Exists = $true; InfoOk = $false; State = 'Unknown'; Task = $null; Info = $null; Error = $msg }
    }
}

function Unregister-SystemTaskStrict {
    param(
        [string]$TaskName,
        [switch]$RequirePresent,
        [Nullable[datetime]]$RejectRunSince = $null
    )
    $st = Get-SystemTaskState $TaskName
    if (-not $st.Ok -and -not $st.Exists) {
        return @{ Ok = $false; Error = "Task lookup failed: $($st.Error)" }
    }
    if ($st.Ok -and -not $st.Exists) {
        if ($RequirePresent) {
            return @{ Ok = $false; Error = "Task '$TaskName' unexpectedly vanished before unregister" }
        }
        return @{ Ok = $true; Error = $null }
    }
    if ($null -ne $RejectRunSince) {
        if ((-not $st.Ok) -or
            ($st.State -eq 'Running') -or
            ($st.State -eq 'Queued') -or
            ($st.InfoOk -and $st.Info -and $st.Info.LastRunTime -ge $RejectRunSince)) {
            return @{ Ok = $false; Error = "Task '$TaskName' showed activity or unverifiable state before unregister (state=$($st.State))" }
        }
    }
    try {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
    } catch {
        return @{ Ok = $false; Error = $_.Exception.Message }
    }
    $post = Get-SystemTaskState $TaskName
    if (-not $post.Ok -or $post.Exists) {
        return @{ Ok = $false; Error = "Task '$TaskName' still present or unverifiable after unregister ($($post.Error))" }
    }
    return @{ Ok = $true; Error = $null }
}

function Test-StrictJsonInt {
    param($Obj, [string]$PropName, [ref]$OutVal)
    if ($null -eq $Obj -or -not ($Obj -is [psobject])) { return $false }
    $prop = $Obj.PSObject.Properties[$PropName]
    if ($null -eq $prop) { return $false }
    $v = $prop.Value
    if ($null -eq $v -or $v -is [bool]) { return $false }
    if ($v -is [int] -or $v -is [long] -or $v -is [int16] -or $v -is [byte]) {
        $lv = [long]$v
        if ($lv -lt [int]::MinValue -or $lv -gt [int]::MaxValue) { return $false }
        $OutVal.Value = [int]$lv
        return $true
    }
    return $false
}

function Mirror-InitLogsToWinstage {
    foreach ($drv in @('D','E','F','G','H','I','J','K','L','M','N','O','P','Q','R','S','T','U','V','W','Y','Z')) {
        if ((Test-Path "${drv}:\winsheng_pe_install.log") -or
            (Test-Path "${drv}:\winsheng_pe_update_drivers.log") -or
            (Test-Path "${drv}:\WinShengPeDrivers.id") -or
            (Test-Path "${drv}:\WinShengDiag")) {
            try {
                $outDiag = Join-Path "${drv}:" 'WinShengDiag'
                New-Item -ItemType Directory -Force -Path $outDiag -ErrorAction Stop | Out-Null
                $files = Get-ChildItem -LiteralPath $LogDir -File -ErrorAction Stop |
                    Where-Object { $_.Name -ne 'system_worker.lock' }
                foreach ($f in $files) {
                    Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $outDiag $f.Name) -Force -ErrorAction Stop
                }
                return "${drv}:"
            } catch {
                Write-Ckpt "MIRROR_WINSTAGE_ERR drv=${drv}: err=$($_.Exception.Message)"
                continue
            }
        }
    }
    return $null
}

function Confirm-SystemTaskDisarmedForInlineFallback {
    param(
        [string]$TaskName,
        [string]$TargetRunId,
        [datetime]$LaunchTime,
        [string]$RunResultPath,
        [bool]$StartAttempted
    )
    $ts0 = Get-SystemTaskState $TaskName
    if (-not $ts0.Ok) {
        return @{ Safe = $false; Reason = "initial_task_query_failed: $($ts0.Error)" }
    }
    if ($StartAttempted -and -not $ts0.Exists) {
        return @{ Safe = $false; Reason = "task_absent_after_start_attempt" }
    }
    if (($ts0.State -eq 'Running') -or
        ($ts0.State -eq 'Queued') -or
        ($ts0.InfoOk -and $ts0.Info -and $ts0.Info.LastRunTime -ge $LaunchTime)) {
        return @{ Safe = $false; Reason = "initial_snapshot_activity (state=$($ts0.State))" }
    }
    if ($ts0.Exists) {
        try {
            Disable-ScheduledTask -TaskName $TaskName -ErrorAction Stop | Out-Null
        } catch {
            return @{ Safe = $false; Reason = "task_disable_failed: $($_.Exception.Message)" }
        }
    }
    $tsPre = Get-SystemTaskState $TaskName
    $psPre = Get-SystemChildProcesses $TargetRunId
    $lockHeldPre = -not (Test-SystemWorkerLockFree)
    if ((-not $tsPre.Ok) -or
        ($StartAttempted -and -not $tsPre.Exists) -or
        ($tsPre.State -eq 'Running') -or
        ($tsPre.State -eq 'Queued') -or
        ($tsPre.InfoOk -and $tsPre.Info -and $tsPre.Info.LastRunTime -ge $LaunchTime) -or
        (-not $psPre.Ok) -or
        ($psPre.Procs.Count -gt 0) -or
        $lockHeldPre -or
        (Test-Path -LiteralPath $RunResultPath)) {
        return @{ Safe = $false; Reason = "late_activity_detected (state=$($tsPre.State) lockHeld=$lockHeldPre procs=$($psPre.Procs.Count))" }
    }
    $disarm = Unregister-SystemTaskStrict -TaskName $TaskName -RequirePresent:$StartAttempted -RejectRunSince $LaunchTime
    if (-not $disarm.Ok) {
        return @{ Safe = $false; Reason = "disarm_failed: $($disarm.Error)" }
    }
    $psPost = Get-SystemChildProcesses $TargetRunId
    if ((-not (Test-SystemWorkerLockFree)) -or (Test-Path -LiteralPath $RunResultPath) -or (-not $psPost.Ok) -or ($psPost.Procs.Count -gt 0)) {
        return @{ Safe = $false; Reason = "postdisarm_activity_detected" }
    }
    return @{ Safe = $true; Reason = $null }
}

function Write-FailureResultStrict([string]$Path, [string]$TargetRunId, [int]$Rc, [int]$FileErrs, [int]$CritErrs, [bool]$PendReboot, $SanPol, [string]$UfsSum) {
    try {
        $payload = [ordered]@{
            RunId          = $TargetRunId
            Timestamp      = (Get-Date -Format 's')
            ExitCode       = $Rc
            FileErrors     = $FileErrs
            CriticalErrors = $CritErrs
            PendingReboot  = $PendReboot
            SanPolicy      = $SanPol
            UfsPinned      = $UfsSum
        } | ConvertTo-Json -Depth 3
        Set-Content -LiteralPath $Path -Value $payload -Encoding UTF8 -ErrorAction Stop
        return $true
    } catch {
        Write-Ckpt "RESULT_JSON_WRITE_ERR runId=$TargetRunId err=$($_.Exception.Message)"
        Write-Warning "[WARN] Failed writing failure ResultJson '$Path': $($_.Exception.Message)"
        if (Test-Path -LiteralPath $Path) {
            try {
                Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
            } catch {
                Write-Ckpt "RESULT_JSON_DELETE_ERR runId=$TargetRunId err=$($_.Exception.Message)"
                Write-Warning "[WARN] Failed removing stale ResultJson '$Path': $($_.Exception.Message)"
            }
        }
        return $false
    }
}

# FirstLogonCommands (fresh install) runs under the new local user account, not LocalSystem.
# Re-launch once as NT AUTHORITY\SYSTEM (always with -NoReboot so the parent strictly confirms
# child exit AND task disarm before releasing sync locks or rebooting). Propagates the SYSTEM
# child exit code and falls back inline ONLY if Task Scheduler could not launch the child at all.
if (-not $isSystem -and -not $RunAsSystemInternal -and $isAdmin) {
    $taskName = 'WinShengInitSystem'
    $launchTime = (Get-Date).AddSeconds(-2)
    $delegatedStarted = $false
    $delegatedDone = $false
    $startAttempted = $false
    $delegatedRc = 1
    $taskLastRc = $null
    try {
        $scriptPath = $MyInvocation.MyCommand.Path
        if (-not $scriptPath) { $scriptPath = 'C:\WinSheng\WinShengInit.ps1' }
        # Always pass -NoReboot to the SYSTEM child so parent owns task disarm & reboot gating.
        $argList = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$scriptPath`" -RunAsSystemInternal -NoReboot -RunId `"$RunId`""
        if ($CallerHoldsUpdateMutex) { $argList += ' -CallerHoldsUpdateMutex' }
        $action    = New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Argument $argList
        $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 15)
        $preClean = Unregister-SystemTaskStrict $taskName
        if (-not $preClean.Ok) { throw "Pre-clean of '$taskName' failed: $($preClean.Error)" }
        Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -Force -ErrorAction Stop | Out-Null
        Write-Ckpt "STEP0_RELAUNCH_SYSTEM from=$($curIdentity.Name) sid=$curSid runId=$RunId"
        $startAttempted = $true
        Start-ScheduledTask -TaskName $taskName -ErrorAction Stop

        # Wait up to 900s once started, but fail fast (45s) if stuck in Queued without ever running
        $deadline = (Get-Date).AddSeconds(900)
        $startDeadline = (Get-Date).AddSeconds(45)
        $delegatedRunning = $false
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Seconds 2
            $ts = Get-SystemTaskState $taskName
            $ps = Get-SystemChildProcesses $RunId
            $isRunning = ($ts.Exists -and $ts.State -eq 'Running') -or ($ps.Ok -and $ps.Procs.Count -gt 0)
            $isQueued = $ts.Exists -and $ts.State -eq 'Queued'
            if ($isRunning) {
                $delegatedStarted = $true
                $delegatedRunning = $true
                continue
            }
            if (-not $ts.Ok -or -not $ps.Ok) {
                continue
            }
            if ($isQueued) {
                $delegatedStarted = $true
                if (-not $delegatedRunning -and (Get-Date) -ge $startDeadline) {
                    Write-Ckpt "STEP0_SYSTEM_TASK_STUCK_QUEUED runId=$RunId"
                    Write-Warning "[WARN] Scheduled task '$taskName' remained Queued for 45s; falling back inline."
                    break
                }
                continue
            }
            if ($ts.InfoOk -and $ts.Info -and $ts.Info.LastRunTime -ge $launchTime) {
                $delegatedStarted = $true
                $delegatedDone = $true
                $taskLastRc = Convert-TaskResultToExitCode $ts.Info.LastTaskResult
                $delegatedRc = $taskLastRc
                break
            }
            if (Test-Path -LiteralPath $RunResultFile) {
                $delegatedStarted = $true
                $delegatedDone = $true
                break
            }
            if (-not $delegatedStarted -and (Get-Date) -ge $startDeadline) {
                break
            }
            if (-not $ts.Exists) {
                break
            }
        }

        $tsFinal = Get-SystemTaskState $taskName
        $psFinal = Get-SystemChildProcesses $RunId
        $workerLockHeld = -not (Test-SystemWorkerLockFree)
        $stillRunning = (-not $tsFinal.Ok) -or ($tsFinal.State -eq 'Running') -or ($tsFinal.State -eq 'Queued') -or (-not $psFinal.Ok) -or ($psFinal.Procs.Count -gt 0) -or $workerLockHeld
        if ($tsFinal.Ok -and $tsFinal.InfoOk -and $tsFinal.Info -and $tsFinal.Info.LastRunTime -ge $launchTime) {
            $delegatedStarted = $true
            $taskLastRc = Convert-TaskResultToExitCode $tsFinal.Info.LastTaskResult
            if (-not $stillRunning) {
                $delegatedDone = $true
            }
        }
        if ($workerLockHeld -or ($psFinal.Ok -and $psFinal.Procs.Count -gt 0)) {
            $delegatedStarted = $true
        }

        if ($stillRunning) {
            Write-Ckpt "STEP0_RELAUNCH_SYSTEM_TIMEOUT runId=$RunId taskState=$($tsFinal.State) procOk=$($psFinal.Ok) procs=$($psFinal.Procs.Count) lockHeld=$workerLockHeld"
            Write-Warning "[WARN] SYSTEM task '$taskName' timed out or state is unverifiable; terminating task and child process..."
            $cancelPersisted = Write-CancelMarkerStrict $RunId $CancelRunFile 'timeout'
            if (-not $cancelPersisted) {
                Write-Ckpt "STEP0_RELAUNCH_SYSTEM_CANCEL_PERSIST_ERR runId=$RunId"
                Write-Warning "[WARN] Failed persisting both file and registry cancellation markers for runId=$RunId!"
            }
            try { Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue } catch {}
            $confirmedStopped = $false
            for ($sw = 0; $sw -lt 30; $sw++) {
                $psKill = Get-SystemChildProcesses $RunId
                if ($psKill.Ok) {
                    foreach ($lp in $psKill.Procs) {
                        Stop-Process -Id $lp.ProcessId -Force -ErrorAction SilentlyContinue
                    }
                }
                Start-Sleep -Seconds 1
                $tsChk = Get-SystemTaskState $taskName
                $psChk = Get-SystemChildProcesses $RunId
                $lockFreeChk = Test-SystemWorkerLockFree
                if ($tsChk.Ok -and $tsChk.State -ne 'Running' -and $tsChk.State -ne 'Queued' -and $psChk.Ok -and $psChk.Procs.Count -eq 0 -and $lockFreeChk) {
                    $confirmedStopped = $true
                    break
                }
            }
            if (-not $confirmedStopped) {
                Write-Ckpt "STEP0_RELAUNCH_SYSTEM_TIMEOUT_UNCONFIRMED_EXIT runId=$RunId"
                Write-Warning "[WARN] Could not conclusively confirm SYSTEM child termination after 30s; system_worker.lock and CancelRunFile remain active to block concurrent runs."
            }
            # Always retain CancelRunFile permanently for canceled/timed-out runs so no delayed worker can lose cancellation evidence.
            $toDisarm = Unregister-SystemTaskStrict $taskName
            if (-not $toDisarm.Ok) {
                Write-Ckpt "STEP0_RELAUNCH_SYSTEM_TIMEOUT_DISARM_ERR runId=$RunId err=$($toDisarm.Error)"
                Write-Warning "[WARN] Failed unregistering timed-out task '$taskName': $($toDisarm.Error)"
            }
            Remove-Item -LiteralPath $RunResultFile -Force -ErrorAction SilentlyContinue
            Write-FailureResultStrict $ResultJson $RunId 1460 0 1 $false $null 'timeout' | Out-Null
            Mirror-InitLogsToWinstage | Out-Null
            Release-InitSyncLocks
            exit 1460
        }

        $childResObj = $null
        $resultToPersist = $null
        if (Test-Path -LiteralPath $RunResultFile) {
            try {
                $childResObj = Get-Content -LiteralPath $RunResultFile -Raw -ErrorAction Stop | ConvertFrom-Json
                $runIdProp = if ($childResObj -is [psobject]) { $childResObj.PSObject.Properties['RunId'] } else { $null }
                $runIdMatch = ($null -ne $runIdProp -and ($runIdProp.Value -is [string]) -and ($runIdProp.Value -ceq $RunId))
                $fileRc = 1
                $hasValidExit = Test-StrictJsonInt $childResObj 'ExitCode' ([ref]$fileRc)
                $fileErrs = 0
                $critErrs = 0
                [void](Test-StrictJsonInt $childResObj 'FileErrors' ([ref]$fileErrs))
                [void](Test-StrictJsonInt $childResObj 'CriticalErrors' ([ref]$critErrs))
                $pendProp = if ($childResObj -is [psobject]) { $childResObj.PSObject.Properties['PendingReboot'] } else { $null }
                $pendBool = ($null -ne $pendProp -and ($pendProp.Value -is [bool]) -and $pendProp.Value)
                $sanVal   = if ($childResObj -is [psobject] -and $childResObj.PSObject.Properties['SanPolicy']) { $childResObj.SanPolicy } else { $null }
                $ufsVal   = if ($childResObj -is [psobject] -and $childResObj.PSObject.Properties['UfsPinned'] -and $null -ne $childResObj.UfsPinned) { [string]$childResObj.UfsPinned } else { '' }
                if (-not $runIdMatch -or -not $hasValidExit) {
                    $delegatedRc = 1
                    $resultToPersist = @{ Rc = 1; FileErrs = 0; CritErrs = 1; Pend = $false; San = $null; Ufs = 'invalid_run_result' }
                } elseif (($null -eq $taskLastRc -or $taskLastRc -ne 0) -and $fileRc -eq 0) {
                    # Require authoritative task LastTaskResult == 0 (never let ExitCode=0 override missing or non-zero task result!)
                    $delegatedRc = if ($null -ne $taskLastRc -and $taskLastRc -ne 0) { $taskLastRc } else { 1 }
                    $resultToPersist = @{ Rc = $delegatedRc; FileErrs = $fileErrs; CritErrs = ($critErrs + 1); Pend = $pendBool; San = $sanVal; Ufs = $ufsVal }
                } else {
                    $delegatedRc = $fileRc
                    $resultToPersist = @{ Rc = $fileRc; FileErrs = $fileErrs; CritErrs = $critErrs; Pend = $pendBool; San = $sanVal; Ufs = $ufsVal }
                }
                $delegatedStarted = $true
                $delegatedDone = $true
            } catch {
                $delegatedRc = 1
                $delegatedStarted = $true
                $delegatedDone = $true
                $resultToPersist = @{ Rc = 1; FileErrs = 0; CritErrs = 1; Pend = $false; San = $null; Ufs = 'corrupt_result_json' }
            }
            Remove-Item -LiteralPath $RunResultFile -Force -ErrorAction SilentlyContinue
        } elseif ($delegatedDone) {
            # Missing run-specific RunResultFile: NEVER accept success solely from task LastTaskResult==0!
            $delegatedRc = if ($null -ne $taskLastRc -and $taskLastRc -ne 0) { $taskLastRc } else { 1 }
            $resultToPersist = @{ Rc = $delegatedRc; FileErrs = 0; CritErrs = 1; Pend = $false; San = $null; Ufs = 'missing_run_result' }
        }

        if ($delegatedDone) {
            # Strictly disarm WinShengInitSystem (NEVER gated on SilentlyContinue) and fail closed if disarm fails!
            $disarm = Unregister-SystemTaskStrict $taskName
            if (-not $disarm.Ok) {
                Write-Ckpt "STEP0_RELAUNCH_SYSTEM_DISARM_ERR runId=$RunId err=$($disarm.Error)"
                Write-Warning "[WARN] Failed unregistering scheduled task '$taskName': $($disarm.Error)"
                if (-not (Write-CancelMarkerStrict $RunId $CancelRunFile 'disarm_err')) {
                    Write-Ckpt "STEP0_RELAUNCH_SYSTEM_CANCEL_PERSIST_ERR runId=$RunId reason=disarm_err"
                }
                $delegatedRc = 1
                $resultToPersist.Rc = 1
                $resultToPersist.CritErrs = [int]$resultToPersist.CritErrs + 1
            }
            if (-not (Write-FailureResultStrict $ResultJson $RunId $resultToPersist.Rc $resultToPersist.FileErrs $resultToPersist.CritErrs $resultToPersist.Pend $resultToPersist.San $resultToPersist.Ufs)) {
                $delegatedRc = 1
            }
            # Clear init_pending.flag ONLY after child completion, task disarm, AND authoritative ResultJson persistence all succeeded
            if ($delegatedRc -eq 0) {
                try {
                    Remove-PendingFlagStrict
                } catch {
                    Write-Ckpt "STEP0_RELAUNCH_SYSTEM_PENDING_RM_ERR runId=$RunId err=$($_.Exception.Message)"
                    $delegatedRc = 1
                    $resultToPersist.Rc = 1
                    $resultToPersist.CritErrs = [int]$resultToPersist.CritErrs + 1
                    Write-FailureResultStrict $ResultJson $RunId $resultToPersist.Rc $resultToPersist.FileErrs $resultToPersist.CritErrs $resultToPersist.Pend $resultToPersist.San $resultToPersist.Ufs | Out-Null
                }
            }
            Write-Ckpt "STEP0_RELAUNCH_SYSTEM_DONE runId=$RunId rc=$delegatedRc"
            $stageDrvP = Mirror-InitLogsToWinstage
            Release-InitSyncLocks
            if (-not $NoReboot -and $delegatedRc -eq 0) {
                $runStressP = $false
                if ($stageDrvP -and (Test-Path "$stageDrvP\winsheng_e2e_stress.flag")) {
                    Remove-Item "$stageDrvP\winsheng_e2e_stress.flag" -Force -ErrorAction SilentlyContinue
                    $runStressP = $true
                }
                if (Test-Path 'C:\WinSheng\winsheng_e2e_stress.flag') {
                    Remove-Item 'C:\WinSheng\winsheng_e2e_stress.flag' -Force -ErrorAction SilentlyContinue
                    $runStressP = $true
                }
                if ($runStressP -and (Test-Path 'C:\WinSheng\WinShengStress.ps1')) {
                    & 'C:\WinSheng\WinShengStress.ps1' -SoakSeconds 120 -RebootWhenDone
                } elseif ($runStressP) {
                    Write-Ckpt "STEP10_REBOOT_STRESS"
                    & shutdown /r /t 3 /f | Out-Null
                } else {
                    Write-Ckpt "STEP10_REBOOT"
                    Write-Host "[REBOOT] Rebooting device in 5s so WCN7850 Wi-Fi PCIe/DMA, USB3, and driver settings take effect..."
                    & shutdown /r /t 5 /f /c 'WinSheng: Applying Wi-Fi PCIe/DMA, USB3, and driver settings' | Out-Null
                }
            } elseif (-not $NoReboot -and $delegatedRc -ne 0) {
                Write-Ckpt "STEP10_SKIP_REBOOT_ON_ERR rc=$delegatedRc"
                Write-Warning "[WARN] Suppressing automatic reboot because WinShengInit reported errors (rc=$delegatedRc); inspect $LogDir."
            }
            exit $delegatedRc
        }
        if ($delegatedStarted) {
            # Task was observed running/queued but vanished without producing a valid completion state:
            # NEVER fall back to duplicate inline Administrator execution!
            Write-Ckpt "STEP0_RELAUNCH_SYSTEM_VANISHED runId=$RunId"
            Write-Warning "[WARN] SYSTEM task '$taskName' started but disappeared without completing cleanly; refusing duplicate inline execution!"
            if (-not (Write-CancelMarkerStrict $RunId $CancelRunFile 'task_vanished')) {
                Write-Ckpt "STEP0_RELAUNCH_SYSTEM_CANCEL_PERSIST_ERR runId=$RunId reason=task_vanished"
            }
            Unregister-SystemTaskStrict $taskName | Out-Null
            Remove-Item -LiteralPath $RunResultFile -Force -ErrorAction SilentlyContinue
            Write-FailureResultStrict $ResultJson $RunId 1 0 1 $false $null 'task_vanished' | Out-Null
            Mirror-InitLogsToWinstage | Out-Null
            Release-InitSyncLocks
            exit 1
        }
        $fallbackCheck = Confirm-SystemTaskDisarmedForInlineFallback -TaskName $taskName -TargetRunId $RunId -LaunchTime $launchTime -RunResultPath $RunResultFile -StartAttempted $startAttempted
        if (-not $fallbackCheck.Safe) {
            Write-Ckpt "STEP0_RELAUNCH_SYSTEM_NOSTART_ABORT runId=$RunId reason=$($fallbackCheck.Reason)"
            Write-Warning "[WARN] Refusing duplicate inline execution because SYSTEM task disarm/inactivity could not be proven ($($fallbackCheck.Reason))!"
            if (-not (Write-CancelMarkerStrict $RunId $CancelRunFile 'nostart_abort')) {
                Write-Ckpt "STEP0_RELAUNCH_SYSTEM_CANCEL_PERSIST_ERR runId=$RunId reason=nostart_abort"
            }
            try { Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue } catch {}
            Unregister-SystemTaskStrict $taskName | Out-Null
            Remove-Item -LiteralPath $RunResultFile -Force -ErrorAction SilentlyContinue
            Write-FailureResultStrict $ResultJson $RunId 1 0 1 $false $null 'disarm_unconfirmed' | Out-Null
            Mirror-InitLogsToWinstage | Out-Null
            Release-InitSyncLocks
            exit 1
        }
        Write-Ckpt "STEP0_RELAUNCH_SYSTEM_NOSTART runId=$RunId"
        Write-Warning "[WARN] SYSTEM task did not start within 30s (cleanly disarmed); falling back to inline Administrator execution."
    } catch {
        $catchMsg = $_.Exception.Message
        if ($delegatedStarted) {
            Write-Ckpt "STEP0_RELAUNCH_SYSTEM_POSTSTART_ERR runId=$RunId err=$catchMsg"
            Write-Warning "[WARN] Exception after SYSTEM child already started ($catchMsg); refusing duplicate inline execution!"
            if (-not (Write-CancelMarkerStrict $RunId $CancelRunFile 'poststart_err')) {
                Write-Ckpt "STEP0_RELAUNCH_SYSTEM_CANCEL_PERSIST_ERR runId=$RunId reason=poststart_err"
            }
            Unregister-SystemTaskStrict $taskName | Out-Null
            Remove-Item -LiteralPath $RunResultFile -Force -ErrorAction SilentlyContinue
            Write-FailureResultStrict $ResultJson $RunId 1 0 1 $false $null 'delegation_error' | Out-Null
            Mirror-InitLogsToWinstage | Out-Null
            Release-InitSyncLocks
            exit 1
        }
        $catchFallback = Confirm-SystemTaskDisarmedForInlineFallback -TaskName $taskName -TargetRunId $RunId -LaunchTime $launchTime -RunResultPath $RunResultFile -StartAttempted $startAttempted
        if (-not $catchFallback.Safe) {
            Write-Ckpt "STEP0_RELAUNCH_SYSTEM_CATCH_ABORT runId=$RunId err=$catchMsg reason=$($catchFallback.Reason)"
            Write-Warning "[WARN] SYSTEM launch failed ($catchMsg) and disarm/inactivity could not be proven ($($catchFallback.Reason)); refusing duplicate inline execution!"
            if (-not (Write-CancelMarkerStrict $RunId $CancelRunFile 'catch_abort')) {
                Write-Ckpt "STEP0_RELAUNCH_SYSTEM_CANCEL_PERSIST_ERR runId=$RunId reason=catch_abort"
            }
            try { Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue } catch {}
            Unregister-SystemTaskStrict $taskName | Out-Null
            Remove-Item -LiteralPath $RunResultFile -Force -ErrorAction SilentlyContinue
            Write-FailureResultStrict $ResultJson $RunId 1 0 1 $false $null 'delegation_disarm_failed' | Out-Null
            Mirror-InitLogsToWinstage | Out-Null
            Release-InitSyncLocks
            exit 1
        }
        Write-Ckpt "STEP0_RELAUNCH_SYSTEM_FALLBACK err=$catchMsg"
        Write-Warning "[WARN] Could not re-launch as SYSTEM ($catchMsg; cleanly disarmed); continuing as $($curIdentity.Name)"
    }
}

if (-not ('WinSheng.InitNativeOps' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
namespace WinSheng {
    public static class InitNativeOps {
        public const uint MOVEFILE_REPLACE_EXISTING      = 0x00000001u;
        public const uint MOVEFILE_DELAY_UNTIL_REBOOT    = 0x00000004u;
        private const uint GENERIC_READ_WRITE            = 0xC0000000u;
        private const uint FILE_SHARE_READ_WRITE         = 0x00000003u;
        private const uint OPEN_EXISTING                 = 3u;
        private const uint IOCTL_DISK_GET_DISK_ATTRIBUTES = 0x000700F0u;
        private const uint IOCTL_DISK_SET_DISK_ATTRIBUTES = 0x0007C0F4u;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool MoveFileExW(string lpExistingFileName, string lpNewFileName, uint dwFlags);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(IntPtr hDevice, uint dwIoControlCode, byte[] lpInBuffer, uint nInBufferSize, byte[] lpOutBuffer, uint nOutBufferSize, out uint lpBytesReturned, IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        public static int GetDiskAttributes(int diskNumber, out long attributes) {
            attributes = 0L;
            IntPtr h = CreateFileW(@"\\.\PhysicalDrive" + diskNumber, 0x80000000u, FILE_SHARE_READ_WRITE, IntPtr.Zero, OPEN_EXISTING, 0u, IntPtr.Zero);
            if (h == IntPtr.Zero || h == new IntPtr(-1)) {
                return Marshal.GetLastWin32Error();
            }
            try {
                byte[] outBuf = new byte[16]; // sizeof(GET_DISK_ATTRIBUTES) = 16
                uint returned;
                if (!DeviceIoControl(h, IOCTL_DISK_GET_DISK_ATTRIBUTES, null, 0u, outBuf, 16u, out returned, IntPtr.Zero)) {
                    return Marshal.GetLastWin32Error();
                }
                attributes = BitConverter.ToInt64(outBuf, 8);
                return 0;
            } finally {
                CloseHandle(h);
            }
        }

        public static int SetDiskOfflineReadOnlyPersist(int diskNumber) {
            IntPtr h = CreateFileW(@"\\.\PhysicalDrive" + diskNumber, GENERIC_READ_WRITE, FILE_SHARE_READ_WRITE, IntPtr.Zero, OPEN_EXISTING, 0u, IntPtr.Zero);
            if (h == IntPtr.Zero || h == new IntPtr(-1)) {
                return Marshal.GetLastWin32Error();
            }
            try {
                byte[] buf = new byte[40]; // sizeof(SET_DISK_ATTRIBUTES) = 40
                buf[0]  = 40; // Version
                buf[4]  = 1;  // Persist = TRUE (persists Offline+ReadOnly across reboots and SanPolicy=1)
                buf[8]  = 3;  // Attributes = DISK_ATTRIBUTE_OFFLINE (1) | DISK_ATTRIBUTE_READ_ONLY (2)
                buf[16] = 3;  // AttributesMask = 3
                uint returned;
                if (!DeviceIoControl(h, IOCTL_DISK_SET_DISK_ATTRIBUTES, buf, 40u, null, 0u, out returned, IntPtr.Zero)) {
                    return Marshal.GetLastWin32Error();
                }
                return 0;
            } finally {
                CloseHandle(h);
            }
        }
    }
}
"@
}

function Grant-AdminFileAccess([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    # Locale-independent well-known SIDs: *S-1-5-32-544 (Administrators), *S-1-5-18 (SYSTEM)
    & takeown.exe /f $Path /a 2>&1 | Out-Null
    & icacls.exe $Path /grant '*S-1-5-32-544:F' '*S-1-5-18:F' 2>&1 | Out-Null
}

function Install-ProtectedFile {
    param(
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][string]$Destination
    )
    $srcHash = (Get-FileHash -LiteralPath $Source -Algorithm SHA256).Hash
    if (Test-Path -LiteralPath $Destination) {
        try {
            $dstHash = (Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash
            if ($dstHash -eq $srcHash) {
                return [pscustomobject]@{ Status = 'UpToDate'; Hash = $srcHash; Error = $null }
            }
        } catch {}
    } else {
        $dstDir = Split-Path -Path $Destination -Parent
        if ($dstDir -and -not (Test-Path -LiteralPath $dstDir)) {
            New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
        }
    }

    # Attempt 1: direct copy
    try {
        Copy-Item -LiteralPath $Source -Destination $Destination -Force -ErrorAction Stop
        if ((Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash -eq $srcHash) {
            return [pscustomobject]@{ Status = 'Copied'; Hash = $srcHash; Error = $null }
        }
    } catch {}

    # Attempt 2: take ownership from TrustedInstaller + grant Administrators/SYSTEM Full Control, then retry copy
    Grant-AdminFileAccess $Destination
    try {
        Copy-Item -LiteralPath $Source -Destination $Destination -Force -ErrorAction Stop
        if ((Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash -eq $srcHash) {
            return [pscustomobject]@{ Status = 'CopiedAfterAcl'; Hash = $srcHash; Error = $null }
        }
    } catch {}

    # Attempt 3: atomic same-directory rename of in-use DLL/SYS (e.g. loaded by dwm.exe/explorer.exe)
    # + copy new file in place + schedule old file deletion on next reboot
    $oldTmp = "${Destination}.winsheng_old.$PID"
    try {
        if (Test-Path -LiteralPath $oldTmp) {
            Grant-AdminFileAccess $oldTmp
            Remove-Item -LiteralPath $oldTmp -Force -ErrorAction SilentlyContinue
        }
        [System.IO.File]::Move($Destination, $oldTmp)
        try {
            Copy-Item -LiteralPath $Source -Destination $Destination -Force -ErrorAction Stop
        } catch {
            if (-not (Test-Path -LiteralPath $Destination) -and (Test-Path -LiteralPath $oldTmp)) {
                [System.IO.File]::Move($oldTmp, $Destination)
            }
            throw
        }
        [WinSheng.InitNativeOps]::MoveFileExW($oldTmp, $null, [WinSheng.InitNativeOps]::MOVEFILE_DELAY_UNTIL_REBOOT) | Out-Null
        if ((Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash -eq $srcHash) {
            return [pscustomobject]@{ Status = 'ReplacedViaRename'; Hash = $srcHash; Error = $null }
        }
    } catch {}

    # Attempt 4: stage sibling copy and schedule PendingFileRenameOperations replacement on next reboot
    $newTmp = "${Destination}.winsheng_new"
    try {
        Copy-Item -LiteralPath $Source -Destination $newTmp -Force -ErrorAction Stop
        $flags = [WinSheng.InitNativeOps]::MOVEFILE_REPLACE_EXISTING -bor [WinSheng.InitNativeOps]::MOVEFILE_DELAY_UNTIL_REBOOT
        if ([WinSheng.InitNativeOps]::MoveFileExW($newTmp, $Destination, $flags)) {
            return [pscustomobject]@{ Status = 'ScheduledOnReboot'; Hash = $srcHash; Error = $null }
        }
        $lastErr = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        return [pscustomobject]@{ Status = 'Failed'; Hash = $srcHash; Error = "MoveFileExW failed (win32=$lastErr)" }
    } catch {
        return [pscustomobject]@{ Status = 'Failed'; Hash = $srcHash; Error = $_.Exception.Message }
    }
}

# The standalone test builds and the packaged ICD expose the same GPU.
# Only a direct tablet update may retire the known 1.0.1-1.0.8 test builds.
function Set-ShengOpenClVendor($Key, [string]$Source, [string]$Destination, [bool]$Updating) {
    $dll = [IO.Path]::GetFileName($Destination)
    $known = foreach ($n in 1..8) { "C:\Program Files\Sheng-OpenCL\1.0.$n-test\$dll" }
    $active = @()
    foreach ($name in $Key.GetValueNames()) {
        if ($name -notlike "C:\Program Files\Sheng-OpenCL\*-test\$dll") { continue }
        if ($Key.GetValueKind($name) -ne [Microsoft.Win32.RegistryValueKind]::DWord -or $Key.GetValue($name) -ne 0) { continue }
        if (-not $Updating -or $name -notin $known) {
            Write-Host "[OpenCL] Preserving selected test ICD $name"
            return
        }
        $active += $name
    }
    if ($active.Count) {
        # A reboot may still be needed to replace the file. Keep tests enabled
        # until the staged and installed binaries agree in this registry view.
        $expected = (Get-FileHash -LiteralPath $Source -Algorithm SHA256 -ErrorAction Stop).Hash
        $actual = (Get-FileHash -LiteralPath $Destination -Algorithm SHA256 -ErrorAction Stop).Hash
        if (-not $expected -or $expected -ne $actual) {
            Write-Warning "[OpenCL] Keeping test ICD enabled. Retry the tablet update after reboot to switch to $Destination."
            return
        }
    }
    $Key.SetValue($Destination, 0, [Microsoft.Win32.RegistryValueKind]::DWord)
    foreach ($name in $active) {
        $Key.SetValue($name, 1, [Microsoft.Win32.RegistryValueKind]::DWord)
        Write-Host "[OpenCL] Switched $name to $Destination (test files retained)"
    }
}

function Register-ShengOpenCl([Microsoft.Win32.RegistryView]$View, [string]$Source, [string]$Destination) {
    if (-not (Test-Path -LiteralPath $Destination -PathType Leaf)) { return }
    $base = $null
    $key = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $View)
        $key = $base.CreateSubKey('SOFTWARE\Khronos\OpenCL\Vendors')
        Set-ShengOpenClVendor $key $Source $Destination $CallerHoldsUpdateMutex.IsPresent
    } catch {
        $script:CriticalErrors++
        Write-Warning "[OpenCL] Unable to register $Destination ($View): $($_.Exception.Message)"
    } finally {
        if ($key) { $key.Dispose() }
        if ($base) { $base.Dispose() }
    }
}

Write-Ckpt "STEP0_START user=$($curIdentity.Name) sid=$curSid runId=$RunId"
# Immediately disarm the one-shot LocalSystem boot service & RunOnce so init can never reboot-loop.
# Keep $PendingFlag until STEP9_DONE succeeds cleanly so interrupted/failed runs remain diagnosable.
if (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\WinShengInit') {
    & reg.exe delete "HKLM\SYSTEM\CurrentControlSet\Services\WinShengInit" /f 2>&1 | Out-Null
    if ((Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\WinShengInit')) {
        $script:CriticalErrors++
        Write-Warning "[WARN] Failed to disarm HKLM\...\Services\WinShengInit boot service key."
    }
}
foreach ($roName in @('!WinShengDriverUpdate', 'WinShengDriverUpdate', '!WinShengTelemetry')) {
    $roPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    $roVal = Get-ItemProperty -LiteralPath $roPath -Name $roName -ErrorAction SilentlyContinue
    if ($null -ne $roVal) {
        try {
            Remove-ItemProperty -LiteralPath $roPath -Name $roName -ErrorAction Stop
        } catch {
            $script:CriticalErrors++
            Write-Warning "[WARN] Failed to disarm RunOnce entry '$roName': $($_.Exception.Message)"
        }
    }
}
Start-Transcript -Path $InitLog -Append

Write-Host "=== WinSheng Unattended Init (Xiaomi Pad 6S Pro / SM8550) ==="

# 1. Preserve existing SanPolicy=1 on upgrades (never clobber working USB mount policy before STEP5E verifies UFS);
#    on fresh installs or uninitialized policy, default safely to SanPolicy=4 until STEP5E pins all non-boot UFS LUNs.
#    Also disable unsupported S4 Hibernate / Fast Startup (prevents 0x133 DPC_WATCHDOG_VIOLATION), guard GPT, keep testsigning on.
Write-Ckpt 'STEP1_GPTFIX'
$prevSanPolicy = $null
try {
    $prevSanPolicy = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\partmgr\Parameters' -Name SanPolicy -ErrorAction SilentlyContinue).SanPolicy
} catch {}
if ($prevSanPolicy -ne 1) {
    reg add "HKLM\SYSTEM\CurrentControlSet\Services\partmgr\Parameters" /v SanPolicy /t REG_DWORD /d 4 /f | Out-Null
    $script:ActiveSanPolicy = 4
} else {
    $script:ActiveSanPolicy = 1
    Write-Host "[SAN] Preserving existing SanPolicy=1 during upgrade (UFS LUN protection will be re-verified in STEP5E)."
}
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" /v HiberbootEnabled /t REG_DWORD /d 0 /f | Out-Null
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v HibernateEnabled /t REG_DWORD /d 0 /f | Out-Null
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v HibernateEnabledDefault /t REG_DWORD /d 0 /f | Out-Null
powercfg /h off | Out-Null
powercfg /setdcvalueindex SCHEME_CURRENT SUB_BATTERY BATACTIONCRIT 3 | Out-Null
powercfg /setacvalueindex SCHEME_CURRENT SUB_BATTERY BATACTIONCRIT 0 | Out-Null
powercfg /setactive SCHEME_CURRENT | Out-Null
bcdedit /set testsigning on | Out-Null
if (Test-Path 'C:\WinSheng\tools\WinShengGptFix.exe') {
    $gfRes = Install-ProtectedFile -Source 'C:\WinSheng\tools\WinShengGptFix.exe' -Destination 'C:\Windows\System32\WinShengGptFix.exe'
    if ($gfRes.Status -eq 'Failed') {
        $script:CriticalErrors++
        Write-Warning "[WARN] Failed updating WinShengGptFix.exe: $($gfRes.Error)"
    }
}
$gptFixBin = $null
if (Test-Path 'C:\Windows\System32\WinShengGptFix.exe') {
    $gptFixBin = 'C:\Windows\System32\WinShengGptFix.exe'
} elseif (Test-Path 'C:\WinSheng\tools\WinShengGptFix.exe') {
    $gptFixBin = 'C:\WinSheng\tools\WinShengGptFix.exe'
}
if ($gptFixBin) {
    & $gptFixBin
    $gptRc = $LASTEXITCODE
    if ($gptRc -ne 0) {
        $script:CriticalErrors++
        Write-Ckpt "STEP1_GPTFIX_ERR rc=$gptRc bin=$gptFixBin"
        Write-Warning "[WARN] WinShengGptFix.exe returned non-zero rc=$gptRc"
    }
} else {
    $script:CriticalErrors++
    Write-Ckpt "STEP1_GPTFIX_MISSING"
    Write-Warning "[WARN] WinShengGptFix.exe missing from System32 and C:\WinSheng\tools!"
}
$gptGuardPs1 = 'C:\WinSheng\Configure-GptGuard.ps1'
if ((Test-Path $gptGuardPs1) -and (Test-Path 'C:\WinSheng\drivers\WinShengGptGuard\WinShengGptGuard.sys')) {
    try {
        & $gptGuardPs1 -Install -Status
    } catch {
        Write-Ckpt "STEP1_GPTGUARD_ERR $($_.Exception.Message)"
        Write-Warning "[WARN] Configure-GptGuard.ps1 failed (continuing init): $($_.Exception.Message)"
        $script:FileUpdateErrors++
    }
}

# 2. Trust ONLY the pinned canonical WinSheng signing certificate and verify ShengKeys catalog before pnputil
Write-Ckpt 'STEP2_CERT'
$CanonicalCertSha256 = '20e5add347cb79a9c02da875fd1f183ec365316bf69519935f4fc18305deab83'
$trustedThumbs = @{}
$script:CertTrustFailed = $false

function Get-FileSha256Lower([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path -ErrorAction Stop).Hash.ToLowerInvariant()
}

function Add-CanonicalWinShengCertificate([string]$Path) {
    $fileHash = Get-FileSha256Lower $Path
    if ($fileHash -ne $CanonicalCertSha256) {
        throw "Rejected untrusted certificate $Path (sha256=$fileHash != canonical $CanonicalCertSha256)"
    }
    $x509 = [Security.Cryptography.X509Certificates.X509Certificate2]::new($Path)
    $tp = $x509.Thumbprint
    if ($trustedThumbs.ContainsKey($tp)) { return $tp }
    foreach ($store in 'Root', 'TrustedPublisher') {
        $entry = "Cert:\LocalMachine\$store\$tp"
        if (-not (Test-Path -LiteralPath $entry)) {
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try {
                & certutil -addstore -f $store $Path | Out-Null
            } finally {
                $ErrorActionPreference = $prevEap
            }
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $entry)) {
                throw "Cannot verify $tp in LocalMachine\$store"
            }
        }
    }
    $trustedThumbs[$tp] = $true
    Write-Host "[CERT] Verified & trusted canonical $Path ($tp)"
    return $tp
}

$cerList = @(Get-ChildItem 'C:\WinSheng\drivers' -Recurse -Filter '*.cer' -ErrorAction SilentlyContinue)
foreach ($cf in $cerList) {
    try {
        [void](Add-CanonicalWinShengCertificate $cf.FullName)
    } catch {
        $script:CriticalErrors++
        $script:CertTrustFailed = $true
        Write-Warning "[ERROR][CERT] $($_.Exception.Message)"
    }
}
if ($trustedThumbs.Count -eq 0 -and (Test-Path 'C:\WinSheng\drivers')) {
    $script:CriticalErrors++
    $script:CertTrustFailed = $true
    Write-Warning "[ERROR][CERT] No canonical winsheng_test.cer found under C:\WinSheng\drivers"
}
$keysDir = 'C:\WinSheng\drivers\ShengKeys'
if (Test-Path -LiteralPath (Join-Path $keysDir 'ShengKeys.inf')) {
    try {
        $keysCert = Join-Path $keysDir 'winsheng_test.cer'
        $keysCat  = Join-Path $keysDir 'ShengKeys.cat'
        $keysTp = Add-CanonicalWinShengCertificate $keysCert
        if (-not (Test-Path -LiteralPath $keysCat)) { throw "Missing ShengKeys.cat" }
        $catSig = Get-AuthenticodeSignature -LiteralPath $keysCat -ErrorAction Stop
        if ($catSig.Status -ne 'Valid' -or -not $catSig.SignerCertificate -or $catSig.SignerCertificate.Thumbprint -ne $keysTp) {
            throw "ShengKeys.cat signature invalid or signer does not match canonical certificate ($keysTp)"
        }
    } catch {
        $script:CriticalErrors++
        $script:CertTrustFailed = $true
        Write-Warning "[ERROR][ShengKeys] Certificate/catalog check failed: $($_.Exception.Message)"
    }
}

# Only PE setup replaces WINSTAGE and the ESP. Ordinary in-place driver
# updates must not change recovery or repeatedly remount a 1 GB WIM.
$winRePending = 'C:\WinSheng\winre_pending.flag'
if ((Test-Path -LiteralPath $winRePending) -and !$script:CertTrustFailed) {
    try {
        Write-Ckpt 'STEP2_WINRE'
        & 'C:\WinSheng\Configure-WinRE.ps1'
        Remove-Item -LiteralPath $winRePending -ErrorAction Stop
        Write-Ckpt 'STEP2_WINRE_OK'
    } catch {
        Write-Ckpt "STEP2_WINRE_ERR $($_.Exception.Message)"
        Write-Warning "[WinRE] Recovery setup incomplete, keeping retry flag. $($_.Exception.Message)"
    }
}

# 3. Ensure authentic sheng firmware & GPU/Video UMDs are in place (SHA256-checked, TrustedInstaller & in-use safe)
Write-Ckpt 'STEP3_FW'
if (Test-Path 'C:\WinSheng\firmware') {
    $fwSrcRoot = (Resolve-Path 'C:\WinSheng\firmware').Path.TrimEnd('\')
    $fwCopied = 0; $fwReplaced = 0; $fwScheduled = 0; $fwSkipped = 0; $fwFailed = 0
    Get-ChildItem $fwSrcRoot -Recurse -File | ForEach-Object {
        $rel = $_.FullName.Substring($fwSrcRoot.Length + 1)
        $dst = Join-Path 'C:\Windows\System32\drivers' $rel
        $res = Install-ProtectedFile -Source $_.FullName -Destination $dst
        switch ($res.Status) {
            'UpToDate'          { $fwSkipped++ }
            'Copied'            { $fwCopied++ }
            'CopiedAfterAcl'    { $fwCopied++; Write-Host "[FW] Updated $rel (after Admin ACL)" }
            'ReplacedViaRename' { $fwReplaced++; $script:PendingFileReboot = $true; Write-Host "[FW] Replaced in-use $rel via atomic rename" }
            'ScheduledOnReboot' { $fwScheduled++; $script:PendingFileReboot = $true; Write-Host "[FW] Scheduled $rel for reboot replacement" }
            default             { $fwFailed++; $script:FileUpdateErrors++; Write-Warning "[ERROR][FW] Failed updating ${dst}: $($res.Error)" }
        }
    }
    Write-Host "[FW] Verified sheng firmware in System32\drivers (copied=$fwCopied replaced=$fwReplaced scheduled=$fwScheduled skipped=$fwSkipped failed=$fwFailed)"
}
Write-Ckpt 'STEP4_UMD'
if (Test-Path 'C:\WinSheng\umd') {
    $u64Copied = 0; $u64Replaced = 0; $u64Scheduled = 0; $u64Skipped = 0; $u64Failed = 0
    Get-ChildItem 'C:\WinSheng\umd' -File | ForEach-Object {
        $dst = Join-Path 'C:\Windows\System32' $_.Name
        $res = Install-ProtectedFile -Source $_.FullName -Destination $dst
        switch ($res.Status) {
            'UpToDate'          { $u64Skipped++ }
            'Copied'            { $u64Copied++; Write-Host "[UMD] Copied $($_.Name) -> System32" }
            'CopiedAfterAcl'    { $u64Copied++; Write-Host "[UMD] Copied $($_.Name) -> System32 (after Admin ACL)" }
            'ReplacedViaRename' { $u64Replaced++; $script:PendingFileReboot = $true; Write-Host "[UMD] Replaced in-use $($_.Name) in System32 via atomic rename (reboot recommended)" }
            'ScheduledOnReboot' { $u64Scheduled++; $script:PendingFileReboot = $true; Write-Host "[UMD] Scheduled $($_.Name) in System32 for reboot replacement" }
            default             { $u64Failed++; $script:FileUpdateErrors++; Write-Warning "[ERROR][UMD] Failed updating ${dst}: $($res.Error)" }
        }
    }
    if ($u64Failed -gt 0) { Write-Ckpt "STEP4_UMD64_FAIL count=$u64Failed" }
    $icd = 'C:\Windows\System32\freedreno_icd.aarch64.json'
    if (Test-Path $icd) {
        reg add "HKLM\SOFTWARE\Khronos\Vulkan\Drivers" /v $icd /t REG_DWORD /d 0 /f | Out-Null
    }
    Register-ShengOpenCl Registry64 'C:\WinSheng\umd\adreno740_opencl.dll' 'C:\Windows\System32\adreno740_opencl.dll'
    $mft = 'C:\Windows\System32\WinQcomIrisMft.dll'
    if (Test-Path $mft) {
        $pMft = Start-Process -FilePath 'C:\Windows\System32\regsvr32.exe' -ArgumentList '/s', $mft -Wait -NoNewWindow -PassThru
        if ($pMft.ExitCode -ne 0) {
            $script:CriticalErrors++
            Write-Warning "[ERROR][MFT] regsvr32 failed for 64-bit WinQcomIrisMft.dll (rc=$($pMft.ExitCode))"
        } else {
            Write-Host "[MFT] Registered 64-bit WinQcomIrisMft.dll (SM8550 Iris v3 H.264/HEVC/VP9/AV1)"
        }
    }
    Write-Host "[UMD] Verified 64-bit ARM64X D3D11/D3D12/Vulkan/OpenGL/Iris UMDs in System32 (copied=$u64Copied replaced=$u64Replaced scheduled=$u64Scheduled skipped=$u64Skipped failed=$u64Failed)"
}
if (Test-Path 'C:\WinSheng\umd_x86') {
    $u32Copied = 0; $u32Replaced = 0; $u32Scheduled = 0; $u32Skipped = 0; $u32Failed = 0
    Get-ChildItem 'C:\WinSheng\umd_x86' -File | ForEach-Object {
        $dstName = if ($_.Name -ieq 'OpenCL_x86.dll') { 'OpenCL.dll' } else { $_.Name }
        $dst = Join-Path 'C:\Windows\SysWOW64' $dstName
        $res = Install-ProtectedFile -Source $_.FullName -Destination $dst
        switch ($res.Status) {
            'UpToDate'          { $u32Skipped++ }
            'Copied'            { $u32Copied++; Write-Host "[UMD32] Copied $($_.Name) -> SysWOW64" }
            'CopiedAfterAcl'    { $u32Copied++; Write-Host "[UMD32] Copied $($_.Name) -> SysWOW64 (after Admin ACL)" }
            'ReplacedViaRename' { $u32Replaced++; $script:PendingFileReboot = $true; Write-Host "[UMD32] Replaced in-use $($_.Name) in SysWOW64 via atomic rename (reboot recommended)" }
            'ScheduledOnReboot' { $u32Scheduled++; $script:PendingFileReboot = $true; Write-Host "[UMD32] Scheduled $($_.Name) in SysWOW64 for reboot replacement" }
            default             { $u32Failed++; $script:FileUpdateErrors++; Write-Warning "[ERROR][UMD32] Failed updating ${dst}: $($res.Error)" }
        }
    }
    if ($u32Failed -gt 0) { Write-Ckpt "STEP4_UMD32_FAIL count=$u32Failed" }
    Remove-Item 'C:\Windows\System32\d3d10umd.dll', 'C:\Windows\System32\libglapi.dll' -Force -ErrorAction SilentlyContinue
    Remove-Item 'C:\Windows\SysWOW64\d3d10umd_x86.dll', 'C:\Windows\SysWOW64\libglapi_x86.dll', 'C:\Windows\SysWOW64\libglapi.dll' -Force -ErrorAction SilentlyContinue
    $icd32 = 'C:\Windows\SysWOW64\freedreno_icd.x86.json'
    if (Test-Path $icd32) {
        reg add "HKLM\SOFTWARE\WOW6432Node\Khronos\Vulkan\Drivers" /v $icd32 /t REG_DWORD /d 0 /f | Out-Null
    }
    Register-ShengOpenCl Registry32 'C:\WinSheng\umd_x86\adreno740_opencl_x86.dll' 'C:\Windows\SysWOW64\adreno740_opencl_x86.dll'
    $mft32 = 'C:\Windows\SysWOW64\WinQcomIrisMft_x86.dll'
    if (Test-Path $mft32) {
        $pMft32 = Start-Process -FilePath 'C:\Windows\SysWOW64\regsvr32.exe' -ArgumentList '/s', $mft32 -Wait -NoNewWindow -PassThru
        if ($pMft32.ExitCode -ne 0) {
            $script:CriticalErrors++
            Write-Warning "[ERROR][MFT] regsvr32 failed for 32-bit WinQcomIrisMft_x86.dll (rc=$($pMft32.ExitCode))"
        } else {
            Write-Host "[MFT] Registered 32-bit WOW64 WinQcomIrisMft_x86.dll"
        }
    }
    Write-Host "[UMD] Verified 32-bit x86 WOW64 D3D11/D3D12/Vulkan/OpenGL/Iris UMDs in SysWOW64 (copied=$u32Copied replaced=$u32Replaced scheduled=$u32Scheduled skipped=$u32Skipped failed=$u32Failed)"
}

# Ensure no debug UMD logging toggle is left active in production
Remove-Item 'C:\Users\Public\umd.log.enable' -Force -ErrorAction SilentlyContinue
Remove-Item 'C:\ProgramData\topaz\umd.log.enable' -Force -ErrorAction SilentlyContinue

function Set-ShengPnpResult([string]$Operation, $Code) {
    if ($Code -eq 3010) {
        $script:PendingFileReboot = $true
    } elseif ($Code -ne 0 -and -not ($Operation -eq '/add-driver' -and $Code -eq 259)) {
        $script:CriticalErrors++
        Write-Warning "[ERROR] pnputil $Operation failed (rc=$Code)"
    }
}

# Only repair present devices with a PnP problem. Keep failures in the final result.
Write-Ckpt "STEP5_PNPCHECK"
try {
    $probDevs = @(Get-PnpDevice -PresentOnly -ErrorAction Stop | Where-Object {
        ($_.Status -eq 'Error') -or ($null -ne $_.Problem -and ([string]$_.Problem -ne 'CM_PROB_NONE') -and ([string]$_.Problem -ne '0'))
    })
    if ($script:CertTrustFailed) {
        Write-Ckpt "STEP5B_PNPUTIL_BLOCKED_CERT"
        Write-Warning "[ERROR][DRV] Skipping pnputil driver install because canonical certificate verification failed."
    } elseif ($CallerHoldsUpdateMutex) {
        # Update-OnTablet already handled the other drivers. A wildcard install
        # here would rebind Adreno before the updater finishes staging UEFI.
        Write-Ckpt "STEP5B_PNPUTIL_SKIP updater=1 prob=$($probDevs.Count)"
    } elseif ($probDevs.Count -gt 0) {
        if (-not (Test-Path -LiteralPath 'C:\WinSheng\drivers' -PathType Container)) { throw 'Missing staged drivers' }
        Write-Ckpt "STEP5B_PNPUTIL_RUN prob=$($probDevs.Count)"
        Write-Host "[DRV] Found $($probDevs.Count) problem device(s). Installing staged drivers..."
        pnputil /add-driver "C:\WinSheng\drivers\*.inf" /subdirs /install
        Set-ShengPnpResult '/add-driver' $LASTEXITCODE
        pnputil /scan-devices | Out-Null
        Set-ShengPnpResult '/scan-devices' $LASTEXITCODE
        Start-Sleep -Seconds 5
    } else {
        Write-Ckpt "STEP5B_PNPUTIL_SKIP prob=0"
        Write-Host "[DRV] No PnP problems found. Skipping driver reinstall."
    }
} catch {
    $script:CriticalErrors++
    Write-Warning "[ERROR] PnP check or driver installation failed: $($_.Exception.Message)"
}

# 4b. Hard-disable WCN7850 PCIe ASPM, D3Cold, Directed Power Transition, NDIS Idle Power Down,
#     WoWLAN D3, and PCIe FLR Recovery (prevents Wi-Fi disconnects / hangs requiring reboot)
Write-Ckpt "STEP5C_WCN7850_PM"
$wcnPmScript = 'C:\WinSheng\FixWcn7850PciePm.ps1'
if (Test-Path $wcnPmScript) {
    Write-Host "[WIFI] Hardening WCN7850 PCIe/NDIS power management ($wcnPmScript)..."
    try {
        & $wcnPmScript -NoReboot
        Write-Host "[WIFI] WCN7850 PCIe/NDIS power management hardened (exit=$LASTEXITCODE)."
        if ((Test-Path -LiteralPath 'C:\Users\Public\wcn7850_pm_fix.log') -and
            (Select-String -Path 'C:\Users\Public\wcn7850_pm_fix.log' -Pattern 'WCN7850_REBOOT_REQUIRED=1' -Quiet -ErrorAction SilentlyContinue)) {
            $script:PendingFileReboot = $true
            Write-Host "[WIFI] WCN7850 registry settings were updated; one reboot is required for Wi-Fi hardening to take effect."
        }
    } catch {
        Write-Ckpt "STEP5C_WCN7850_ERR $($_.Exception.Message)"
        Write-Warning "[WARN] FixWcn7850PciePm.ps1 failed (continuing init): $($_.Exception.Message)"
    }
} else {
    Write-Host "[WARN] FixWcn7850PciePm.ps1 not found at $wcnPmScript"
}

# 4b2. Disable aggressive D3 idle power-off on BLE GATT HID peripherals (mice/keyboards,
#      UUID 00001812) and WCN7850 BT radio so BLE mice never freeze/stutter after brief idle
Write-Ckpt "STEP5C2_BT_BLE_HID_PM"
try {
    $btPmUpdated = 0
    $wmiPmList = @(Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Enable -eq $true -and (
                $_.InstanceName -like 'BTHLEDevice\{00001812-*' -or
                $_.InstanceName -like 'ACPI\QCOM85B0*'
            )
        })
    foreach ($wmiPm in $wmiPmList) {
        try {
            $wmiPm.Enable = $false
            Set-CimInstance -InputObject $wmiPm -ErrorAction Stop | Out-Null
            $btPmUpdated++
        } catch {}
    }
    $bleHidRoot = 'HKLM:\SYSTEM\CurrentControlSet\Enum\BTHLEDevice'
    if (Test-Path -LiteralPath $bleHidRoot) {
        Get-ChildItem -LiteralPath $bleHidRoot -ErrorAction SilentlyContinue |
            Where-Object { $_.PSChildName -like '{00001812-*' } |
            ForEach-Object {
                Get-ChildItem -LiteralPath $_.PSPath -ErrorAction SilentlyContinue | ForEach-Object {
                    $dpKey = Join-Path $_.PSPath 'Device Parameters'
                    try {
                        if (-not (Test-Path -LiteralPath $dpKey)) {
                            New-Item -Path $dpKey -Force | Out-Null
                        }
                        New-ItemProperty -Path $dpKey -Name 'EnhancedPowerManagementEnabled' -Value 0 -PropertyType DWord -Force | Out-Null
                        New-ItemProperty -Path $dpKey -Name 'AllowIdleIrpInD3' -Value 0 -PropertyType DWord -Force | Out-Null
                        $btPmUpdated++
                    } catch {}
                }
            }
    }
    Write-Host "[BT] Disabled D3 idle suspend on BLE HID peripherals and WCN7850 BT radio (updates=$btPmUpdated)."
} catch {
    Write-Warning "[WARN] BLE HID power-management hardening skipped: $($_.Exception.Message)"
}

# 4c. Enable Windows Adaptive Brightness on first-time init (preserve user toggle on upgrades)
#     and sync active power plan VIDEONORMALLEVEL to current monitor brightness so powercfg /setactive
#     never causes a brightness mismatch/oscillation.
$prevInitDone = $false
try {
    if (Test-Path -LiteralPath $CkptLog) {
        $prevInitDone = [bool](Select-String -Path $CkptLog -Pattern 'STEP9_DONE' -Quiet -ErrorAction SilentlyContinue)
    }
} catch {}
try {
    $curBri = (Get-CimInstance -Namespace root/wmi -ClassName WmiMonitorBrightness -ErrorAction SilentlyContinue | Select-Object -First 1).CurrentBrightness
    if ($null -ne $curBri -and [int]$curBri -ge 0 -and [int]$curBri -le 100) {
        & powercfg /setacvalueindex SCHEME_CURRENT SUB_VIDEO VIDEONORMALLEVEL ([int]$curBri) | Out-Null
        & powercfg /setdcvalueindex SCHEME_CURRENT SUB_VIDEO VIDEONORMALLEVEL ([int]$curBri) | Out-Null
    }
} catch {}
if (-not $prevInitDone) {
    & powercfg /setacvalueindex SCHEME_CURRENT SUB_VIDEO ADAPTBRIGHT 1 | Out-Null
    & powercfg /setdcvalueindex SCHEME_CURRENT SUB_VIDEO ADAPTBRIGHT 1 | Out-Null
    Write-Host "[ALS] Enabled Windows Adaptive Brightness (ADAPTBRIGHT=1 on AC & DC)."
} else {
    Write-Host "[ALS] Preserved existing user Adaptive Brightness setting on upgrade."
}
& powercfg /setactive SCHEME_CURRENT | Out-Null

# 4d. Keep SM8550 USB3 DWC3 xHCI Host Controller out of broken S0 D3/D2 idle and disable U1/U2 LPM
#     (matches sm8550.dtsi dis-u1-entry-quirk/dis-u2-entry-quirk; without a Qualcomm PDC wake driver,
#     dropping URS0/xHCI/RootHub into runtime D3 stalls hotplug and post-boot GPIO 11 orientation flips)
Write-Ckpt "STEP5D_USB3_PM"
& powercfg /setacvalueindex SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 0 | Out-Null
& powercfg /setdcvalueindex SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 0 | Out-Null
& powercfg /setactive SCHEME_CURRENT | Out-Null
reg add "HKLM\SYSTEM\CurrentControlSet\Control\usbflags" /v DisableHCS0Idle /t REG_DWORD /d 1 /f | Out-Null
reg add "HKLM\SYSTEM\CurrentControlSet\Services\USB\Parameters" /v DisableLPM /t REG_DWORD /d 1 /f | Out-Null
reg add "HKLM\SYSTEM\CurrentControlSet\Services\USBHUB3\Parameters" /v DisableLPM /t REG_DWORD /d 1 /f | Out-Null
$usbWdfTotal = 0; $usbWdfOk = 0
$usbD3Total  = 0; $usbD3Ok  = 0
foreach ($usbNode in @(
    'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0C8B\*',
    'HKLM:\SYSTEM\CurrentControlSet\Enum\URS\VEN_QCOM&DEV_0C8B*\*',
    'HKLM:\SYSTEM\CurrentControlSet\Enum\USB\ROOT_HUB30\*'
)) {
    Get-Item -Path $usbNode -ErrorAction SilentlyContinue | ForEach-Object {
        $usbWdfTotal++
        $dp  = Join-Path $_.PSPath 'Device Parameters'
        $wdf = Join-Path $dp 'WDF'
        if (-not (Test-Path -LiteralPath $wdf)) { New-Item -Path $wdf -Force -ErrorAction SilentlyContinue | Out-Null }
        New-ItemProperty -LiteralPath $wdf -Name IdleInWorkingState -PropertyType DWord -Value 0 -Force -ErrorAction SilentlyContinue | Out-Null
        New-ItemProperty -LiteralPath $wdf -Name WdfDirectedPowerTransitionEnable -PropertyType DWord -Value 0 -Force -ErrorAction SilentlyContinue | Out-Null
        $vWdf = (Get-ItemProperty -LiteralPath $wdf -Name IdleInWorkingState -ErrorAction SilentlyContinue).IdleInWorkingState
        if ($vWdf -eq 0) { $usbWdfOk++ } else { Write-Warning "[WARN][USB3] Failed setting IdleInWorkingState=0 at $wdf" }

        # Unconditionally disable D3Cold on both Device Parameters and GUID_PCI_DEVICE_PARAMETERS
        New-ItemProperty -LiteralPath $dp -Name D3ColdSupported -PropertyType DWord -Value 0 -Force -ErrorAction SilentlyContinue | Out-Null
        $d3 = Join-Path $dp 'e5b3b5ac-9725-4f78-963f-03dfb1d828c7'
        if (-not (Test-Path -LiteralPath $d3)) { New-Item -Path $d3 -Force -ErrorAction SilentlyContinue | Out-Null }
        $usbD3Total++
        New-ItemProperty -LiteralPath $d3 -Name D3ColdSupported -PropertyType DWord -Value 0 -Force -ErrorAction SilentlyContinue | Out-Null
        $vD3 = (Get-ItemProperty -LiteralPath $d3 -Name D3ColdSupported -ErrorAction SilentlyContinue).D3ColdSupported
        if ($vD3 -eq 0) { $usbD3Ok++ } else { Write-Warning "[WARN][USB3] Failed setting D3ColdSupported=0 at $d3" }
    }
}
$vHcIdle  = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\usbflags' -Name DisableHCS0Idle -ErrorAction SilentlyContinue).DisableHCS0Idle
$vUsbLpm  = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\USB\Parameters' -Name DisableLPM -ErrorAction SilentlyContinue).DisableLPM
$vHub3Lpm = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\USBHUB3\Parameters' -Name DisableLPM -ErrorAction SilentlyContinue).DisableLPM

# Disable USB selective suspend / D3 idle on USB Root Hub & USB HID/composite peripherals (mice/receivers/keyboards)
$usbHidPmUpdated = 0
try {
    $usbEnum = 'HKLM:\SYSTEM\CurrentControlSet\Enum\USB'
    if (Test-Path -LiteralPath $usbEnum) {
        Get-ChildItem -LiteralPath $usbEnum -ErrorAction SilentlyContinue |
            Where-Object { $_.PSChildName -like 'VID_*' -or $_.PSChildName -eq 'ROOT_HUB30' } |
            ForEach-Object {
                $isHub = ($_.PSChildName -eq 'ROOT_HUB30')
                Get-ChildItem -LiteralPath $_.PSPath -ErrorAction SilentlyContinue | ForEach-Object {
                    $svc = (Get-ItemProperty -LiteralPath $_.PSPath -Name Service -ErrorAction SilentlyContinue).Service
                    $cls = (Get-ItemProperty -LiteralPath $_.PSPath -Name Class -ErrorAction SilentlyContinue).Class
                    if ($isHub -or $svc -in @('HidUsb', 'usbccgp') -or $cls -in @('HIDClass', 'Mouse', 'Keyboard')) {
                        $dp = Join-Path $_.PSPath 'Device Parameters'
                        try {
                            if (-not (Test-Path -LiteralPath $dp)) { New-Item -Path $dp -Force | Out-Null }
                            New-ItemProperty -LiteralPath $dp -Name EnhancedPowerManagementEnabled -PropertyType DWord -Value 0 -Force | Out-Null
                            New-ItemProperty -LiteralPath $dp -Name AllowIdleIrpInD3 -PropertyType DWord -Value 0 -Force | Out-Null
                            New-ItemProperty -LiteralPath $dp -Name DeviceSelectiveSuspended -PropertyType DWord -Value 0 -Force | Out-Null
                            $usbHidPmUpdated++
                        } catch {}
                    }
                }
            }
    }
    $usbWmiPm = @(Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue |
        Where-Object { $_.InstanceName -like 'USB\ROOT_HUB30*' -or $_.InstanceName -like 'USB\VID_*' })
    foreach ($p in $usbWmiPm) {
        try {
            if ($p.Enable) {
                $p.Enable = $false
                Set-CimInstance -InputObject $p -ErrorAction Stop | Out-Null
                $usbHidPmUpdated++
            }
        } catch {}
    }
} catch {
    Write-Warning "[WARN][USB3] USB HID selective-suspend hardening skipped: $($_.Exception.Message)"
}

Write-Ckpt "STEP5D_USB3_VERIFY hcIdle=$vHcIdle usbLpm=$vUsbLpm hub3Lpm=$vHub3Lpm wdf=$usbWdfOk/$usbWdfTotal d3=$usbD3Ok/$usbD3Total hidPm=$usbHidPmUpdated"
Write-Host "[USB3] Verified USB3 PM hardening: DisableHCS0Idle=$vHcIdle USB\DisableLPM=$vUsbLpm USBHUB3\DisableLPM=$vHub3Lpm WDF=$usbWdfOk/$usbWdfTotal D3Cold=$usbD3Ok/$usbD3Total HidPm=$usbHidPmUpdated"
if (($vHcIdle -ne 1) -or ($vHub3Lpm -ne 1) -or ($usbWdfTotal -gt 0 -and $usbWdfOk -lt $usbWdfTotal)) {
    Write-Warning "[WARN][USB3] One or more USB3 PM registry keys failed verification; check permissions."
}

# 4e. Pin ALL non-boot Android UFS LUNs (LUN 1..5) persistently Offline+ReadOnly via
#     IOCTL_DISK_SET_DISK_ATTRIBUTES (Persist=TRUE), then switch SanPolicy to OnlineAll (1)
#     and ensure MountMgr automount is enabled so fixed-media USB drives/SSDs auto-mount
#     online+writable without exposing Android UFS firmware partitions.
#     NOTE: Wait for complete UFS LUN enumeration (all 5 non-boot LUNs on SM8550 sheng, or
#     stable multi-LUN count) so an early-boot partial snapshot can NEVER prematurely unlock OnlineAll.
Write-Ckpt "STEP5E_SAN_USB"
function Set-RestrictiveSanFallback([string]$Reason) {
    $regFallbackOk = $false
    try {
        & reg.exe add "HKLM\SYSTEM\CurrentControlSet\Services\partmgr\Parameters" /v SanPolicy /t REG_DWORD /d 4 /f 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { $regFallbackOk = $true }
    } catch {}
    $liveFallbackOk = $false
    try {
        Set-StorageSetting -NewDiskPolicy OfflineInternal -ErrorAction Stop
        $liveRead = (Get-StorageSetting -ErrorAction Stop).NewDiskPolicy
        if ([string]$liveRead -eq 'OfflineInternal') { $liveFallbackOk = $true }
    } catch {
        try {
            "san policy=OfflineInternal" | diskpart 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $liveRead = $null
                try { $liveRead = (Get-StorageSetting -ErrorAction Stop).NewDiskPolicy } catch {}
                if ([string]$liveRead -eq 'OfflineInternal') {
                    $liveFallbackOk = $true
                } else {
                    $dpSan = ("san" | diskpart 2>&1) -join "`n"
                    if ($LASTEXITCODE -eq 0 -and ($dpSan -match 'Offline Internal|OfflineInternal')) { $liveFallbackOk = $true }
                }
            }
        } catch {}
    }
    $curSanReg = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\partmgr\Parameters' -Name SanPolicy -ErrorAction SilentlyContinue).SanPolicy
    $script:ActiveSanPolicy = if ($null -ne $curSanReg) { [int]$curSanReg } else { -1 }
    if ((-not $regFallbackOk) -or ($curSanReg -ne 4) -or (-not $liveFallbackOk)) {
        $script:CriticalErrors++
        Write-Warning "[ERROR][SAN] Restrictive SanPolicy=4 fallback verification failed ($Reason; regOk=$regFallbackOk curSanReg=$curSanReg liveOk=$liveFallbackOk)."
    } else {
        Write-Warning "[WARN][SAN] Enforced verified SanPolicy=4 (OfflineInternal, liveReadback=OfflineInternal): $Reason"
    }
}
try {
    $expectedNonBootLuns = 5
    $ufsAll = @()
    $ufsNonBoot = @()
    $prevCount = -1
    $stableTicks = 0
    for ($waitTry = 0; $waitTry -lt 20; $waitTry++) {
        if ($waitTry -eq 3 -or $waitTry -eq 10) {
            Update-HostStorageCache -ErrorAction SilentlyContinue
        }
        $allDisks = @(Get-Disk -ErrorAction SilentlyContinue)
        $ufsAll = @($allDisks | Where-Object { ($_.BusType -eq 'UFS') -or ($_.BusType -eq 19) })
        $ufsNonBoot = @($ufsAll | Where-Object { (-not $_.IsBoot) -and (-not $_.IsSystem) })
        if ($ufsNonBoot.Count -ge $expectedNonBootLuns) {
            if ($ufsNonBoot.Count -eq $prevCount) {
                $stableTicks++
                if ($stableTicks -ge 1) { break }
            } else {
                $prevCount = $ufsNonBoot.Count
                $stableTicks = 0
            }
        }
        Start-Sleep -Seconds 1
    }

    function Get-UfsDiskIdentity([object]$Disk) {
        if (-not [string]::IsNullOrWhiteSpace([string]$Disk.UniqueId)) {
            return "$($Disk.Number):$($Disk.UniqueId)"
        }
        return "$($Disk.Number):$($Disk.Path)"
    }

    $ufsPinned = 0
    $beforeIds = @($ufsNonBoot | ForEach-Object { Get-UfsDiskIdentity $_ } | Sort-Object)
    foreach ($d in $ufsNonBoot) {
        $diskNum = [int]$d.Number
        $persistOk = $false
        $rc = [WinSheng.InitNativeOps]::SetDiskOfflineReadOnlyPersist($diskNum)
        if ($rc -eq 0) {
            $persistOk = $true
        } else {
            Write-Warning "[WARN][SAN] SetDiskOfflineReadOnlyPersist(Disk $diskNum) win32=$rc; trying diskpart fallback"
            try {
                $dpOut = @("select disk $diskNum", "offline disk", "attributes disk set readonly") | diskpart 2>&1
                if ($LASTEXITCODE -eq 0) { $persistOk = $true }
                else { Write-Warning "[WARN][SAN] diskpart fallback failed for Disk $diskNum (rc=$LASTEXITCODE)" }
            } catch {}
        }
        [int64]$attrs = 0
        $grc = [WinSheng.InitNativeOps]::GetDiskAttributes($diskNum, [ref]$attrs)
        $bothSet = ($grc -eq 0) -and (($attrs -band 3) -eq 3)
        if ($persistOk -and $bothSet) {
            $ufsPinned++
        } else {
            Write-Warning "[WARN][SAN] Disk $diskNum pin verification failed: persistOk=$persistOk setRc=$rc getRc=$grc attrs=0x$($attrs.ToString('X'))"
        }
    }

    if ($ufsNonBoot.Count -gt 0) {
        Update-HostStorageCache -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
    }

    # Re-enumerate after cache refresh and enforce strict before/after disk-set equality AND live
    # attribute re-verification on every disk (never accept mismatched or shrinking enumerations).
    $ufsNonBootAfter = @(Get-Disk -ErrorAction Stop | Where-Object { (($_.BusType -eq 'UFS') -or ($_.BusType -eq 19)) -and (-not $_.IsBoot) -and (-not $_.IsSystem) })
    $afterIds = @($ufsNonBootAfter | ForEach-Object { Get-UfsDiskIdentity $_ } | Sort-Object)
    $setsMatch = ($ufsNonBoot.Count -eq $ufsNonBootAfter.Count) -and (($beforeIds -join '|') -eq ($afterIds -join '|'))
    $afterVerified = 0
    foreach ($da in $ufsNonBootAfter) {
        [int64]$attrsAfter = 0
        $grcAfter = [WinSheng.InitNativeOps]::GetDiskAttributes([int]$da.Number, [ref]$attrsAfter)
        if (($grcAfter -eq 0) -and (($attrsAfter -band 3) -eq 3)) {
            $afterVerified++
        }
    }
    $allNonBootCount = [math]::Max($ufsNonBoot.Count, $ufsNonBootAfter.Count)
    $completeUfsInventory = $setsMatch -and
        ($ufsNonBootAfter.Count -ge $expectedNonBootLuns) -and
        ($ufsPinned -eq $ufsNonBoot.Count) -and
        ($afterVerified -eq $ufsNonBootAfter.Count)

    $activeSanPolicy = if ($prevSanPolicy -eq 1) { 1 } else { 4 }
    if ($completeUfsInventory) {
        $regOk = $false
        & reg.exe add "HKLM\SYSTEM\CurrentControlSet\Services\partmgr\Parameters" /v SanPolicy /t REG_DWORD /d 1 /f 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { $regOk = $true }
        $liveOk = $false
        try {
            Set-StorageSetting -NewDiskPolicy OnlineAll -ErrorAction Stop
            $liveOk = $true
        } catch {
            "san policy=OnlineAll" | diskpart 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) { $liveOk = $true }
        }
        $curSanReg = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\partmgr\Parameters' -Name SanPolicy -ErrorAction SilentlyContinue).SanPolicy
        if ($regOk -and $curSanReg -eq 1 -and $liveOk) {
            $activeSanPolicy = 1
            Write-Host "[SAN] Pinned $afterVerified/$($ufsNonBootAfter.Count) non-boot UFS LUNs persistently Offline+ReadOnly (strict set & IOCTL verified); SanPolicy=1 (OnlineAll, live=True) active for USB fixed disks."
        } else {
            $script:CriticalErrors++
            Set-RestrictiveSanFallback "Failed verifying SanPolicy=1 write/live apply (regOk=$regOk curSanReg=$curSanReg liveOk=$liveOk)"
            $activeSanPolicy = $script:ActiveSanPolicy
        }
    } else {
        $script:CriticalErrors++
        Set-RestrictiveSanFallback "UFS inventory verification failed (before=$($ufsNonBoot.Count), after=$($ufsNonBootAfter.Count), setsMatch=$setsMatch, pinned=$ufsPinned, afterVerified=$afterVerified, expected>=$expectedNonBootLuns)"
        $activeSanPolicy = $script:ActiveSanPolicy
    }
    $script:ActiveSanPolicy = $activeSanPolicy
    $script:UfsPinnedSummary = "$afterVerified/$allNonBootCount"

    # Ensure MountMgr automount is enabled (never run automount scrub which forgets existing mount points)
    $noAutoMount = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\mountmgr' -Name NoAutoMount -ErrorAction SilentlyContinue).NoAutoMount
    if ($null -ne $noAutoMount -and [int]$noAutoMount -ne 0) {
        Write-Host "[SAN] MountMgr NoAutoMount=$noAutoMount detected; enabling automount so external USB drives receive drive letters..."
        & reg.exe add "HKLM\SYSTEM\CurrentControlSet\Services\mountmgr" /v NoAutoMount /t REG_DWORD /d 0 /f 2>&1 | Out-Null
        "automount enable" | diskpart 2>&1 | Out-Null
    }

    # Safely bring policy-offline attached USB drives online (skipping signature collisions / hardware errors / boot disks)
    $usbOnlined = 0
    $usbDisks = @(Get-Disk -ErrorAction SilentlyContinue | Where-Object { (($_.BusType -eq 'USB') -or ($_.BusType -eq 7)) -and (-not $_.IsBoot) -and (-not $_.IsSystem) })
    foreach ($u in $usbDisks) {
        try {
            $reason = [string]$u.OfflineReason
            if ($u.IsOffline) {
                if ($reason -match 'Signature|Collision|Redundant|Error|Boot') {
                    Write-Warning "[WARN][SAN] Skipping USB Disk $($u.Number) (OfflineReason=$reason) to avoid destructive repair."
                    continue
                }
                if ($u.IsReadOnly) {
                    Set-Disk -Number $u.Number -IsReadOnly $false -ErrorAction Stop
                }
                Set-Disk -Number $u.Number -IsOffline $false -ErrorAction Stop
                $uCheck = Get-Disk -Number $u.Number -ErrorAction Stop
                if (-not $uCheck.IsOffline) {
                    $usbOnlined++
                    Write-Host "[SAN] Brought USB Disk $($u.Number) ($($u.FriendlyName)) online."
                    # Assign drive letter to basic data partitions that lack any access path and do not have NoDefaultDriveLetter
                    $parts = @(Get-Partition -DiskNumber $u.Number -ErrorAction SilentlyContinue | Where-Object {
                        ($_.Type -in @('Basic', 'IFS')) -and
                        (-not $_.NoDefaultDriveLetter) -and
                        (-not $_.DriveLetter) -and
                        ((-not $_.AccessPaths) -or ($_.AccessPaths.Count -le 1))
                    })
                    foreach ($pt in $parts) {
                        try {
                            Add-PartitionAccessPath -DiskNumber $u.Number -PartitionNumber $pt.PartitionNumber -AssignDriveLetter -ErrorAction Stop
                        } catch {}
                    }
                }
            }
        } catch {
            Write-Warning "[WARN][SAN] Could not bring USB Disk $($u.Number) online: $($_.Exception.Message)"
        }
    }
    Write-Ckpt "STEP5E_SAN_USB_DONE ufsPinned=$afterVerified/$allNonBootCount sanPolicy=$activeSanPolicy usbOnlined=$usbOnlined noAutoMount=$noAutoMount"
} catch {
    $script:CriticalErrors++
    Set-RestrictiveSanFallback "STEP5E exception: $($_.Exception.Message)"
    Write-Ckpt "STEP5E_SAN_USB_ERR $($_.Exception.Message)"
    Write-Warning "[WARN][SAN] USB/SAN setup encountered an error (continuing after fallback check): $($_.Exception.Message)"
}

# 4f. Register unified bottom-right ShengControlCenter (WinUI 3) or fallback ShengSurfaceMode tray utility
#     (Display/scaling, Pro EQ/DSP, Per-game DXVK & zero-reboot OpenGL switcher, FPS HUD, Pen & Keyboard)
Write-Ckpt "STEP5F_SURFACE_MODE"
try {
    $ccDir = 'C:\WinSheng\tools\surface-mode-winui3'
    $ccExe = Join-Path $ccDir 'ShengControlCenter.exe'
    $smDir = 'C:\WinSheng\tools\surface-mode'
    $smSrc = Join-Path $smDir 'ShengSurfaceMode.cs'
    $smExe = Join-Path $smDir 'ShengSurfaceMode.exe'
    $smSha = Join-Path $smDir 'ShengSurfaceMode.cs.sha256'
    $smVbs = Join-Path $smDir 'Run-SurfaceMode.vbs'
    $smTask = 'Sheng M80p Surface Mode'

    if (Test-Path -LiteralPath $ccExe) {
        $existingTask = Get-ScheduledTask -TaskName $smTask -ErrorAction SilentlyContinue
        if ($existingTask -and $existingTask.State -eq 'Running') {
            Stop-ScheduledTask -TaskName $smTask -ErrorAction SilentlyContinue
        }
        Get-Process ShengSurfaceMode,ShengControlCenter -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Get-CimInstance Win32_Process -Filter "Name='PresentMon.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.ExecutablePath -like 'C:\WinSheng\*' } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        Start-Sleep -Milliseconds 300

        # Locale-independent BUILTIN\Users (S-1-5-32-545) with Highest RunLevel (zero-UAC)
        $usersGroup  = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')).Translate([System.Security.Principal.NTAccount]).Value
        $smTrigger   = New-ScheduledTaskTrigger -AtLogOn
        $smPrincipal = New-ScheduledTaskPrincipal -GroupId $usersGroup -RunLevel Highest
        $smAction    = New-ScheduledTaskAction -Execute $ccExe -WorkingDirectory $ccDir
        $smSettings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([timespan]::Zero) -MultipleInstances IgnoreNew -RestartInterval (New-TimeSpan -Minutes 1) -RestartCount 5
        Register-ScheduledTask -TaskName $smTask -Trigger $smTrigger -Action $smAction -Principal $smPrincipal -Settings $smSettings -Force -ErrorAction Stop | Out-Null
        Write-Host "[TRAY] Registered WinUI 3 Control Center logon task '$smTask' for $usersGroup -> $ccExe"
        Write-Ckpt "STEP5F_SURFACE_MODE_OK mode=winui3"
        if ($NoReboot -and (Get-Process explorer -ErrorAction SilentlyContinue)) {
            try {
                Start-ScheduledTask -TaskName $smTask -ErrorAction Stop
            } catch {
                $script:CriticalErrors++
                Write-Ckpt "STEP5F_SURFACE_MODE_START_ERR mode=winui3 $($_.Exception.Message)"
                Write-Warning "[WARN][TRAY] Failed starting Control Center task '$smTask': $($_.Exception.Message)"
            }
        }
    } elseif ((Test-Path -LiteralPath $smSrc) -or (Test-Path -LiteralPath $smExe)) {
        $needBuild = $false
        $srcHash = $null
        if (Test-Path -LiteralPath $smSrc) {
            $csListForHash = @(Get-ChildItem -LiteralPath $smDir -Filter '*.cs' | Sort-Object Name)
            $hashParts = @()
            foreach ($cf in $csListForHash) {
                $hashParts += ($cf.Name + ':' + (Get-FileHash -LiteralPath $cf.FullName -Algorithm SHA256).Hash)
            }
            $srcHash = ($hashParts -join ';') + ';arm64manifest_v1'
            $prevHash = if (Test-Path -LiteralPath $smSha) { (Get-Content -LiteralPath $smSha -Raw -ErrorAction SilentlyContinue).Trim() } else { '' }
            if ((-not (Test-Path -LiteralPath $smExe)) -or ($prevHash -ne $srcHash)) {
                $needBuild = $true
            }
        }

        if ($needBuild) {
            $csc = 'C:\Windows\Microsoft.NET\FrameworkArm64\v4.0.30319\csc.exe'
            if (-not (Test-Path -LiteralPath $csc)) {
                $csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
            }
            if (Test-Path -LiteralPath $csc) {
                $existingTask = Get-ScheduledTask -TaskName $smTask -ErrorAction SilentlyContinue
                if ($existingTask -and $existingTask.State -eq 'Running') {
                    Stop-ScheduledTask -TaskName $smTask -ErrorAction SilentlyContinue
                }
                Get-Process ShengSurfaceMode -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
                Start-Sleep -Milliseconds 300
                $tmpExe = Join-Path $smDir 'ShengSurfaceMode.new.exe'
                Remove-Item -LiteralPath $tmpExe -Force -ErrorAction SilentlyContinue
                $smManifest = Join-Path $smDir 'arm64-preferred.manifest'
                $smManifestXml = @(
                    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
                    '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">',
                    '  <assemblyIdentity version="1.0.0.0" name="Sheng.SurfaceMode.App"/>',
                    '  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v2">',
                    '    <security><requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">',
                    '      <requestedExecutionLevel level="asInvoker" uiAccess="false"/>',
                    '    </requestedPrivileges></security>',
                    '  </trustInfo>',
                    '  <asmv3:application><asmv3:windowsSettings xmlns="http://schemas.microsoft.com/SMI/2024/WindowsSettings">',
                    '    <supportedArchitectures>arm64 amd64</supportedArchitectures>',
                    '  </asmv3:windowsSettings></asmv3:application>',
                    '</assembly>'
                ) -join "`r`n"
                Set-Content -LiteralPath $smManifest -Value $smManifestXml -Encoding UTF8 -ErrorAction Stop
                $csFiles = @(Get-ChildItem -LiteralPath $smDir -Filter '*.cs' | Sort-Object Name | ForEach-Object { $_.FullName })
                if ($csFiles.Count -eq 0) { $csFiles = @($smSrc) }
                $cscOut = & $csc /nologo /platform:anycpu "/win32manifest:$smManifest" /target:winexe /codepage:65001 /reference:System.Windows.Forms.dll /reference:System.Drawing.dll "/out:$tmpExe" @csFiles 2>&1
                if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $tmpExe)) {
                    try {
                        Move-Item -LiteralPath $tmpExe -Destination $smExe -Force -ErrorAction Stop
                        Set-Content -LiteralPath $smSha -Value $srcHash -Encoding Ascii -NoNewline -ErrorAction Stop
                        Write-Host "[TRAY] Built unified ShengSurfaceMode.exe from source."
                    } catch {
                        $script:CriticalErrors++
                        Remove-Item -LiteralPath $tmpExe -Force -ErrorAction SilentlyContinue
                        Write-Warning "[WARN][TRAY] Failed replacing ShengSurfaceMode.exe (file locked?): $($_.Exception.Message)"
                    }
                } else {
                    $script:CriticalErrors++
                    Remove-Item -LiteralPath $tmpExe -Force -ErrorAction SilentlyContinue
                    Write-Warning "[WARN][TRAY] csc.exe build failed (rc=$LASTEXITCODE): $($cscOut -join ' ')"
                }
            } else {
                $script:CriticalErrors++
                Write-Warning "[WARN][TRAY] .NET csc.exe not found; cannot compile ShengSurfaceMode.cs"
            }
        }

        if (Test-Path -LiteralPath $smExe) {
            $vbsBody = @(
                'Option Explicit',
                'Dim shell, fso, exePath',
                'Set shell = CreateObject("WScript.Shell")',
                'Set fso = CreateObject("Scripting.FileSystemObject")',
                'exePath = fso.GetParentFolderName(WScript.ScriptFullName) & "\ShengSurfaceMode.exe"',
                'WScript.Quit shell.Run("""" & exePath & """", 0, True)'
            ) -join "`r`n"
            Set-Content -LiteralPath $smVbs -Value $vbsBody -Encoding Ascii -ErrorAction Stop

            # Locale-independent BUILTIN\Users (S-1-5-32-545) with Highest RunLevel (zero-UAC)
            # so posture switching (PNP0C60 + HKLM SlatePolicy) works directly from the tray menu.
            $usersGroup = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')).Translate([System.Security.Principal.NTAccount]).Value
            $smTrigger   = New-ScheduledTaskTrigger -AtLogOn
            $smPrincipal = New-ScheduledTaskPrincipal -GroupId $usersGroup -RunLevel Highest
            $smAction    = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\wscript.exe" -Argument "//B //Nologo `"$smVbs`""
            $smSettings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([timespan]::Zero) -MultipleInstances IgnoreNew -RestartInterval (New-TimeSpan -Minutes 1) -RestartCount 5
            Register-ScheduledTask -TaskName $smTask -Trigger $smTrigger -Action $smAction -Principal $smPrincipal -Settings $smSettings -Force -ErrorAction Stop | Out-Null
            Write-Host "[TRAY] Registered auto-start logon task '$smTask' for $usersGroup -> $smExe"
            Write-Ckpt "STEP5F_SURFACE_MODE_OK built=$needBuild"
            if ($NoReboot -and (Get-Process explorer -ErrorAction SilentlyContinue)) {
                try {
                    Start-ScheduledTask -TaskName $smTask -ErrorAction Stop
                } catch {
                    $script:CriticalErrors++
                    Write-Ckpt "STEP5F_SURFACE_MODE_START_ERR mode=legacy $($_.Exception.Message)"
                    Write-Warning "[WARN][TRAY] Failed starting Surface Mode task '$smTask': $($_.Exception.Message)"
                }
            }
        }
    } else {
        Write-Ckpt "STEP5F_SURFACE_MODE_SKIP"
    }
} catch {
    $script:CriticalErrors++
    Write-Ckpt "STEP5F_SURFACE_MODE_ERR $($_.Exception.Message)"
    Write-Warning "[WARN][TRAY] ShengSurfaceMode setup failed: $($_.Exception.Message)"
}

# 4f2. Build & auto-register Xiaomi Focus Pen (M80p) pairing, pressure bridge, side buttons, and dock tools
Write-Ckpt "STEP5F2_PEN_TOOLS"
try {
    $penDir = 'C:\WinSheng\tools\pen'
    if (Test-Path -LiteralPath $penDir) {
        $fwDir = 'C:\Windows\Microsoft.NET\FrameworkArm64\v4.0.30319'
        if (-not (Test-Path -LiteralPath (Join-Path $fwDir 'csc.exe'))) {
            $fwDir = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319'
        }
        $cscPen = Join-Path $fwDir 'csc.exe'
        $winMeta = 'C:\Windows\System32\WinMetadata'
        $penManifest = Join-Path $penDir 'arm64-preferred.manifest'
        $penManifestXml = @(
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
            '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">',
            '  <assemblyIdentity version="1.0.0.0" name="Sheng.M80p.App"/>',
            '  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v2">',
            '    <security><requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">',
            '      <requestedExecutionLevel level="asInvoker" uiAccess="false"/>',
            '    </requestedPrivileges></security>',
            '  </trustInfo>',
            '  <asmv3:application><asmv3:windowsSettings xmlns="http://schemas.microsoft.com/SMI/2024/WindowsSettings">',
            '    <supportedArchitectures>arm64 amd64</supportedArchitectures>',
            '  </asmv3:windowsSettings></asmv3:application>',
            '</assembly>'
        ) -join "`r`n"
        Set-Content -LiteralPath $penManifest -Value $penManifestXml -Encoding UTF8 -ErrorAction Stop

        $penBuildSpecs = @(
            @{
                Src = 'M80pPressureBridge.cs'
                Exe = 'M80pPressureBridge.exe'
                Args = @('/nologo', '/platform:anycpu', "/win32manifest:$penManifest", '/target:winexe')
            },
            @{
                Src = 'M80pPenButtons.cs'
                Exe = 'M80pPenButtons.exe'
                Args = @('/nologo', '/platform:anycpu', "/win32manifest:$penManifest", '/target:winexe', '/reference:System.Windows.Forms.dll')
            },
            @{
                Src = 'M80pPenDock.cs'
                Exe = 'M80pPenDock.exe'
                Args = @(
                    '/nologo', '/platform:anycpu', "/win32manifest:$penManifest", '/target:winexe', '/codepage:65001',
                    "/r:$fwDir\System.Runtime.dll",
                    "/r:$fwDir\System.Runtime.InteropServices.WindowsRuntime.dll",
                    "/r:$fwDir\System.Runtime.WindowsRuntime.dll",
                    "/r:$winMeta\Windows.Foundation.winmd",
                    "/r:$winMeta\Windows.Data.winmd",
                    "/r:$winMeta\Windows.UI.winmd",
                    "/r:$winMeta\Windows.Devices.winmd",
                    "/r:$winMeta\Windows.Storage.winmd"
                )
            },
            @{
                Src = 'FindFocusPen.cs'
                Exe = 'FindFocusPen.exe'
                Args = @(
                    '/nologo', '/platform:anycpu', "/win32manifest:$penManifest", '/codepage:65001', '/reference:System.Windows.Forms.dll',
                    "/r:$fwDir\System.Runtime.dll",
                    "/r:$fwDir\System.Runtime.InteropServices.WindowsRuntime.dll",
                    "/r:$fwDir\System.Runtime.WindowsRuntime.dll",
                    "/r:$winMeta\Windows.Foundation.winmd",
                    "/r:$winMeta\Windows.Devices.winmd"
                )
            },
            @{
                Src = 'ReadPenBattery.cs'
                Exe = 'ReadPenBattery.exe'
                Args = @(
                    '/nologo', '/platform:anycpu', "/win32manifest:$penManifest",
                    "/r:$fwDir\System.Runtime.dll",
                    "/r:$fwDir\System.Runtime.InteropServices.WindowsRuntime.dll",
                    "/r:$fwDir\System.Runtime.WindowsRuntime.dll",
                    "/r:$winMeta\Windows.Foundation.winmd",
                    "/r:$winMeta\Windows.Devices.winmd",
                    "/r:$winMeta\Windows.Storage.winmd"
                )
            }
        )

        $penBuilt = 0
        $penBuildErrors = 0
        foreach ($spec in $penBuildSpecs) {
            $srcPath = Join-Path $penDir $spec.Src
            $exePath = Join-Path $penDir $spec.Exe
            $shaPath = "$srcPath.sha256"
            $needPenBuild = $false
            $srcHash = $null
            if (Test-Path -LiteralPath $srcPath) {
                $srcHash = (Get-FileHash -LiteralPath $srcPath -Algorithm SHA256).Hash + ':arm64manifest_v1'
                $prevHash = if (Test-Path -LiteralPath $shaPath) { (Get-Content -LiteralPath $shaPath -Raw -ErrorAction SilentlyContinue).Trim() } else { '' }
                if ((-not (Test-Path -LiteralPath $exePath)) -or ($prevHash -ne $srcHash)) {
                    $needPenBuild = $true
                }
            } elseif (-not (Test-Path -LiteralPath $exePath)) {
                $penBuildErrors++
                Write-Warning "[ERROR][PEN] Missing both source $($spec.Src) and binary $($spec.Exe) in $penDir"
                continue
            }
            if ($needPenBuild -and (Test-Path -LiteralPath $cscPen)) {
                $procBase = [System.IO.Path]::GetFileNameWithoutExtension($spec.Exe)
                Get-Process -Name $procBase -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
                Start-Sleep -Milliseconds 150
                $tmpOut = "$exePath.new"
                Remove-Item -LiteralPath $tmpOut -Force -ErrorAction SilentlyContinue
                $cArgs = @($spec.Args) + @("/out:$tmpOut", $srcPath)
                $cOut = & $cscPen @cArgs 2>&1
                if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $tmpOut)) {
                    try {
                        Move-Item -LiteralPath $tmpOut -Destination $exePath -Force -ErrorAction Stop
                        Set-Content -LiteralPath $shaPath -Value $srcHash -Encoding Ascii -NoNewline -ErrorAction Stop
                        $penBuilt++
                        Write-Host "[PEN] Built $($spec.Exe) from source."
                    } catch {
                        $penBuildErrors++
                        Remove-Item -LiteralPath $tmpOut -Force -ErrorAction SilentlyContinue
                        Write-Warning "[WARN][PEN] Failed replacing $($spec.Exe) (file locked?): $($_.Exception.Message)"
                    }
                } else {
                    $penBuildErrors++
                    Remove-Item -LiteralPath $tmpOut -Force -ErrorAction SilentlyContinue
                    Write-Warning "[WARN][PEN] Failed to compile $($spec.Src) (rc=$LASTEXITCODE): $($cOut -join ' ')"
                }
            } elseif ($needPenBuild) {
                $penBuildErrors++
                Write-Warning "[WARN][PEN] csc.exe unavailable to compile $($spec.Src)"
            }
            if (-not (Test-Path -LiteralPath $exePath)) {
                $penBuildErrors++
                Write-Warning "[ERROR][PEN] Required Focus Pen binary missing after build stage: $exePath"
            }
        }
        if ($penBuildErrors -gt 0) {
            $script:CriticalErrors += $penBuildErrors
        }

        # Ensure M80pKeys Extension INF (side-button HID lower filter + late-pair BLE PM policy) is staged.
        # If an older manual install left M80pKeys pointing at System32\drivers\M80pKeys.sys, re-install the INF
        # so PnP migrates the service cleanly to DriverStore (%13%).
        $m80pInf = 'C:\WinSheng\drivers\M80pKeys\M80pKeys.inf'
        if ($script:CertTrustFailed) {
            Write-Warning "[ERROR][PEN] Skipping M80pKeys installation because certificate verification failed."
        } elseif (Test-Path -LiteralPath $m80pInf) {
            $m80pRc = 0
            $m80pOut = & pnputil /add-driver $m80pInf /install 2>&1
            $m80pRc = $LASTEXITCODE
            if ($m80pRc -notin @(0, 259, 3010)) {
                $script:CriticalErrors++
                Write-Warning ("[WARN][PEN] M80pKeys.inf install failed rc={0}: {1}" -f $m80pRc, (($m80pOut | Select-Object -First 3) -join ' | '))
            } else {
                if ($m80pRc -eq 3010) { $script:PendingFileReboot = $true }
                Write-Host "[PEN] Verified M80pKeys Extension INF (rc=$m80pRc)."
            }
        } else {
            $script:CriticalErrors++
            Write-Warning "[ERROR][PEN] Mandatory M80pKeys Extension INF missing at $m80pInf"
        }

        # Ensure silent VBS launcher exists
        $penVbs = Join-Path $penDir 'Run-PenTask.vbs'
        if (-not (Test-Path -LiteralPath $penVbs)) {
            $penVbsBody = @(
                'Set shell = CreateObject("WScript.Shell")',
                'command = "powershell.exe -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File """ & WScript.Arguments(0) & """"',
                'For i = 1 To WScript.Arguments.Count - 1',
                '    command = command & " " & WScript.Arguments(i)',
                'Next',
                'shell.Run command, 0, False'
            ) -join "`r`n"
            Set-Content -LiteralPath $penVbs -Value $penVbsBody -Encoding Ascii
        }

        # Ensure clickable Pair-FocusPen.bat + Start Menu shortcut so users always have a clear entry point
        $pairBat = Join-Path $penDir 'Pair-FocusPen.bat'
        $pairBatBody = @(
            '@echo off',
            'setlocal',
            'chcp 65001 >nul',
            'title Xiaomi Focus Pen Pairing (Sheng)',
            'echo ============================================================',
            'echo   Xiaomi Focus Pen (M80p) Bluetooth LE Pairing Utility',
            'echo ============================================================',
            'echo.',
            'if exist "%~dp0FindFocusPen.exe" (',
            '    "%~dp0FindFocusPen.exe" --select',
            ') else (',
            '    powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Pair-FocusPen.ps1"',
            ')',
            'echo.',
            'pause'
        ) -join "`r`n"
        Set-Content -LiteralPath $pairBat -Value $pairBatBody -Encoding Ascii

        try {
            $smPrograms = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs'
            if (Test-Path -LiteralPath $smPrograms) {
                $wsh = New-Object -ComObject WScript.Shell
                $lnk = $wsh.CreateShortcut((Join-Path $smPrograms 'Xiaomi Focus Pen Pairing.lnk'))
                $lnk.TargetPath = $pairBat
                $lnk.WorkingDirectory = $penDir
                $lnk.Description = 'Pair or reconnect Xiaomi Focus Pen (M80p) over Bluetooth LE'
                $lnk.Save()
            }
        } catch {
            Write-Warning "[WARN][PEN] Could not create Start Menu shortcut: $($_.Exception.Message)"
        }

        # Stop any legacy PowerShell/wscript polling pen watchers before registering direct WinExe tasks
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
            Where-Object {
                ($_.Name -eq 'powershell.exe' -or $_.Name -eq 'wscript.exe') -and
                ($_.CommandLine -match 'Watch-PenDock\.ps1|Start-PenBridge\.ps1|Start-PenButtons\.ps1|Run-PenTask\.vbs')
            } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

        # Register Focus Pen logon tasks for BUILTIN\Users (locale-independent S-1-5-32-545)
        # Launch zero-polling event-driven native ARM64 WinExes directly (no wscript/powershell hosts).
        $penUsersGroup = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')).Translate([System.Security.Principal.NTAccount]).Value
        $penTrigger    = New-ScheduledTaskTrigger -AtLogOn
        $penPrincipal  = New-ScheduledTaskPrincipal -GroupId $penUsersGroup -RunLevel Limited
        $penSettings   = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([timespan]::Zero) -MultipleInstances IgnoreNew -RestartInterval (New-TimeSpan -Minutes 1) -RestartCount 5

        $penTasks = @(
            @{ Name = 'Sheng M80p Pressure Bridge';       Exe = 'M80pPressureBridge.exe'; Args = '--watch' },
            @{ Name = 'Sheng M80p Pen Buttons';           Exe = 'M80pPenButtons.exe';     Args = '--watch' },
            @{ Name = 'Sheng M80p Pen Dock Notifications'; Exe = 'M80pPenDock.exe';        Args = '' }
        )
        $penRegistered = 0
        foreach ($pt in $penTasks) {
            $exeFull = Join-Path $penDir $pt.Exe
            if (Test-Path -LiteralPath $exeFull) {
                $act = if ([string]::IsNullOrWhiteSpace($pt.Args)) {
                    New-ScheduledTaskAction -Execute $exeFull
                } else {
                    New-ScheduledTaskAction -Execute $exeFull -Argument $pt.Args
                }
                Register-ScheduledTask -TaskName $pt.Name -Trigger $penTrigger -Action $act -Principal $penPrincipal -Settings $penSettings -Force -ErrorAction Stop | Out-Null
                $penRegistered++
                Write-Host "[PEN] Registered zero-polling auto-start task '$($pt.Name)' -> $exeFull $($pt.Args)"
                if ($NoReboot -and (Get-Process explorer -ErrorAction SilentlyContinue)) {
                    try {
                        Start-ScheduledTask -TaskName $pt.Name -ErrorAction Stop
                    } catch {
                        $script:CriticalErrors++
                        Write-Warning "[WARN][PEN] Failed starting scheduled task '$($pt.Name)': $($_.Exception.Message)"
                    }
                }
            }
        }
        if ($penRegistered -lt $penTasks.Count) {
            $script:CriticalErrors++
            Write-Warning "[WARN][PEN] Only $penRegistered/$($penTasks.Count) Focus Pen logon tasks registered!"
            Write-Ckpt "STEP5F2_PEN_TOOLS_WARN built=$penBuilt buildErrs=$penBuildErrors tasks=$penRegistered"
        } else {
            Write-Ckpt "STEP5F2_PEN_TOOLS_OK built=$penBuilt buildErrs=$penBuildErrors tasks=$penRegistered"
        }
    } else {
        $script:CriticalErrors++
        Write-Warning "[ERROR][PEN] Mandatory Focus Pen tools directory missing: $penDir"
        Write-Ckpt "STEP5F2_PEN_TOOLS_MISSING"
    }
} catch {
    $script:CriticalErrors++
    Write-Ckpt "STEP5F2_PEN_TOOLS_ERR $($_.Exception.Message)"
    Write-Warning "[WARN][PEN] Focus Pen tools setup failed (continuing): $($_.Exception.Message)"
}

# 5F3. Enable Windows 11 "Optimizations for windowed games" (SwapEffectUpgradeEnable=1) by default.
#      Respects existing explicit user preference (SwapEffectUpgradeEnable=0 or =1) if already set.
#      Applies to loaded interactive user hives and C:\Users\Default\NTUSER.DAT (for fresh installs).
Write-Ckpt "STEP5F3_WINDOWED_GAME_OPT"
try {
    function Set-WindowedGameOptDefault {
        param([Parameter(Mandatory)][string]$RegKeyPath)
        if (-not (Test-Path -LiteralPath $RegKeyPath)) {
            New-Item -Path $RegKeyPath -Force -ErrorAction Stop | Out-Null
        }
        $cur = (Get-ItemProperty -LiteralPath $RegKeyPath -Name 'DirectXUserGlobalSettings' -ErrorAction SilentlyContinue).DirectXUserGlobalSettings
        if ($null -eq $cur) { $cur = '' } else { $cur = [string]$cur }
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($raw in ($cur -split ';')) {
            $t = $raw.Trim()
            if ($t.Length -gt 0) {
                if ($t -match '^SwapEffectUpgradeEnable=') {
                    return $false
                }
                $parts.Add($t)
            }
        }
        $parts.Add('SwapEffectUpgradeEnable=1')
        $newVal = ($parts -join ';') + ';'
        New-ItemProperty -LiteralPath $RegKeyPath -Name 'DirectXUserGlobalSettings' -Value $newVal -PropertyType String -Force -ErrorAction Stop | Out-Null
        return $true
    }

    $wgoSubKey = 'Software\Microsoft\DirectX\UserGpuPreferences'
    $wgoApplied = 0

    # Current user hive (when running interactively / elevated via Update-OnTablet, not LocalSystem)
    try {
        $curSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if ($curSid -like 'S-1-5-21-*') {
            if (Set-WindowedGameOptDefault -RegKeyPath "HKCU:\$wgoSubKey") { $wgoApplied++ }
        }
    } catch {}

    # All loaded normal user hives under HKEY_USERS
    foreach ($uKey in (Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
        if ($uKey.PSChildName -like 'S-1-5-21-*' -and $uKey.PSChildName -notlike '*_Classes') {
            try {
                if (Set-WindowedGameOptDefault -RegKeyPath "Registry::HKEY_USERS\$($uKey.PSChildName)\$wgoSubKey") {
                    $wgoApplied++
                }
            } catch {}
        }
    }

    # Default user profile hive so newly created Windows accounts inherit SwapEffectUpgradeEnable=1
    $defNtUser = 'C:\Users\Default\NTUSER.DAT'
    if (Test-Path -LiteralPath $defNtUser) {
        $mountKey = 'HKU\WinShengDefaultHive'
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $loaded = $false
        try {
            & reg.exe load $mountKey $defNtUser 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $loaded = $true
                if (Set-WindowedGameOptDefault -RegKeyPath "Registry::HKEY_USERS\WinShengDefaultHive\$wgoSubKey") {
                    $wgoApplied++
                }
            }
        } finally {
            if ($loaded) {
                [GC]::Collect()
                [GC]::WaitForPendingFinalizers()
                & reg.exe unload $mountKey 2>&1 | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    Start-Sleep -Milliseconds 300
                    [GC]::Collect()
                    [GC]::WaitForPendingFinalizers()
                    & reg.exe unload $mountKey 2>&1 | Out-Null
                }
            }
            $ErrorActionPreference = $prevEap
        }
    }

    Write-Host "[GFX] Windowed Game Optimization default enabled (hives updated: $wgoApplied)"
    Write-Ckpt "STEP5F3_WINDOWED_GAME_OPT_OK applied=$wgoApplied"
} catch {
    Write-Ckpt "STEP5F3_WINDOWED_GAME_OPT_ERR $($_.Exception.Message)"
    Write-Warning "[WARN][GFX] Windowed Game Optimization default failed (continuing): $($_.Exception.Message)"
}

# 5G. FPC1553 fingerprint driver (WBDI) - mandatory release driver
Write-Ckpt "STEP5G_FPC"
try {
    $fpcDir = 'C:\WinSheng\drivers\FpcFingerprint'
    $fpcInf = Join-Path $fpcDir 'WinShengFpc.inf'
    if ($script:CertTrustFailed) { throw 'Skipping fingerprint driver installation because certificate verification failed.' }
    if (Test-Path -LiteralPath $fpcInf) {
        $fpcLog = Join-Path $LogDir 'winsheng_fpc.txt'
        $fpcErrors = 0
        $fpcCers = @(Get-ChildItem $fpcDir -Filter '*.cer' -ErrorAction SilentlyContinue)
        if ($fpcCers.Count -eq 0) {
            $fpcErrors++
            Write-Warning "[ERROR][FPC] No signing certificate (.cer) found in $fpcDir"
        }
        foreach ($fpcCer in $fpcCers) {
            try {
                [void](Add-CanonicalWinShengCertificate $fpcCer.FullName)
            } catch {
                $fpcErrors++
                Write-Warning "[ERROR][FPC] $($_.Exception.Message)"
            }
        }
        if ($fpcErrors -gt 0) { throw 'Fingerprint signing certificate verification failed.' }
        # Parse staged package DriverVer (e.g. 12/12/2026,1.0.49.0 -> [version]'1.0.49.0')
        $pkgFpcVer = $null
        try {
            $dvLine = Get-Content -LiteralPath $fpcInf -ErrorAction SilentlyContinue |
                Where-Object { $_ -match '^\s*DriverVer\s*=\s*[^,]+,\s*(\d+\.\d+\.\d+\.\d+)' } |
                Select-Object -First 1
            if ($dvLine -and ($dvLine -match ',\s*(\d+\.\d+\.\d+\.\d+)')) {
                $pkgFpcVer = [version]$Matches[1]
            }
        } catch {}

        # Stop WbioSrvc cleanly (no-op if not running) before pnputil / Engine DLL sync
        try {
            $wbio = Get-Service -Name 'WbioSrvc' -ErrorAction SilentlyContinue
            if ($wbio -and $wbio.Status -ne 'Stopped') {
                Stop-Service -Name 'WbioSrvc' -Force -ErrorAction SilentlyContinue
                Start-Sleep -Milliseconds 600
            }
            Get-CimInstance Win32_Service -Filter "Name='WbioSrvc'" -ErrorAction SilentlyContinue |
                Where-Object { $_.ProcessId -gt 0 } |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        } catch {}

        $fpcFw = Join-Path $fpcDir 'fpcsheng.elf'
        if (-not (Test-Path $fpcFw)) { $fpcFw = 'C:\WinSheng\firmware\fpcsheng.elf' }
        if (Test-Path $fpcFw) {
            $fpcFwRes = Install-ProtectedFile -Source $fpcFw -Destination 'C:\Windows\System32\drivers\fpcsheng.elf'
            if ($fpcFwRes.Status -eq 'Failed') {
                $fpcErrors++
                $script:FileUpdateErrors++
                Write-Warning "[ERROR][FPC] Failed installing fpcsheng.elf: $($fpcFwRes.Error)"
            } elseif ($fpcFwRes.Status -in @('ReplacedViaRename', 'ScheduledOnReboot')) {
                $script:PendingFileReboot = $true
            }
        } else {
            $fpcErrors++
            $script:FileUpdateErrors++
            Write-Warning "[ERROR][FPC] Missing required fingerprint firmware fpcsheng.elf!"
        }

        # Install/upgrade kernel driver via pnputil FIRST so PnP decides the active DriverVer
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & pnputil /add-driver $fpcInf /install *>> $fpcLog
            if ($LASTEXITCODE -notin @(0, 259, 3010)) {
                $fpcErrors++
                Write-Warning "[ERROR][FPC] pnputil /add-driver WinShengFpc.inf failed (rc=$LASTEXITCODE)"
            } elseif ($LASTEXITCODE -eq 3010) {
                $script:PendingFileReboot = $true
            }
            $fpcMk = Join-Path $fpcDir 'create_root_dev.ps1'
            if (Test-Path -LiteralPath $fpcMk) {
                & powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $fpcMk *>> $fpcLog
                if ($LASTEXITCODE -ne 0) {
                    $fpcErrors++
                    Write-Warning "[ERROR][FPC] create_root_dev.ps1 failed (rc=$LASTEXITCODE)"
                }
                & pnputil /add-driver $fpcInf /install *>> $fpcLog
                if ($LASTEXITCODE -notin @(0, 259, 3010)) {
                    $fpcErrors++
                    Write-Warning "[ERROR][FPC] pnputil /add-driver WinShengFpc.inf (post-root-dev) failed (rc=$LASTEXITCODE)"
                } elseif ($LASTEXITCODE -eq 3010) {
                    $script:PendingFileReboot = $true
                }
            } else {
                $fpcErrors++
                Write-Warning "[ERROR][FPC] Missing required helper script: $fpcMk"
            }
        } finally {
            $ErrorActionPreference = $prevEap
        }

        # Guard Engine DLL copy against downgrading below the active installed kernel driver version
        # (prevents IOCTL struct size mismatch 0x8007007A when an older package runs on a newer driver).
        $instFpcVer = $null
        try {
            $fpcDev = Get-PnpDevice -ErrorAction SilentlyContinue |
                Where-Object { $_.HardwareID -contains 'ROOT\SHENG_FPC' } |
                Select-Object -First 1
            if ($fpcDev) {
                $verProp = (Get-PnpDeviceProperty -InstanceId $fpcDev.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
                if ($verProp -and ($verProp -match '^\d+\.\d+\.\d+\.\d+$')) {
                    $instFpcVer = [version]$verProp
                }
            }
        } catch {}

        $engSrc = Join-Path $fpcDir 'WinShengFpcEngine.dll'
        $engDstDir = 'C:\Windows\System32\WinBioPlugins'
        $engDst = Join-Path $engDstDir 'WinShengFpcEngine.dll'
        $skipEngineOverwrite = ($null -ne $instFpcVer) -and ($null -ne $pkgFpcVer) -and ($instFpcVer -gt $pkgFpcVer) -and (Test-Path -LiteralPath $engDst)
        if ($skipEngineOverwrite) {
            Add-Content -Path $fpcLog -Value ("[FPC] Installed driver v$instFpcVer > staged package v$pkgFpcVer; preserving existing WinShengFpcEngine.dll to avoid IOCTL ABI mismatch.") -ErrorAction SilentlyContinue
        } elseif (Test-Path -LiteralPath $engSrc) {
            $engRes = Install-ProtectedFile -Source $engSrc -Destination $engDst
            if ($engRes.Status -eq 'Failed') {
                $fpcErrors++
                $script:FileUpdateErrors++
                Write-Warning "[ERROR][FPC] Failed installing WinShengFpcEngine.dll: $($engRes.Error)"
            } elseif ($engRes.Status -in @('ReplacedViaRename', 'ScheduledOnReboot')) {
                $script:PendingFileReboot = $true
            }
        } else {
            $fpcErrors++
            $script:FileUpdateErrors++
            Write-Warning "[ERROR][FPC] Missing required WinShengFpcEngine.dll at $engSrc"
        }
        try {
            $wbioSvc = Get-Service -Name 'WbioSrvc' -ErrorAction Stop
            Start-Service -Name 'WbioSrvc' -ErrorAction Stop
            $wbioAfter = Get-Service -Name 'WbioSrvc' -ErrorAction Stop
            Add-Content -Path $fpcLog -Value ("WbioSrvc status: " + $wbioAfter.Status) -ErrorAction SilentlyContinue
            if ($wbioAfter.Status -ne 'Running') {
                $fpcErrors++
                Write-Warning "[ERROR][FPC] WbioSrvc did not reach Running state (status=$($wbioAfter.Status))"
            }
        } catch {
            $fpcErrors++
            Write-Warning "[ERROR][FPC] Failed restarting WbioSrvc: $($_.Exception.Message)"
        }
        if ($fpcErrors -gt 0) {
            $script:CriticalErrors += $fpcErrors
            Write-Ckpt "STEP5G_FPC_WARN errs=$fpcErrors"
        } else {
            Write-Ckpt "STEP5G_FPC_OK"
        }
    } else {
        $script:CriticalErrors++
        Write-Warning "[ERROR][FPC] Mandatory fingerprint INF missing at $fpcInf"
        Write-Ckpt "STEP5G_FPC_MISSING"
    }
} catch {
    $script:CriticalErrors++
    Write-Ckpt "STEP5G_FPC_ERR $($_.Exception.Message)"
    Write-Warning "[WARN][FPC] fingerprint driver install failed (continuing): $($_.Exception.Message)"
}

# 5. Collect full PnP, GPU, Audio, Input, and Perf telemetry
Write-Ckpt "STEP6_TELEMETRY"
Get-PnpDevice | Select-Object Status, Class, FriendlyName, InstanceId, Problem | Export-Csv "$LogDir\pnp_devices.csv" -NoTypeInformation
pnputil /enum-devices /problem | Out-File "$LogDir\pnp_problems.txt"
Get-CimInstance Win32_VideoController | Format-List Name,DriverVersion,AdapterRAM,CurrentHorizontalResolution,CurrentVerticalResolution,CurrentRefreshRate | Out-File "$LogDir\gpu_info.txt"
Get-CimInstance Win32_SoundDevice | Format-List Name,Status | Out-File "$LogDir\audio_info.txt"
Write-Ckpt "STEP7_GPUVERIFY"
if (Test-Path -LiteralPath 'C:\WinSheng\tools\WinShengGpuVerify.exe') {
    $gpuVerifyRc = -1
    try {
        $global:LASTEXITCODE = 0
        & 'C:\WinSheng\tools\WinShengGpuVerify.exe'
        $gpuVerifyRc = [int]$LASTEXITCODE
    } catch {
        $gpuVerifyRc = -1
        Write-Warning "[ERROR][GPU] Launching WinShengGpuVerify.exe threw: $($_.Exception.Message)"
    }
    Write-Ckpt "STEP7B_GPUVERIFY_RC=$gpuVerifyRc"
    if (Test-Path -LiteralPath 'C:\Users\Public\gpu_verify.log') {
        Copy-Item 'C:\Users\Public\gpu_verify.log' "$LogDir\gpu_verify.txt" -Force -ErrorAction SilentlyContinue
    }
    if ($gpuVerifyRc -ne 0) {
        $script:CriticalErrors++
        Write-Warning "[ERROR][GPU] WinShengGpuVerify.exe reported failure (rc=$gpuVerifyRc); inspect $LogDir\gpu_verify.txt."
    }
} else {
    $script:CriticalErrors++
    Write-Ckpt "STEP7B_GPUVERIFY_MISSING"
    Write-Warning "[ERROR][GPU] Mandatory C:\WinSheng\tools\WinShengGpuVerify.exe is missing."
}
Write-Ckpt "STEP8_COPYLOGS"
foreach ($lf in @(
    'adreno740.log','adreno740_d3d12.log','gpu_verify.log','sm8550_perf.log','qcom_audio.log',
    'winsheng_kbd.log','winsheng_touch.log','winsheng_sensors.log','winsheng_usb.log',
    'winsheng_iris.log','winsheng_cam.log','winsheng_bt.log','winsheng_keys.log','winsheng_pwr.log',
    'winsheng_fpc.log','winsheng_eng.log','wcn7850_pm_fix.log'
)) {
    $srcLog = Join-Path 'C:\Users\Public' $lf
    if (Test-Path $srcLog) { Copy-Item $srcLog (Join-Path $LogDir $lf) -Force -ErrorAction SilentlyContinue }
}

if ($script:PendingFileReboot) {
    Write-Host "[INFO] One or more in-use system binaries were replaced/scheduled; reboot is required for running processes (dwm.exe/explorer.exe) to load the updated binaries."
}
if ($script:FileUpdateErrors -gt 0) {
    Write-Warning "[WARN] WinShengInit completed with $($script:FileUpdateErrors) file update error(s); check $InitLog."
}
# Final disarm & pending-flag cleanup BEFORE persisting structured result JSON so disarm failures are reflected!
foreach ($roName in @('!WinShengDriverUpdate', 'WinShengDriverUpdate', '!WinShengTelemetry')) {
    $roPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    if ($null -ne (Get-ItemProperty -LiteralPath $roPath -Name $roName -ErrorAction SilentlyContinue)) {
        try {
            Remove-ItemProperty -LiteralPath $roPath -Name $roName -ErrorAction Stop
        } catch {
            $script:CriticalErrors++
            Write-Ckpt "STEP9_DISARM_ERR RunOnce=$roName $($_.Exception.Message)"
        }
    }
}
if (-not $RunAsSystemInternal) {
    $inlineDisarm = Unregister-SystemTaskStrict 'WinShengInitSystem'
    if (-not $inlineDisarm.Ok) {
        $script:CriticalErrors++
        Write-Ckpt "STEP9_DISARM_ERR Task=WinShengInitSystem $($inlineDisarm.Error)"
    }
}
# Abort before writing RunResultFile if parent already canceled this RunId.
# Note: init_pending.flag is NEVER cleared before authoritative completion (result persistence + task disarm) succeeds.
if ($RunAsSystemInternal -and (Test-RunCanceled $RunId $CancelRunFile)) {
    Write-Ckpt "STEP9_ABORTED_BY_PARENT_TIMEOUT runId=$RunId"
    Stop-Transcript
    Release-InitSyncLocks
    exit 1460
}

$initExitCode = if ($script:CriticalErrors -gt 0 -or $script:FileUpdateErrors -gt 0) { 1 } else { 0 }
Write-Host "=== WinSheng Unattended Init Complete (rc=$initExitCode, fileErrs=$($script:FileUpdateErrors), critErrs=$($script:CriticalErrors)) ==="
Stop-Transcript
Write-Ckpt "STEP9_DONE rc=$initExitCode errs=$($script:FileUpdateErrors) critErrs=$($script:CriticalErrors) pendingReboot=$($script:PendingFileReboot) sanPolicy=$($script:ActiveSanPolicy)"

# 6. Persist structured result FIRST, THEN mirror telemetry (including fresh init_last_result.json) to WINSTAGE.
#    When running as delegated SYSTEM child (-RunAsSystemInternal), ONLY write RunResultFile (never touch
#    ResultJson directly so a surviving timed-out child can NEVER overwrite the parent's authoritative result!).
if ($RunAsSystemInternal) {
    if (Test-RunCanceled $RunId $CancelRunFile) {
        Write-Ckpt "STEP9_ABORTED_BY_PARENT_TIMEOUT runId=$RunId"
        Release-InitSyncLocks
        exit 1460
    }
    try {
        $resPayload = [ordered]@{
            RunId          = $RunId
            Timestamp      = (Get-Date -Format 's')
            ExitCode       = $initExitCode
            FileErrors     = $script:FileUpdateErrors
            CriticalErrors = $script:CriticalErrors
            PendingReboot  = [bool]$script:PendingFileReboot
            SanPolicy      = $script:ActiveSanPolicy
            UfsPinned      = $script:UfsPinnedSummary
        } | ConvertTo-Json -Depth 3
        Set-Content -LiteralPath $RunResultFile -Value $resPayload -Encoding UTF8 -ErrorAction Stop
    } catch {
        Write-Ckpt "STEP9_RESULT_WRITE_ERR $($_.Exception.Message)"
        if ($initExitCode -eq 0) { $initExitCode = 1 }
        Remove-Item -LiteralPath $RunResultFile -Force -ErrorAction SilentlyContinue
    }
    Release-InitSyncLocks
    exit $initExitCode
}

# Direct (non-delegated) execution: persist ResultJson FIRST, then mirror $LogDir\* to WINSTAGE so WINSTAGE
# always receives the freshly persisted init_last_result.json.
try {
    $resPayload = [ordered]@{
        RunId          = $RunId
        Timestamp      = (Get-Date -Format 's')
        ExitCode       = $initExitCode
        FileErrors     = $script:FileUpdateErrors
        CriticalErrors = $script:CriticalErrors
        PendingReboot  = [bool]$script:PendingFileReboot
        SanPolicy      = $script:ActiveSanPolicy
        UfsPinned      = $script:UfsPinnedSummary
    } | ConvertTo-Json -Depth 3
    Set-Content -LiteralPath $ResultJson -Value $resPayload -Encoding UTF8 -ErrorAction Stop
} catch {
    Write-Ckpt "STEP9_RESULT_WRITE_ERR $($_.Exception.Message)"
    if ($initExitCode -eq 0) { $initExitCode = 1 }
    Write-FailureResultStrict $ResultJson $RunId $initExitCode $script:FileUpdateErrors ($script:CriticalErrors + 1) ([bool]$script:PendingFileReboot) $script:ActiveSanPolicy $script:UfsPinnedSummary | Out-Null
}
if ($initExitCode -eq 0) {
    try {
        Remove-PendingFlagStrict
    } catch {
        $script:CriticalErrors++
        $initExitCode = 1
        Write-Ckpt "STEP9_PENDING_RM_ERR $($_.Exception.Message)"
        Write-FailureResultStrict $ResultJson $RunId $initExitCode $script:FileUpdateErrors $script:CriticalErrors ([bool]$script:PendingFileReboot) $script:ActiveSanPolicy $script:UfsPinnedSummary | Out-Null
    }
}

$stageDrv = Mirror-InitLogsToWinstage
$runStress = $false
if (-not $NoReboot -and $initExitCode -eq 0) {
    if ($stageDrv -and (Test-Path "$stageDrv\winsheng_e2e_stress.flag")) {
        Remove-Item "$stageDrv\winsheng_e2e_stress.flag" -Force -ErrorAction SilentlyContinue
        $runStress = $true
    }
    if (Test-Path 'C:\WinSheng\winsheng_e2e_stress.flag') {
        Remove-Item 'C:\WinSheng\winsheng_e2e_stress.flag' -Force -ErrorAction SilentlyContinue
        $runStress = $true
    }
}

Release-InitSyncLocks

if ($NoReboot -or $initExitCode -ne 0) {
    if ($initExitCode -ne 0 -and -not $NoReboot) {
        Write-Ckpt "STEP10_SKIP_REBOOT_ON_ERR rc=$initExitCode"
        Write-Warning "[WARN] Suppressing automatic reboot because WinShengInit reported errors (rc=$initExitCode); inspect $LogDir."
    }
    exit $initExitCode
} elseif ($runStress) {
    if (Test-Path 'C:\WinSheng\WinShengStress.ps1') {
        & 'C:\WinSheng\WinShengStress.ps1' -SoakSeconds 120 -RebootWhenDone
    } else {
        Write-Ckpt "STEP10_REBOOT_STRESS"
        & shutdown /r /t 3 /f | Out-Null
    }
} else {
    Write-Ckpt "STEP10_REBOOT"
    Write-Host "[REBOOT] Rebooting device in 5s so WCN7850 Wi-Fi PCIe/DMA, USB3, and driver settings take effect..."
    & shutdown /r /t 5 /f /c 'WinSheng: Applying Wi-Fi PCIe/DMA, USB3, and driver settings' | Out-Null
}
exit $initExitCode
