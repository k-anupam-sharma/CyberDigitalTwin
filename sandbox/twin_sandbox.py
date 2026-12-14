"""Digital Twin / Sandbox analyzer with static inspection and automated Windows Sandbox testing."""

import json
import math
import shutil
import subprocess
import tempfile
import threading
import time
import zipfile
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from sandbox.storage import SandboxStorage

# High-confidence malicious or script-obfuscation indicators
HIGH_RISK_INDICATORS = [
    b"Invoke-Expression",
    b"FromBase64String",
    b"powershell -enc",
    b"WriteProcessMemory",
    b"CreateRemoteThread",
    b"CurrentVersion\\Run",
]

# Common Windows API / shell strings frequently present in legitimate installers and compiled binaries
COMMON_INDICATORS = [
    b"VirtualAlloc",
    b"IsDebuggerPresent",
    b"RegSetValue",
    b"cmd.exe /c",
]

SUSPICIOUS_INDICATORS = HIGH_RISK_INDICATORS + COMMON_INDICATORS

ARCHIVE_EXTENSIONS = {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".zip"}
BINARY_EXEC_EXTENSIONS = {".exe", ".dll", ".scr", ".msi", ".sys"}
RUNNABLE_WSB_EXTENSIONS = {".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr"}
EMBEDDED_RISK_EXTS = (".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".scr")

ProgressCallback = Callable[[str, str, str], None]

WSB_RUNNER_PS1 = r"""
$ErrorActionPreference = "Continue"
$ExchangeDir = "C:\Users\WDAGUtilityAccount\Desktop\SandboxExchange"
$SampleRoot  = "C:\Users\WDAGUtilityAccount\Desktop\Sample"
$ResultPath  = Join-Path $ExchangeDir "result.json"
$DoneFlag    = Join-Path $ExchangeDir "done.flag"
$StatusPath  = Join-Path $ExchangeDir "status.txt"
$LogPath     = Join-Path $ExchangeDir "sandbox.log"

function Set-LiveStatus([string]$msg) {
    try { Set-Content -Path $StatusPath -Value $msg -Encoding UTF8 } catch {}
}

try { Start-Transcript -Path $LogPath -Force | Out-Null } catch {}
Set-LiveStatus "Sandbox booted - initializing test runner..."

$highRisk   = New-Object System.Collections.Generic.List[string]
$mediumRisk = New-Object System.Collections.Generic.List[string]
$infoNotes  = New-Object System.Collections.Generic.List[string]
$spawnedProcs = New-Object System.Collections.Generic.List[hashtable]
$netAttempts  = New-Object System.Collections.Generic.List[string]
$regChanges   = New-Object System.Collections.Generic.List[string]
$droppedFiles = New-Object System.Collections.Generic.List[string]
$canaryIntact = $true
$exitCode = $null
$stillRunning = $false
$launchError = $null
$sw = [System.Diagnostics.Stopwatch]::StartNew()

function Get-RunKeysSnapshot {
    $snap = @{}
    $paths = @(
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    )
    foreach ($rp in $paths) {
        if (Test-Path $rp) {
            try {
                $props = Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -notin @("PSPath","PSParentPath","PSChildName","PSDrive","PSProvider")) {
                        $snap["$rp\$($p.Name)"] = [string]$p.Value
                    }
                }
            } catch {}
        }
    }
    return $snap
}

function Get-RiskyFilesSnapshot {
    $files = @{}
    $roots = @(
        "C:\Users\Public",
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
    )
    $exts = @(".exe",".dll",".ps1",".bat",".cmd",".vbs",".js",".scr",".msi")
    foreach ($root in $roots) {
        if (Test-Path $root) {
            try {
                Get-ChildItem -Path $root -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
                    if ($exts -contains $_.Extension.ToLower()) {
                        $files[$_.FullName] = $_.Length
                    }
                }
            } catch {}
        }
    }
    return $files
}

try {
    $job = Get-Content -Path (Join-Path $ExchangeDir "job.json") -Raw | ConvertFrom-Json
    $fileName = [string]$job.file_name
    $obsSeconds = [int]$job.observation_seconds
    if ($obsSeconds -lt 5) { $obsSeconds = 15 }

    $srcFile = Join-Path $SampleRoot $fileName
    $workDir = "C:\SandboxWork"
    New-Item -ItemType Directory -Path $workDir -Force | Out-Null
    $workFile = Join-Path $workDir $fileName
    Copy-Item -Path $srcFile -Destination $workFile -Force

    # 1. Plant canary files for ransomware/wiper detection
    Set-LiveStatus "Planting canary files & capturing baseline..."
    $canaries = @{
        "C:\Users\WDAGUtilityAccount\Documents\canary_notes.txt" = "Confidential project budget Q4 2026 - do not modify."
        "C:\Users\WDAGUtilityAccount\Desktop\canary_readme.txt"  = "Important personal archive notes 12345."
    }
    $canaryHashes = @{}
    foreach ($cPath in $canaries.Keys) {
        $parent = Split-Path $cPath -Parent
        if (-not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
        Set-Content -Path $cPath -Value $canaries[$cPath] -Encoding UTF8
        $canaryHashes[$cPath] = (Get-FileHash -Path $cPath -Algorithm SHA256).Hash
    }

    # 2. Capture pre-execution baseline
    $basePids = @{}
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { $basePids[[int]$_.ProcessId] = $true }
    $baseRunKeys = Get-RunKeysSnapshot
    $baseTasks = @{}
    try {
        Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object { $baseTasks["$($_.TaskPath)$($_.TaskName)"] = $true }
    } catch {}
    $baseFiles = Get-RiskyFilesSnapshot
    $baseDefenderCount = 0
    try { $baseDefenderCount = @(Get-MpThreatDetection -ErrorAction SilentlyContinue).Count } catch {}

    # 3. Execute sample inside isolated sandbox
    Set-LiveStatus "Launching $fileName inside Windows Sandbox..."
    $ext = [System.IO.Path]::GetExtension($workFile).ToLower()
    $proc = $null
    try {
        switch ($ext) {
            ".msi" {
                $proc = Start-Process -FilePath "msiexec.exe" -ArgumentList @("/i", "`"$workFile`"", "/qn", "/norestart") -PassThru -ErrorAction Stop
            }
            ".ps1" {
                $proc = Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$workFile`"") -PassThru -ErrorAction Stop
            }
            ".bat" {
                $proc = Start-Process -FilePath "cmd.exe" -ArgumentList @("/c", "`"$workFile`"") -PassThru -ErrorAction Stop
            }
            ".cmd" {
                $proc = Start-Process -FilePath "cmd.exe" -ArgumentList @("/c", "`"$workFile`"") -PassThru -ErrorAction Stop
            }
            ".vbs" {
                $proc = Start-Process -FilePath "wscript.exe" -ArgumentList @("`"$workFile`"") -PassThru -ErrorAction Stop
            }
            ".js" {
                $proc = Start-Process -FilePath "wscript.exe" -ArgumentList @("`"$workFile`"") -PassThru -ErrorAction Stop
            }
            default {
                $proc = Start-Process -FilePath $workFile -WorkingDirectory $workDir -PassThru -ErrorAction Stop
            }
        }
        $infoNotes.Add("Launched $fileName (PID $($proc.Id)) inside Windows Sandbox")
    } catch {
        $launchError = $_.Exception.Message
        $mediumRisk.Add("Process failed to launch cleanly: $launchError")
    }

    # 4. Observe processes and network attempts
    $seenNewPids = @{}
    $seenNet = @{}
    $exitedAt = $null
    for ($i = 0; $i -lt $obsSeconds; $i++) {
        Set-LiveStatus "Monitoring runtime behavior ($($i + 1)/$($obsSeconds)s)..."
        Start-Sleep -Seconds 1
        try {
            $procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue
            foreach ($p in $procs) {
                $pidInt = [int]$p.ProcessId
                if (-not $basePids.ContainsKey($pidInt) -and -not $seenNewPids.ContainsKey($pidInt)) {
                    $seenNewPids[$pidInt] = $true
                    $cmdLine = [string]$p.CommandLine
                    $pName = [string]$p.Name
                    $spawnedProcs.Add(@{ pid = $pidInt; name = $pName; command_line = $cmdLine })

                    $cmdLow = $cmdLine.ToLower()
                    $nameLow = $pName.ToLower()
                    if ($nameLow -in @("powershell.exe","pwsh.exe") -and ($cmdLow -match "-enc|-encodedcommand|frombase64string|invoke-expression|downloadstring|-w hidden|-windowstyle hidden")) {
                        if ($ext -ne ".ps1" -or $cmdLow -match "-enc|frombase64string|downloadstring|-w hidden") {
                            $highRisk.Add("Obfuscated or hidden PowerShell spawned: $cmdLine")
                        }
                    } elseif ($nameLow -in @("vssadmin.exe","wbadmin.exe","bcdedit.exe") -and ($cmdLow -match "delete|recoveryenabled")) {
                        $highRisk.Add("Shadow copy / recovery tampering command: $cmdLine")
                    } elseif ($nameLow -in @("mshta.exe","certutil.exe","bitsadmin.exe")) {
                        $highRisk.Add("High-risk LOLBin spawned: $pName ($cmdLine)")
                    } elseif ($nameLow -in @("wscript.exe","cscript.exe") -and ($ext -notin @(".vbs",".js"))) {
                        $mediumRisk.Add("Script host spawned by binary: $cmdLine")
                    } elseif ($nameLow -eq "schtasks.exe" -and $cmdLow -match "/create") {
                        $mediumRisk.Add("Scheduled task creation attempted: $cmdLine")
                    }
                }
            }
        } catch {}

        try {
            $conns = Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object {
                $_.RemoteAddress -and $_.RemoteAddress -notin @("0.0.0.0","::","127.0.0.1","::1") -and $_.OwningProcess -and (-not $basePids.ContainsKey([int]$_.OwningProcess))
            }
            foreach ($c in $conns) {
                $key = "$($c.RemoteAddress):$($c.RemotePort)"
                if (-not $seenNet.ContainsKey($key)) {
                    $seenNet[$key] = $true
                    $netAttempts.Add($key)
                }
            }
        } catch {}

        if ($proc -and $proc.HasExited) {
            if (-not $exitedAt) { $exitedAt = $i }
            if (($i - $exitedAt) -ge 3) { break }
        }
    }

    if ($proc) {
        $proc.Refresh()
        if ($proc.HasExited) {
            $exitCode = $proc.ExitCode
            $infoNotes.Add("Process exited with code $exitCode")
        } else {
            $stillRunning = $true
            $infoNotes.Add("Application/installer remained running (typical for interactive GUI installers)")
            try { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } catch {}
        }
    }

    # 5. Post-execution diffs
    Set-LiveStatus "Checking canary integrity & persistence diffs..."
    foreach ($cPath in $canaries.Keys) {
        if (-not (Test-Path $cPath)) {
            $canaryIntact = $false
            $highRisk.Add("Canary file deleted: $cPath")
        } else {
            $curHash = (Get-FileHash -Path $cPath -Algorithm SHA256).Hash
            if ($curHash -ne $canaryHashes[$cPath]) {
                $canaryIntact = $false
                $highRisk.Add("Canary file modified/encrypted: $cPath")
            }
        }
    }

    $postRunKeys = Get-RunKeysSnapshot
    foreach ($k in $postRunKeys.Keys) {
        if (-not $baseRunKeys.ContainsKey($k) -or $baseRunKeys[$k] -ne $postRunKeys[$k]) {
            $val = $postRunKeys[$k]
            $regChanges.Add("$k = $val")
            if ($val.ToLower() -match "\\temp\\|\\users\\public\\|powershell|cmd\.exe|wscript|mshta") {
                $highRisk.Add("Suspicious startup persistence added: $k -> $val")
            } else {
                $infoNotes.Add("Startup entry added: $k")
            }
        }
    }

    try {
        Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
            $tk = "$($_.TaskPath)$($_.TaskName)"
            if (-not $baseTasks.ContainsKey($tk)) {
                $regChanges.Add("ScheduledTask: $tk")
                $mediumRisk.Add("New scheduled task created: $tk")
            }
        }
    } catch {}

    $postFiles = Get-RiskyFilesSnapshot
    foreach ($f in $postFiles.Keys) {
        if (-not $baseFiles.ContainsKey($f)) {
            $droppedFiles.Add($f)
            if ($f.ToLower() -match "\\startup\\|\\users\\public\\") {
                $highRisk.Add("Dropped executable/script in sensitive location: $f")
            } else {
                $mediumRisk.Add("Dropped executable/script: $f")
            }
        }
    }

    try {
        $postDefenderCount = @(Get-MpThreatDetection -ErrorAction SilentlyContinue).Count
        if ($postDefenderCount -gt $baseDefenderCount) {
            $highRisk.Add("Windows Defender flagged a threat during execution")
        }
    } catch {}

    if ($netAttempts.Count -gt 0) {
        $infoNotes.Add("Attempted outbound network connections (blocked by isolated sandbox): $($netAttempts -join ', ')")
    }

    # 6. Determine dynamic verdict
    if ($highRisk.Count -gt 0) {
        $verdict = "UNSAFE"
    } elseif ($mediumRisk.Count -gt 0) {
        $verdict = "SUSPICIOUS"
    } else {
        $verdict = "SAFE"
    }
    Set-LiveStatus "Completed dynamic test: $verdict"
} catch {
    $verdict = "SUSPICIOUS"
    $mediumRisk.Add("Sandbox test runner error: $($_.Exception.Message)")
} finally {
    $sw.Stop()
    $result = @{
        verdict = $verdict
        high_risk_findings = @($highRisk)
        medium_risk_findings = @($mediumRisk)
        info_notes = @($infoNotes)
        spawned_processes = @($spawnedProcs)
        registry_changes = @($regChanges)
        dropped_files = @($droppedFiles)
        network_attempts = @($netAttempts)
        canary_intact = $canaryIntact
        exit_code = $exitCode
        process_still_running = $stillRunning
        launch_error = $launchError
        duration_seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    }
    $result | ConvertTo-Json -Depth 5 | Set-Content -Path $ResultPath -Encoding UTF8
    Set-Content -Path $DoneFlag -Value "done" -Encoding ASCII
    try { Stop-Transcript | Out-Null } catch {}
}
"""


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def windows_sandbox_available() -> bool:
    return shutil.which("WindowsSandbox") is not None


def _build_wsb_xml(sample_folder: Path, exchange_folder: Path) -> str:
    sample_xml = xml_escape(str(sample_folder.resolve()))
    exchange_xml = xml_escape(str(exchange_folder.resolve()))
    return (
        "<Configuration>\n"
        "  <Networking>Disable</Networking>\n"
        "  <MappedFolders>\n"
        "    <MappedFolder>\n"
        f"      <HostFolder>{sample_xml}</HostFolder>\n"
        "      <SandboxFolder>C:\\Users\\WDAGUtilityAccount\\Desktop\\Sample</SandboxFolder>\n"
        "      <ReadOnly>true</ReadOnly>\n"
        "    </MappedFolder>\n"
        "    <MappedFolder>\n"
        f"      <HostFolder>{exchange_xml}</HostFolder>\n"
        "      <SandboxFolder>C:\\Users\\WDAGUtilityAccount\\Desktop\\SandboxExchange</SandboxFolder>\n"
        "      <ReadOnly>false</ReadOnly>\n"
        "    </MappedFolder>\n"
        "  </MappedFolders>\n"
        "  <LogonCommand>\n"
        "    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File "
        "C:\\Users\\WDAGUtilityAccount\\Desktop\\SandboxExchange\\run_test.ps1</Command>\n"
        "  </LogonCommand>\n"
        "</Configuration>\n"
    )


_WSB_LOCK = threading.Lock()


def _active_wsb_processes() -> list[str]:
    """Return names of any currently running Windows Sandbox host processes."""
    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-Process WindowsSandboxClient,WindowsSandboxServer,WindowsSandboxRemoteSession -ErrorAction SilentlyContinue).ProcessName",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    except Exception:
        return []


def run_windows_sandbox_test(
    file_path: Path,
    timeout_seconds: int = 120,
    observation_seconds: int = 15,
    auto_close: bool = True,
    progress_cb: ProgressCallback | None = None,
) -> dict[str, Any]:
    """
    Launch Windows Sandbox with an automated PowerShell behavior test runner,
    wait for dynamic test results, and return the parsed behavioral report.
    """
    wsb_exe = shutil.which("WindowsSandbox")
    if not wsb_exe:
        return {"launched": False, "error": "Windows Sandbox is not installed."}

    def _emit(stage: str, text: str, state: str = "active") -> None:
        if progress_cb:
            progress_cb(stage, text, state)

    with _WSB_LOCK:
        # Windows Sandbox allows only one active session at a time; wait briefly if one is closing.
        for _ in range(10):
            if not _active_wsb_processes():
                break
            _emit("detail", "Waiting for previous Windows Sandbox session to close...", "active")
            time.sleep(1.0)
        active = _active_wsb_processes()
        if active:
            return {
                "launched": False,
                "completed": False,
                "error": (
                    f"Windows Sandbox already has an active session ({', '.join(active)}). "
                    "Close the existing Windows Sandbox window and retry."
                ),
            }

        exchange_dir = Path(tempfile.mkdtemp(prefix="wsb_exchange_"))
        wsb_path = Path(tempfile.gettempdir()) / f"twin_{exchange_dir.name}.wsb"
        launched_wsb = False

        try:
            (exchange_dir / "run_test.ps1").write_text(WSB_RUNNER_PS1, encoding="utf-8-sig")
            (exchange_dir / "job.json").write_text(
                json.dumps(
                    {
                        "file_name": file_path.name,
                        "observation_seconds": observation_seconds,
                    }
                ),
                encoding="utf-8",
            )
            wsb_path.write_text(_build_wsb_xml(file_path.parent, exchange_dir), encoding="utf-8")

            _emit("sbx", "Opening Windows Sandbox...", "active")
            _emit("detail", f"Launching Windows Sandbox for {file_path.name}...", "active")
            subprocess.Popen([wsb_exe, str(wsb_path)])
            launched_wsb = True

            done_flag = exchange_dir / "done.flag"
            result_path = exchange_dir / "result.json"
            status_path = exchange_dir / "status.txt"
            start_time = time.monotonic()
            deadline = start_time + timeout_seconds
            saw_wsb_running = False

            while time.monotonic() < deadline:
                if done_flag.exists() and result_path.exists():
                    try:
                        raw = result_path.read_text(encoding="utf-8-sig")
                        parsed = json.loads(raw)
                        parsed["launched"] = True
                        parsed["completed"] = True
                        _emit("detail", f"Windows Sandbox finished ({parsed.get('verdict', 'DONE')}).", "active")
                        return parsed
                    except Exception:
                        pass

                elapsed = int(time.monotonic() - start_time)
                if status_path.exists():
                    try:
                        vm_status = status_path.read_text(encoding="utf-8-sig").strip()
                        if vm_status:
                            _emit("sbx", f"WSB: {vm_status[:34]}", "active")
                            _emit("detail", f"[Windows Sandbox {elapsed}s] {vm_status}", "active")
                    except Exception:
                        pass
                else:
                    _emit("sbx", f"Booting WSB ({elapsed}s)...", "active")
                    _emit("detail", f"Booting Windows Sandbox VM ({elapsed}s)...", "active")

                procs_now = _active_wsb_processes()
                if procs_now:
                    saw_wsb_running = True
                elif saw_wsb_running and elapsed > 15:
                    return {
                        "launched": True,
                        "completed": False,
                        "error": "Windows Sandbox closed before automated tests completed.",
                    }
                time.sleep(1.5)

            return {
                "launched": True,
                "completed": False,
                "error": f"Timed out after {timeout_seconds}s waiting for Windows Sandbox test results.",
            }
        except Exception as exc:
            return {"launched": launched_wsb, "completed": False, "error": str(exc)}
        finally:
            if auto_close and launched_wsb:
                _emit("detail", "Closing Windows Sandbox session...", "active")
                try:
                    subprocess.run(
                        ["taskkill", "/IM", "WindowsSandboxClient.exe"],
                        capture_output=True,
                        timeout=5,
                    )
                except Exception:
                    pass
                for _ in range(4):
                    if not _active_wsb_processes():
                        break
                    time.sleep(1.0)
                if _active_wsb_processes():
                    for proc_name in (
                        "WindowsSandboxClient.exe",
                        "WindowsSandboxRemoteSession.exe",
                        "WindowsSandboxServer.exe",
                        "WindowsSandbox.exe",
                    ):
                        try:
                            subprocess.run(
                                ["taskkill", "/IM", proc_name, "/F"],
                                capture_output=True,
                                timeout=5,
                            )
                        except Exception:
                            pass
                    for _ in range(8):
                        if not _active_wsb_processes():
                            break
                        time.sleep(1.0)
                    time.sleep(1.5)
            try:
                wsb_path.unlink(missing_ok=True)
            except Exception:
                pass
            try:
                shutil.rmtree(exchange_dir, ignore_errors=True)
            except Exception:
                pass


def launch_windows_sandbox(file_path: Path) -> bool:
    """Backward-compatible wrapper that runs automated Windows Sandbox test and reports whether it launched."""
    res = run_windows_sandbox_test(file_path)
    return bool(res.get("launched"))


def _inspect_archive_contents(file_path: Path) -> tuple[list[str], list[str]]:
    """
    Decompress and inspect Office/ZIP archives for macros, embedded executables, and external links.
    Returns (risk_findings, info_notes).
    """
    risks: list[str] = []
    notes: list[str] = []
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            for info in zf.infolist():
                name_lower = info.filename.lower()
                if "vbaproject.bin" in name_lower:
                    risks.append(f"VBA Macro detected ({info.filename})")
                if name_lower.endswith(EMBEDDED_RISK_EXTS):
                    risks.append(f"Embedded executable/script ({info.filename})")
                elif name_lower.endswith(".js"):
                    notes.append(f"Contains JavaScript file ({info.filename})")
                if info.file_size <= 2 * 1024 * 1024 and (
                    name_lower.endswith(".rels") or name_lower.endswith(".xml") or name_lower.endswith(".txt")
                ):
                    content = zf.read(info.filename)
                    if b'TargetMode="External"' in content and (
                        b"http://" in content or b"https://" in content or b"file://" in content
                    ):
                        risks.append(f"External remote template/link in {info.filename}")
                    for ind in HIGH_RISK_INDICATORS:
                        if ind.lower() in content.lower():
                            risks.append(f"Suspicious command '{ind.decode()}' in {info.filename}")
    except zipfile.BadZipFile:
        risks.append("Corrupted or disguised archive structure")
    except Exception as exc:
        risks.append(f"Archive inspection error: {exc}")
    return risks, notes


def analyze_in_twin(
    file_path: Path,
    sha256: str,
    storage: SandboxStorage,
    auto_launch_wsb: bool = True,
    wsb_timeout_seconds: int = 120,
    wsb_observation_seconds: int = 15,
    wsb_auto_close: bool = True,
    progress_cb: ProgressCallback | None = None,
) -> dict[str, Any]:
    """
    Deep Digital Twin inspection:
    - Static check for Office/ZIP archives and executables/scripts (calibrated to avoid installer false positives).
    - If Windows Sandbox is available and enabled for runnable unknown/suspicious binaries, runs automated
      behavior tests inside Windows Sandbox and bases the final verdict on observed runtime behavior.
    """
    def _emit(stage: str, text: str, state: str = "active") -> None:
        if progress_cb:
            progress_cb(stage, text, state)

    wsb_avail = windows_sandbox_available()
    _emit("sbx", "Static Twin Inspecting...", "active")
    _emit("detail", f"Running static Digital Twin inspection on {file_path.name}...", "active")
    try:
        data = file_path.read_bytes()[:2 * 1024 * 1024]
    except Exception as exc:
        return {
            "verdict": "SUSPICIOUS",
            "entropy": 0.0,
            "indicators": [],
            "recommendation": f"Could not read file ({exc}). Do not run.",
            "windows_sandbox_available": wsb_avail,
            "windows_sandbox_launched": False,
            "windows_sandbox_result": None,
        }

    ext = file_path.suffix.lower()
    entropy = round(_shannon_entropy(data), 2)
    data_lower = data.lower()
    high_found = [ind.decode("ascii", errors="ignore") for ind in HIGH_RISK_INDICATORS if ind.lower() in data_lower]
    common_found = [ind.decode("ascii", errors="ignore") for ind in COMMON_INDICATORS if ind.lower() in data_lower]
    found = high_found + common_found

    archive_notes: list[str] = []
    if ext in ARCHIVE_EXTENSIONS:
        arch_risks, archive_notes = _inspect_archive_contents(file_path)
        high_found.extend(arch_risks)
        found.extend(arch_risks)

    is_binary_exec = ext in BINARY_EXEC_EXTENSIONS
    is_script = ext in (".bat", ".cmd", ".ps1", ".vbs", ".js")

    # Calibrated static triage:
    # - Scripts/archives with >=2 high-risk indicators (or 1 high-risk + common indicator) -> static UNSAFE
    # - Compiled binaries (like installers) are NOT automatically branded UNSAFE just for high entropy + RegSetValue/VirtualAlloc
    if not is_binary_exec and (len(high_found) >= 2 or (len(high_found) >= 1 and len(found) >= 2)):
        verdict = "UNSAFE"
        recommendation = "DO NOT INSTALL/OPEN. High-risk script or archive indicators detected."
    elif is_binary_exec and len(high_found) >= 2:
        verdict = "SUSPICIOUS" if (auto_launch_wsb and wsb_avail) else "UNSAFE"
        recommendation = "High-risk binary indicators detected; dynamic sandbox verification required."
    elif (is_binary_exec and (entropy >= 7.5 or len(high_found) >= 1 or len(common_found) >= 2)) or len(high_found) == 1:
        verdict = "SUSPICIOUS"
        recommendation = "Caution: Unsigned file has packed sections or sensitive APIs; verify in Windows Sandbox."
    elif ext in ARCHIVE_EXTENSIONS and not high_found:
        verdict = "SAFE"
        if archive_notes:
            recommendation = f"Archive inspection passed ({len(archive_notes)} script file(s) noted; no macros or threats)."
        else:
            recommendation = "Deep archive inspection passed: no macros, embedded executables, or external links found."
    elif not is_binary_exec and not is_script:
        verdict = "SAFE"
        recommendation = "Non-executable file passed deep inspection; no malicious indicators found."
    else:
        verdict = "LIKELY_SAFE"
        recommendation = "No malicious static indicators found, but file is unsigned. Install only if you trust the source."

    wsb_launched = False
    wsb_result: dict[str, Any] | None = None
    can_run_in_wsb = ext in RUNNABLE_WSB_EXTENSIONS

    if auto_launch_wsb and wsb_avail and can_run_in_wsb and verdict in ("LIKELY_SAFE", "SUSPICIOUS", "UNSAFE"):
        wsb_result = run_windows_sandbox_test(
            file_path,
            timeout_seconds=wsb_timeout_seconds,
            observation_seconds=wsb_observation_seconds,
            auto_close=wsb_auto_close,
            progress_cb=progress_cb,
        )
        wsb_launched = bool(wsb_result.get("launched"))
        if wsb_result.get("completed"):
            dyn_verdict = str(wsb_result.get("verdict", "SUSPICIOUS"))
            high_dyn = wsb_result.get("high_risk_findings") or []
            med_dyn = wsb_result.get("medium_risk_findings") or []
            if dyn_verdict == "SAFE":
                verdict = "SAFE"
                recommendation = (
                    f"Verified SAFE by automated Windows Sandbox dynamic test "
                    f"({wsb_result.get('duration_seconds', '?')}s; no malicious behavior observed)."
                )
            elif dyn_verdict == "UNSAFE":
                verdict = "UNSAFE"
                summary = "; ".join(high_dyn[:2]) or "Malicious runtime behavior observed"
                recommendation = f"DO NOT INSTALL/OPEN. Windows Sandbox detected malicious behavior: {summary}"
            else:
                verdict = "SUSPICIOUS"
                summary = "; ".join((high_dyn + med_dyn)[:2]) or "Anomalous runtime behavior observed"
                recommendation = f"Caution: Windows Sandbox flagged suspicious activity: {summary}"
        elif wsb_result.get("error"):
            recommendation = f"{recommendation} (Windows Sandbox error: {wsb_result['error']})"

    final_state = "ok" if verdict in ("SAFE", "LIKELY_SAFE") else ("fail" if verdict == "UNSAFE" else "warn")
    _emit("sbx", f"{verdict}" + (" (WSB Verified)" if wsb_result and wsb_result.get("completed") else ""), final_state)

    # Only persist to bad_hashes when UNSAFE is confirmed (not when overridden SAFE by Windows Sandbox)
    if verdict == "UNSAFE":
        source = "WindowsSandbox-Dynamic" if (wsb_result and wsb_result.get("completed")) else "DigitalTwin-Sandbox"
        detail_list = (wsb_result.get("high_risk_findings") if wsb_result else None) or found
        storage.add_bad_hash(sha256, source, f"Indicators: {', '.join(detail_list[:3])}")

    return {
        "verdict": verdict,
        "entropy": entropy,
        "indicators": found,
        "archive_notes": archive_notes,
        "recommendation": recommendation,
        "windows_sandbox_available": wsb_avail,
        "windows_sandbox_launched": wsb_launched,
        "windows_sandbox_result": wsb_result,
    }
