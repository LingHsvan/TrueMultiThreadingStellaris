<#
.SYNOPSIS
    Static repository, PE export/import/forwarder, dual-target RVA collision, and clean-room verifier.

.DESCRIPTION
    Performs read-only static verification gates for TrueMultiThreadingStellaris:
      1. Pure 7-bit ASCII + CRLF verification across tracked `.bat` scripts (CP936 safety),
         LF-only verification across `.sh` scripts, `mt\build\stellaris_mt.ini` absence check,
         and canonical Windows test manifest parity (`mt/test/windows_test_suites.txt`).
      2. Mandatory target DLL verification (`-DllPath` or `mt\build\stellaris_mt.dll`): fails with
         non-zero exit code if the DLL is missing, non-PE, or fails any PE64/TLS/import/ordinal/
         forwarder check, and logs the exact resolved DLL path and SHA-256.
      3. Dual-target `mt/verify_all.py` disassembly & RVA collision audit against local v4.6.2
         (`9281`) and/or v3.14.1592653 (`b9c5`) `stellaris.exe` binaries (strictly rejecting
         unrecognized executables, and requiring both targets when `-RequireAllTargets` is set).
      4. Optional `-CleanWorktreeBuild`: exports committed `HEAD` into a temporary `git worktree`
         in `%TEMP%`, runs root `build.bat`, verifies user install outputs + all 34 test suites via
         `run_windows_test_matrix.ps1`, runs dual-target `verify_all.py`, and cleans up.

.EXAMPLE
    & "$PWD\.github\Scripts\verify_static.ps1"
    & "$PWD\.github\Scripts\verify_static.ps1" -AsciiCheckOnly
    & "$PWD\.github\Scripts\verify_static.ps1" -DllPath ".\build\version.dll" -RequireAllTargets
    & "$PWD\.github\Scripts\verify_static.ps1" -CleanWorktreeBuild
#>
[CmdletBinding()]
param(
    [string]$DllPath = "",

    [string]$V462Exe = "",

    [string]$V314Exe = "",

    [switch]$AsciiCheckOnly,

    [switch]$RequireAllTargets,

    [switch]$CleanWorktreeBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$mtRoot   = Join-Path $repoRoot "mt"
$failures = 0

function Find-PythonCommand {
    $exeList = New-Object System.Collections.Generic.List[string]
    if (Get-Command py.exe -ErrorAction SilentlyContinue) {
        $pyLines = & py.exe -0p 2>$null
        foreach ($ln in $pyLines) {
            if ($ln -match '([A-Za-z]:\\[^\r\n]+python\.exe)') {
                $p = $Matches[1].Trim()
                if ((Test-Path -LiteralPath $p) -and -not $exeList.Contains($p)) {
                    $exeList.Add($p)
                }
            }
        }
    }
    $candidates = @(Get-Command python.exe -All -ErrorAction SilentlyContinue)
    foreach ($c in $candidates) {
        if ($c.Source -and ($c.Source -notmatch '\\WindowsApps\\') -and -not $exeList.Contains($c.Source)) {
            $exeList.Add($c.Source)
        }
    }
    foreach ($p in $exeList) {
        & cmd.exe /d /c "`"$p`" -c `"import pefile, capstone`" >nul 2>nul"
        if ($LASTEXITCODE -eq 0) { return $p }
    }
    foreach ($p in $exeList) {
        & cmd.exe /d /c "`"$p`" -c `"import pefile`" >nul 2>nul"
        if ($LASTEXITCODE -eq 0) { return $p }
    }
    if ($exeList.Count -gt 0) { return $exeList[0] }
    return "python"
}

$pythonExe = Find-PythonCommand

function Resolve-OptionalStellarisExe([string]$Explicit, [string]$EnvVarName, [string[]]$FolderNames) {
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) {
        return [System.IO.Path]::GetFullPath($Explicit)
    }
    $envVal = [Environment]::GetEnvironmentVariable($EnvVarName)
    if (-not [string]::IsNullOrWhiteSpace($envVal) -and (Test-Path -LiteralPath $envVal)) {
        return (Resolve-Path -LiteralPath $envVal).Path
    }
    foreach ($drv in @("C", "D", "E", "F", "G", "H")) {
        foreach ($rootRel in @(
            "SteamLibrary\steamapps\common",
            "Program Files (x86)\Steam\steamapps\common",
            "Program Files\Steam\steamapps\common",
            "Games\Steam\steamapps\common"
        )) {
            foreach ($fn in $FolderNames) {
                $cand = "${drv}:\${rootRel}\${fn}\stellaris.exe"
                if (Test-Path -LiteralPath $cand) {
                    return $cand
                }
            }
        }
    }
    return ""
}

function Test-BatAsciiAndCrlf([string]$Path) {
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $b = $bytes[$i]
        if ($b -ge 0x80) {
            Write-Host "  [FAIL] Non-ASCII byte 0x$($b.ToString('X2')) at offset $i in $Path (breaks CP936 cmd.exe!)"
            return $false
        }
        if ($b -eq 0x0A -and ($i -eq 0 -or $bytes[$i - 1] -ne 0x0D)) {
            Write-Host "  [FAIL] Lone LF (missing CRLF) at offset $i in $Path"
            return $false
        }
    }
    Write-Host "  [PASS] Pure 7-bit ASCII + CRLF: $Path ($($bytes.Length) bytes)"
    return $true
}

function Test-ShLfOnly([string]$Path) {
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        if ($bytes[$i] -eq 0x0D) {
            Write-Host "  [FAIL] CR byte (0x0D) found at offset $i in POSIX shell script $Path"
            return $false
        }
    }
    Write-Host "  [PASS] LF-only POSIX shell script: $Path ($($bytes.Length) bytes)"
    return $true
}

Write-Host "=== [1] Script Line-Ending, Directory Contract & Test Manifest Audit ==="
foreach ($relBat in @("build.bat", "mt\build.bat")) {
    $batPath = Join-Path $repoRoot $relBat
    if (Test-Path -LiteralPath $batPath) {
        if (-not (Test-BatAsciiAndCrlf $batPath)) {
            $failures++
        }
    } else {
        Write-Host "  [FAIL] Expected batch file missing: $batPath"
        $failures++
    }
}

foreach ($shDir in @($mtRoot, (Join-Path $mtRoot "dist"), (Join-Path $repoRoot ".github\Scripts"))) {
    foreach ($pat in @("*.sh", "*.command")) {
        foreach ($shFile in @(Get-ChildItem -LiteralPath $shDir -Filter $pat -File -ErrorAction SilentlyContinue)) {
            if (-not (Test-ShLfOnly $shFile.FullName)) {
                $failures++
            }
        }
    }
}

$strayIni = Join-Path $mtRoot "build\stellaris_mt.ini"
if (Test-Path -LiteralPath $strayIni) {
    Write-Host "  [FAIL] Stray stellaris_mt.ini found in mt\build\ ($strayIni) - breaks test_hook.exe!"
    $failures++
} else {
    Write-Host "  [PASS] No stray stellaris_mt.ini inside mt\build\"
}

$matrixRunner = Join-Path $repoRoot ".github\Scripts\run_windows_test_matrix.ps1"
if (Test-Path -LiteralPath $matrixRunner) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $matrixRunner -RepoRoot $repoRoot -VerifyManifestOnly
    if ($LASTEXITCODE -ne 0) {
        $failures++
    }
} else {
    Write-Host "  [FAIL] Missing canonical test matrix runner: $matrixRunner"
    $failures++
}

if ($AsciiCheckOnly) {
    if ($failures -gt 0) { exit 1 }
    Write-Host "=== Static ASCII/Contract/Manifest Check PASSED (0 errors) ==="
    exit 0
}

$workRoot = $repoRoot
$tempWorktree = ""
try {
    if ($CleanWorktreeBuild) {
        $uid = [guid]::NewGuid().ToString("N").Substring(0, 8)
        $tempWorktree = Join-Path ([System.IO.Path]::GetTempPath()) "mts_cleanroom_${PID}_${uid}"
        Write-Host "`n=== [2] Clean-Room git worktree Build of HEAD ($tempWorktree) ==="
        & git -C $repoRoot worktree add --detach $tempWorktree HEAD
        if ($LASTEXITCODE -ne 0) { throw "git worktree add failed" }

        Push-Location $tempWorktree
        try {
            $prevCi = $env:CI
            $env:CI = "1"
            try {
                & cmd.exe /c build.bat
                $buildExit = $LASTEXITCODE
            } finally {
                $env:CI = $prevCi
            }
            if ($buildExit -ne 0) {
                Write-Host "  [FAIL] Clean-room build.bat exited with $buildExit"
                $failures++
            } else {
                Write-Host "  [PASS] Clean-room build.bat succeeded"
                $wtMatrix = Join-Path $tempWorktree ".github\Scripts\run_windows_test_matrix.ps1"
                if (Test-Path -LiteralPath $wtMatrix) {
                    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $wtMatrix -RepoRoot $tempWorktree -VerifyRootBuildOutput
                    if ($LASTEXITCODE -ne 0) {
                        $failures++
                    }
                } else {
                    Push-Location (Join-Path $tempWorktree "mt")
                    try {
                        $builtTests = @(Get-ChildItem -LiteralPath (Join-Path $tempWorktree "mt\build") -Filter "test_*.exe" | Sort-Object Name)
                        if ($builtTests.Count -eq 0) {
                            Write-Host "  [FAIL] Clean-room build produced 0 test_*.exe binaries!"
                            $failures++
                        }
                        foreach ($exe in $builtTests) {
                            Write-Host "  --> Running $($exe.Name) ..."
                            & $exe.FullName
                            if ($LASTEXITCODE -ne 0) {
                                Write-Host "  [FAIL] $($exe.Name) failed with exit code $LASTEXITCODE"
                                $failures++
                            }
                        }
                    } finally {
                        Pop-Location
                    }
                }
            }
        } finally {
            Pop-Location
        }
        $workRoot = $tempWorktree
    }

    $activeMtRoot = Join-Path $workRoot "mt"
    $targetDll = if (-not [string]::IsNullOrWhiteSpace($DllPath)) {
        [System.IO.Path]::GetFullPath($DllPath)
    } else {
        [System.IO.Path]::GetFullPath((Join-Path $activeMtRoot "build\stellaris_mt.dll"))
    }

    Write-Host "`n=== [3] Static Disassembly & PE64 Export/Import/Forwarder Verification ==="
    if (-not (Test-Path -LiteralPath $targetDll -PathType Leaf)) {
        Write-Host "  [FAIL] Target DLL does not exist (or is not a file): $targetDll"
        $failures++
    } else {
        $dllHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $targetDll).Hash.ToLowerInvariant()
        Write-Host "  [INFO] Auditing DLL : $targetDll"
        Write-Host "  [INFO] DLL SHA-256  : $dllHash"

        $resolvedV462 = Resolve-OptionalStellarisExe $V462Exe "STELLARIS_V462_EXE" @("Stellaris_4.6.2", "Stellaris")
        $resolvedV314 = Resolve-OptionalStellarisExe $V314Exe "STELLARIS_V314_EXE" @("Stellaris_3.14", "Stellaris")

        $verifyPy = Join-Path $activeMtRoot "verify_all.py"
        $verifiedTargets = New-Object 'System.Collections.Generic.HashSet[string]'

        $classifySnippet = @"
import pefile, sys
try:
    pe = pefile.PE(sys.argv[1], fast_load=True)
    ts, sz = pe.FILE_HEADER.TimeDateStamp, pe.OPTIONAL_HEADER.SizeOfImage
    if ts == 0x67E6BAF7 and sz == 0x03011000:
        print('3.14')
    elif ts == 0x6B12A621 and sz > 0x03500000:
        print('4.6.2')
    else:
        print('unsupported')
except Exception:
    print('invalid')
"@

        foreach ($pair in @(
            @{ Target = "4.6.2"; Exe = $resolvedV462; Explicit = (-not [string]::IsNullOrWhiteSpace($V462Exe)) },
            @{ Target = "3.14";  Exe = $resolvedV314; Explicit = (-not [string]::IsNullOrWhiteSpace($V314Exe)) }
        )) {
            if ([string]::IsNullOrWhiteSpace($pair.Exe)) {
                if ($RequireAllTargets) {
                    Write-Host "  [FAIL] Required target Stellaris $($pair.Target) executable was not found!"
                    $failures++
                }
                continue
            }
            if (-not (Test-Path -LiteralPath $pair.Exe -PathType Leaf)) {
                Write-Host "  [FAIL] Target executable does not exist: $($pair.Exe)"
                $failures++
                continue
            }

            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            $detectedKind = (& $pythonExe -c $classifySnippet $pair.Exe 2>$null | Out-String).Trim()
            $ErrorActionPreference = $prevEap

            if ($detectedKind -eq $pair.Target) {
                Write-Host "  --> Running verify_all.py --target $($pair.Target) --exe `"$($pair.Exe)`" --dll `"$targetDll`""
                & $pythonExe $verifyPy --target $pair.Target --exe $pair.Exe --dll $targetDll --selftest-negative
                if ($LASTEXITCODE -ne 0) {
                    Write-Host "  [FAIL] verify_all.py failed for target $($pair.Target)"
                    $failures++
                } else {
                    [void]$verifiedTargets.Add($pair.Target)
                }
            } elseif ($pair.Explicit) {
                Write-Host "  [FAIL] Explicit executable '$($pair.Exe)' for target $($pair.Target) classified as '$detectedKind'"
                $failures++
            } elseif ($RequireAllTargets) {
                Write-Host "  [FAIL] Auto-discovered executable '$($pair.Exe)' does not match required target $($pair.Target) (classified as '$detectedKind')"
                $failures++
            }
        }

        if ($verifiedTargets.Count -eq 0) {
            if ($RequireAllTargets) {
                Write-Host "  [FAIL] -RequireAllTargets specified, but 0 Stellaris target binaries were verified!"
                $failures++
            } else {
                Write-Host "  [INFO] No matching local stellaris.exe binary detected; running strict PE64 DLL export/ordinal/forwarder audit on $targetDll"
                & $pythonExe $verifyPy --dll-only --dll $targetDll --selftest-negative
                if ($LASTEXITCODE -ne 0) {
                    $failures++
                }
            }
        }
    }
} finally {
    if (-not [string]::IsNullOrWhiteSpace($tempWorktree) -and (Test-Path -LiteralPath $tempWorktree)) {
        & git -C $repoRoot worktree remove --force $tempWorktree 2>$null
    }
}

Write-Host "`n=== Static Verification Summary: $failures failure(s) ==="
exit $(if ($failures -eq 0) { 0 } else { 1 })
