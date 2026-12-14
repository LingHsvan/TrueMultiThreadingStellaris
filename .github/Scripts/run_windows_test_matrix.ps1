<#
.SYNOPSIS
    Canonical Windows x64 test manifest auditor and timeout-enforced test runner.

.DESCRIPTION
    1. Reads `mt/test/windows_test_suites.txt` (rejects empty or duplicate manifests).
    2. Verifies exact 1:1 parity between the manifest, all `mt/test/test_*.cpp` files on disk,
       all `$suiteTable` entries in `.github/Scripts/build_isolated_test.ps1`, and (when executing
       tests) all `mt/build/test_*.exe` binaries. Fails immediately on any unregistered test source
       or missing/extra test executable.
    3. Optionally verifies root `build.bat` user-install outputs (`build\version.dll` and
       `build\stellaris_mt.ini`).
    4. Executes every test suite with a strict per-suite timeout (`taskkill /F /T` on timeout)
       and writes a Markdown report to `$env:GITHUB_STEP_SUMMARY` and optional JSON summary.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = "",

    [int]$PerSuiteTimeoutSec = 120,

    [switch]$VerifyManifestOnly,

    [Alias("VerifyStageOutput")]
    [switch]$VerifyRootBuildOutput,

    [string]$BuildDir = "",

    [string]$TestBinDir = "",

    [string]$StageDir = "",

    [string]$TestWorkingDirRoot = "",

    [string]$SummaryJsonPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
} else {
    $RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path
}

$mtRoot       = Join-Path $RepoRoot "mt"
$testSrcDir   = Join-Path $mtRoot "test"
$mtBuildDir   = if ([string]::IsNullOrWhiteSpace($BuildDir)) { Join-Path $mtRoot "build" } else { [System.IO.Path]::GetFullPath($BuildDir) }
$testExeDir   = if ([string]::IsNullOrWhiteSpace($TestBinDir)) { $mtBuildDir } else { [System.IO.Path]::GetFullPath($TestBinDir) }
$stageOutDir  = if ([string]::IsNullOrWhiteSpace($StageDir)) { Join-Path $RepoRoot "build" } else { [System.IO.Path]::GetFullPath($StageDir) }
$testWdRoot   = if ([string]::IsNullOrWhiteSpace($TestWorkingDirRoot)) { "" } else { [System.IO.Path]::GetFullPath($TestWorkingDirRoot) }
$manifestPath = Join-Path $testSrcDir "windows_test_suites.txt"
$isoScript    = Join-Path $RepoRoot ".github\Scripts\build_isolated_test.ps1"
$cmakeTestCfg = Join-Path $testSrcDir "CMakeLists.txt"

if (-not (Test-Path -LiteralPath $manifestPath)) {
    throw "Canonical Windows test manifest not found: $manifestPath"
}

$manifestSuites = New-Object System.Collections.Generic.List[string]
$seenManifest   = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

foreach ($rawLine in (Get-Content -LiteralPath $manifestPath)) {
    $line = ($rawLine -replace '#.*$', '').Trim()
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    if (-not $seenManifest.Add($line)) {
        throw "Duplicate test suite '$line' in $manifestPath"
    }
    $manifestSuites.Add($line)
}

if ($manifestSuites.Count -eq 0) {
    throw "Canonical Windows test manifest is empty: $manifestPath"
}

$failures = 0

# 1. Verify 1:1 parity with mt/test/test_*.cpp
$diskCppSuites = @(
    Get-ChildItem -LiteralPath $testSrcDir -File -Filter "test_*.cpp" |
    ForEach-Object { [System.IO.Path]::GetFileNameWithoutExtension($_.Name) } |
    Sort-Object
)

$unregisteredCpp = @($diskCppSuites | Where-Object { -not $seenManifest.Contains($_) })
$missingCpp      = @($manifestSuites | Where-Object { $diskCppSuites -notcontains $_ })

if ($unregisteredCpp.Count -gt 0) {
    Write-Host "  [FAIL] Unregistered Windows test source file(s) in mt/test not listed in windows_test_suites.txt: $($unregisteredCpp -join ', ')"
    $failures++
}
if ($missingCpp.Count -gt 0) {
    Write-Host "  [FAIL] Manifest suite(s) missing source file in mt/test: $($missingCpp -join ', ')"
    $failures++
}

# 2. Verify parity with .github/Scripts/build_isolated_test.ps1 $suiteTable and mt/test/CMakeLists.txt
if (Test-Path -LiteralPath $isoScript) {
    $isoText = Get-Content -LiteralPath $isoScript -Raw
    $isoKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($m in [regex]::Matches($isoText, '"(test_[A-Za-z0-9_]+)"\s*=\s*@\{')) {
        [void]$isoKeys.Add($m.Groups[1].Value)
    }
    $missingInIso = @($manifestSuites | Where-Object { -not $isoKeys.Contains($_) })
    if ($missingInIso.Count -gt 0) {
        Write-Host "  [FAIL] Suite(s) missing from build_isolated_test.ps1 `$suiteTable: $($missingInIso -join ', ')"
        $failures++
    }
}

if (Test-Path -LiteralPath $cmakeTestCfg) {
    $cmakeText = Get-Content -LiteralPath $cmakeTestCfg -Raw
    $cmakeKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($m in [regex]::Matches($cmakeText, 'mts_map_win_suite\(\s*(test_[A-Za-z0-9_]+)\b')) {
        [void]$cmakeKeys.Add($m.Groups[1].Value)
    }
    $missingInCmake = @($manifestSuites | Where-Object { -not $cmakeKeys.Contains($_) })
    $extraInCmake   = @($cmakeKeys | Where-Object { -not $seenManifest.Contains($_) })
    if ($missingInCmake.Count -gt 0) {
        Write-Host "  [FAIL] Suite(s) missing from mt/test/CMakeLists.txt mts_map_win_suite: $($missingInCmake -join ', ')"
        $failures++
    }
    if ($extraInCmake.Count -gt 0) {
        Write-Host "  [FAIL] Unregistered suite(s) mapped in mt/test/CMakeLists.txt: $($extraInCmake -join ', ')"
        $failures++
    }
}

if ($failures -eq 0) {
    Write-Host "  [PASS] Windows test manifest parity: $($manifestSuites.Count) registered == $($diskCppSuites.Count) mt/test/test_*.cpp == build_isolated_test.ps1 == mt/test/CMakeLists.txt"
}

if ($VerifyRootBuildOutput) {
    $rootDll    = Join-Path $stageOutDir "version.dll"
    $rootIni    = Join-Path $stageOutDir "stellaris_mt.ini"
    $mtDll      = Join-Path $mtBuildDir "stellaris_mt.dll"
    $exampleIni = Join-Path $mtRoot "dist\stellaris_mt.ini.example"

    foreach ($reqFile in @($rootDll, $rootIni, $mtDll, $exampleIni)) {
        if (-not (Test-Path -LiteralPath $reqFile)) {
            Write-Host "  [FAIL] Expected build output missing: $reqFile"
            $failures++
        }
    }
    if ($failures -eq 0) {
        $hRootDll = (Get-FileHash -Algorithm SHA256 -LiteralPath $rootDll).Hash.ToLowerInvariant()
        $hMtDll   = (Get-FileHash -Algorithm SHA256 -LiteralPath $mtDll).Hash.ToLowerInvariant()
        $hRootIni = (Get-FileHash -Algorithm SHA256 -LiteralPath $rootIni).Hash.ToLowerInvariant()
        $hExIni   = (Get-FileHash -Algorithm SHA256 -LiteralPath $exampleIni).Hash.ToLowerInvariant()
        if ($hRootDll -ne $hMtDll) {
            Write-Host "  [FAIL] $rootDll SHA-256 ($hRootDll) != $mtDll ($hMtDll)"
            $failures++
        }
        if ($hRootIni -ne $hExIni) {
            Write-Host "  [FAIL] $rootIni SHA-256 ($hRootIni) != $exampleIni ($hExIni)"
            $failures++
        }
        if ($failures -eq 0) {
            Write-Host "  [PASS] Stage outputs verified: $rootDll ($hRootDll) & $rootIni"
        }
    }
}

if ($VerifyManifestOnly) {
    if ($failures -gt 0) { exit 1 }
    exit 0
}

# 3. Verify 1:1 parity with compiled test_*.exe binaries and enforce zero stray stellaris_mt.ini
if (-not (Test-Path -LiteralPath $testExeDir)) {
    Write-Host "  [FAIL] Test executable directory does not exist: $testExeDir"
    exit 1
}

$strayTestIni = Join-Path $testExeDir "stellaris_mt.ini"
if (Test-Path -LiteralPath $strayTestIni) {
    Write-Host "  [FAIL] Stray stellaris_mt.ini found in test executable directory ($strayTestIni)!"
    $failures++
}

$builtExes = @(
    Get-ChildItem -LiteralPath $testExeDir -File -Filter "test_*.exe" |
    ForEach-Object { [System.IO.Path]::GetFileNameWithoutExtension($_.Name) } |
    Sort-Object
)

$missingExes = @($manifestSuites | Where-Object { $builtExes -notcontains $_ })
$extraExes   = @($builtExes | Where-Object { -not $seenManifest.Contains($_) })

if ($missingExes.Count -gt 0) {
    Write-Host "  [FAIL] Missing compiled test executable(s) in ${testExeDir}: $($missingExes -join ', ')"
    $failures++
}
if ($extraExes.Count -gt 0) {
    Write-Host "  [FAIL] Unregistered test executable(s) in ${testExeDir}: $($extraExes -join ', ')"
    $failures++
}
if ($failures -gt 0) {
    exit 1
}

# 4. Run all suites with strict per-suite timeout
$results = New-Object System.Collections.Generic.List[object]
$swTotal = [System.Diagnostics.Stopwatch]::StartNew()

foreach ($suite in $manifestSuites) {
    $exePath = Join-Path $testExeDir "$suite.exe"
    $suiteWd = $mtRoot
    if (-not [string]::IsNullOrWhiteSpace($testWdRoot)) {
        $suiteWd = Join-Path $testWdRoot $suite
        New-Item -ItemType Directory -Force -Path (Join-Path $suiteWd "build\w_scaffold") | Out-Null
        Remove-Item -Force -ErrorAction SilentlyContinue `
            (Join-Path $suiteWd "stellaris_mt.ini"), `
            (Join-Path $suiteWd "build\stellaris_mt.ini")
    }
    Write-Host "=== Running $suite.exe (timeout=${PerSuiteTimeoutSec}s) ==="
    $sw = [System.Diagnostics.Stopwatch]::StartNew()

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName               = $exePath
    $psi.WorkingDirectory       = $suiteWd
    $psi.UseShellExecute        = $false
    $psi.CreateNoWindow         = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $status = "PASS"
    $code   = 0
    try {
        [void]$proc.Start()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()

        if (-not $proc.WaitForExit($PerSuiteTimeoutSec * 1000)) {
            & taskkill.exe /F /T /PID $proc.Id *> $null
            $status = "TIMEOUT"
            $code   = 124
            $failures++
        } else {
            $proc.WaitForExit()
            $code = [int]$proc.ExitCode
            if ($code -ne 0) {
                $status = "FAIL"
                $failures++
            }
        }
        $sw.Stop()
        $stdOut = $outTask.GetAwaiter().GetResult()
        $stdErr = $errTask.GetAwaiter().GetResult()
        if (-not [string]::IsNullOrWhiteSpace($stdOut)) {
            Write-Host $stdOut.TrimEnd()
        }
        if (-not [string]::IsNullOrWhiteSpace($stdErr)) {
            Write-Host "[STDERR] $($stdErr.TrimEnd())"
        }
    } finally {
        $proc.Dispose()
    }

    $durSec = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
    Write-Host "--> [$status] $suite.exe (exit=$code, ${durSec}s)"
    $results.Add([PSCustomObject]@{
        suite        = $suite
        status       = $status
        exit_code    = $code
        duration_sec = $durSec
    })
}

$swTotal.Stop()
$totalSec = [Math]::Round($swTotal.Elapsed.TotalSeconds, 2)
$passedCount = @($results | Where-Object { $_.status -eq "PASS" }).Count

$mdLines = New-Object System.Collections.Generic.List[string]
$mdLines.Add("### Windows x64 Unit Test Matrix ($passedCount / $($manifestSuites.Count) passed in ${totalSec}s)")
$mdLines.Add("")
$mdLines.Add("| Suite | Status | Exit Code | Duration (s) |")
$mdLines.Add("|---|---|---:|---:|")
foreach ($r in $results) {
    $mdLines.Add("| ``$($r.suite)`` | **$($r.status)** | $($r.exit_code) | $($r.duration_sec) |")
}
$mdText = ($mdLines -join "`n") + "`n"

if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_STEP_SUMMARY)) {
    Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value $mdText -Encoding UTF8
}

if (-not [string]::IsNullOrWhiteSpace($SummaryJsonPath)) {
    $summaryObj = [ordered]@{
        total_suites     = $manifestSuites.Count
        passed_suites    = $passedCount
        failed_suites    = $failures
        total_duration_s = $totalSec
        results          = $results
    }
    $jsonOut = $summaryObj | ConvertTo-Json -Depth 5
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText([System.IO.Path]::GetFullPath($SummaryJsonPath), $jsonOut, $utf8NoBom)
}

Write-Host "`n=== Windows Test Matrix Summary: $passedCount / $($manifestSuites.Count) passed, $failures failure(s) (${totalSec}s) ==="
exit $(if ($failures -eq 0) { 0 } else { 1 })
