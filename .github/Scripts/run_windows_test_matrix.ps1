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

    [switch]$VerifyRootBuildOutput,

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
$mtBuildDir   = Join-Path $mtRoot "build"
$manifestPath = Join-Path $testSrcDir "windows_test_suites.txt"
$isoScript    = Join-Path $RepoRoot ".github\Scripts\build_isolated_test.ps1"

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

# 2. Verify parity with .github/Scripts/build_isolated_test.ps1 $suiteTable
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

if ($failures -eq 0) {
    Write-Host "  [PASS] Windows test manifest parity: $($manifestSuites.Count) registered == $($diskCppSuites.Count) mt/test/test_*.cpp == build_isolated_test.ps1"
}

if ($VerifyRootBuildOutput) {
    $rootBuildDir = Join-Path $RepoRoot "build"
    $rootDll      = Join-Path $rootBuildDir "version.dll"
    $rootIni      = Join-Path $rootBuildDir "stellaris_mt.ini"
    $mtDll        = Join-Path $mtBuildDir "stellaris_mt.dll"
    $exampleIni   = Join-Path $mtRoot "dist\stellaris_mt.ini.example"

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
            Write-Host "  [FAIL] build\version.dll SHA-256 ($hRootDll) != mt\build\stellaris_mt.dll ($hMtDll)"
            $failures++
        }
        if ($hRootIni -ne $hExIni) {
            Write-Host "  [FAIL] build\stellaris_mt.ini SHA-256 ($hRootIni) != mt\dist\stellaris_mt.ini.example ($hExIni)"
            $failures++
        }
        if ($failures -eq 0) {
            Write-Host "  [PASS] Root build.bat outputs verified: build\version.dll ($hRootDll) & build\stellaris_mt.ini"
        }
    }
}

if ($VerifyManifestOnly) {
    if ($failures -gt 0) { exit 1 }
    exit 0
}

# 3. Verify 1:1 parity with compiled mt/build/test_*.exe binaries
if (-not (Test-Path -LiteralPath $mtBuildDir)) {
    Write-Host "  [FAIL] Build directory does not exist: $mtBuildDir"
    exit 1
}

$builtExes = @(
    Get-ChildItem -LiteralPath $mtBuildDir -File -Filter "test_*.exe" |
    ForEach-Object { [System.IO.Path]::GetFileNameWithoutExtension($_.Name) } |
    Sort-Object
)

$missingExes = @($manifestSuites | Where-Object { $builtExes -notcontains $_ })
$extraExes   = @($builtExes | Where-Object { -not $seenManifest.Contains($_) })

if ($missingExes.Count -gt 0) {
    Write-Host "  [FAIL] Missing compiled test executable(s) in mt\build: $($missingExes -join ', ')"
    $failures++
}
if ($extraExes.Count -gt 0) {
    Write-Host "  [FAIL] Unregistered test executable(s) in mt\build: $($extraExes -join ', ')"
    $failures++
}
if ($failures -gt 0) {
    exit 1
}

# 4. Run all suites with strict per-suite timeout from working directory mt\
$results = New-Object System.Collections.Generic.List[object]
$swTotal = [System.Diagnostics.Stopwatch]::StartNew()

foreach ($suite in $manifestSuites) {
    $exePath = Join-Path $mtBuildDir "$suite.exe"
    Write-Host "=== Running $suite.exe (timeout=${PerSuiteTimeoutSec}s) ==="
    $sw = [System.Diagnostics.Stopwatch]::StartNew()

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName               = $exePath
    $psi.WorkingDirectory       = $mtRoot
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
