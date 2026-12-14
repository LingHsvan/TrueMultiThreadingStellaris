<#
.SYNOPSIS
    Fail-closed Windows Microsoft Defender candidate scanner & post-scan integrity verifier.

.DESCRIPTION
    Enforces SUPPLY_CHAIN_SECURITY §4 Windows malware scanning rules:
      1. Verifies Microsoft Defender Antivirus status via `Get-MpComputerStatus` (service & AV
         enabled, non-empty platform/engine/signature versions, fresh `AntivirusSignatureLastUpdated`),
         and resolves `MpCmdRun.exe`.
      2. Snapshots pre-existing `Get-MpThreatDetection` IDs, pre-scan file existence, byte sizes,
         and SHA-256 digests BEFORE invoking any scan.
      3. Runs `MpCmdRun.exe -Scan -ScanType 3 -File <Target>` on each required candidate target
         (e.g. Windows candidate ZIP, standalone `version.dll`, and ZIP-extracted `version.dll`).
      4. NEVER trusts exit code `0` alone:
         - Queries `Get-MpThreatDetection` for any newly created detection ID, any detection within
           the scan time window, OR any detection whose `Resources` references a scanned target path.
         - Verifies every target file still exists on disk after scanning (not quarantined/deleted)
           and its post-scan SHA-256 matches its pre-scan SHA-256 bit-for-bit.
      5. Emits a sanitized, locale-independent UTF-8 JSON report (zero tokens, zero personal user
         paths) and exits non-zero on engine unavailability, stale signatures, scan error, threat
         detection, missing file, or hash mutation.
#>
[CmdletBinding()]
param(
    [string[]]$TargetFiles = @(),

    [string]$CandidateDir = "",

    [string]$ExtractedDir = "",

    [Parameter(Mandatory = $true)]
    [string]$ReportOut,

    [int]$MaxSignatureAgeHours = 168
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Protect-SanitizedText([string]$Text, [string[]]$KnownPaths) {
    if ([string]::IsNullOrEmpty($Text)) {
        return ""
    }
    $clean = $Text
    foreach ($kp in $KnownPaths) {
        if (-not [string]::IsNullOrWhiteSpace($kp)) {
            $clean = $clean.Replace($kp, "<SCAN_TARGET>")
            $clean = $clean.Replace(($kp -replace '\\', '/'), "<SCAN_TARGET>")
        }
    }
    $clean = [regex]::Replace($clean, '(?i)[A-Za-z]:\\Users\\[^\\\s"''<>|]+', '<REDACTED_WIN_USER>')
    $clean = [regex]::Replace($clean, '(?i)[A-Za-z]:/Users/[^/\s"''<>|]+', '<REDACTED_WIN_USER>')
    $clean = [regex]::Replace($clean, '/(?:Users|home)/[^/\s"''<>|]+', '<REDACTED_POSIX_USER>')
    $clean = [regex]::Replace($clean, '\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b', '<REDACTED_TOKEN>')
    $clean = [regex]::Replace($clean, '\bgithub_pat_[A-Za-z0-9_]{20,}\b', '<REDACTED_TOKEN>')
    return $clean.Trim()
}

function Resolve-MpCmdRunExecutable {
    $platformRoot = Join-Path $env:ProgramData "Microsoft\Windows Defender\Platform"
    if (Test-Path -LiteralPath $platformRoot -PathType Container) {
        $versioned = New-Object System.Collections.Generic.List[object]
        $fallbackCurrent = $null
        foreach ($dir in @(Get-ChildItem -LiteralPath $platformRoot -Directory -ErrorAction SilentlyContinue)) {
            $exe = Join-Path $dir.FullName "MpCmdRun.exe"
            if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
                continue
            }
            $verPart = ($dir.Name -replace '-.*$', '')
            $parsedVer = $null
            if ([version]::TryParse($verPart, [ref]$parsedVer)) {
                $versioned.Add([PSCustomObject]@{ Version = $parsedVer; Path = $exe })
            } elseif ($dir.Name -ieq "CurrentVersion") {
                $fallbackCurrent = $exe
            }
        }
        if ($versioned.Count -gt 0) {
            $best = $versioned | Sort-Object -Property Version -Descending | Select-Object -First 1
            return $best.Path
        }
        if ($fallbackCurrent) {
            return $fallbackCurrent
        }
    }

    $progFilesExe = Join-Path $env:ProgramFiles "Windows Defender\MpCmdRun.exe"
    if (Test-Path -LiteralPath $progFilesExe -PathType Leaf) {
        return $progFilesExe
    }
    return ""
}

$targets = New-Object System.Collections.Generic.List[object]
if (-not [string]::IsNullOrWhiteSpace($CandidateDir)) {
    $candAbs = [System.IO.Path]::GetFullPath($CandidateDir)
    $targets.Add([PSCustomObject]@{
        Role = "candidate_zip"
        Path = (Join-Path $candAbs "stellaris_mt_universal_win64.zip")
    })
    $targets.Add([PSCustomObject]@{
        Role = "standalone_dll"
        Path = (Join-Path $candAbs "version.dll")
    })
    if (-not [string]::IsNullOrWhiteSpace($ExtractedDir)) {
        $extAbs = [System.IO.Path]::GetFullPath($ExtractedDir)
        $targets.Add([PSCustomObject]@{
            Role = "extracted_dll"
            Path = (Join-Path $extAbs "version.dll")
        })
    }
}

$idx = 0
foreach ($tf in $TargetFiles) {
    if ([string]::IsNullOrWhiteSpace($tf)) {
        continue
    }
    $targets.Add([PSCustomObject]@{
        Role = "target_$idx"
        Path = [System.IO.Path]::GetFullPath($tf)
    })
    $idx++
}

if ($targets.Count -eq 0) {
    throw "scan_defender.ps1 requires either -CandidateDir (with optional -ExtractedDir) or non-empty -TargetFiles."
}

$allKnownPaths = @($targets | ForEach-Object { $_.Path })
$failures = New-Object System.Collections.Generic.List[string]
$scanStartedUtc = [DateTime]::UtcNow
$windowFloorUtc = $scanStartedUtc.AddSeconds(-3)

$engineInfo = [ordered]@{
    engine_available                 = $false
    am_service_enabled               = $false
    antivirus_enabled                = $false
    product_version                  = ""
    engine_version                   = ""
    signature_version                = ""
    signature_last_updated_utc       = ""
    signature_age_hours              = -1.0
}

$mpCmdRun = ""
try {
    $mpCmdRun = Resolve-MpCmdRunExecutable
    $mpStatus = Get-MpComputerStatus -ErrorAction Stop

    $engineInfo.am_service_enabled = [bool]$mpStatus.AMServiceEnabled
    $engineInfo.antivirus_enabled  = [bool]$mpStatus.AntivirusEnabled
    $engineInfo.product_version    = "$($mpStatus.AMProductVersion)".Trim()
    $engineInfo.engine_version     = "$($mpStatus.AMEngineVersion)".Trim()
    $engineInfo.signature_version  = "$($mpStatus.AntivirusSignatureVersion)".Trim()

    if ($null -ne $mpStatus.AntivirusSignatureLastUpdated) {
        $sigUtc = ([DateTime]$mpStatus.AntivirusSignatureLastUpdated).ToUniversalTime()
        $engineInfo.signature_last_updated_utc = $sigUtc.ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)
        $ageHours = [Math]::Round(($scanStartedUtc - $sigUtc).TotalHours, 2)
        $engineInfo.signature_age_hours = $ageHours
        if ($ageHours -gt $MaxSignatureAgeHours) {
            $failures.Add("Defender signature database is stale ($ageHours hours old > limit $MaxSignatureAgeHours hours).")
        }
    } else {
        $failures.Add("Defender AntivirusSignatureLastUpdated is missing.")
    }

    if ([string]::IsNullOrWhiteSpace($mpCmdRun)) {
        $failures.Add("MpCmdRun.exe executable not found on Windows host.")
    }
    if (-not $engineInfo.am_service_enabled -or -not $engineInfo.antivirus_enabled) {
        $failures.Add("Microsoft Defender service or antivirus engine is disabled.")
    }
    if ([string]::IsNullOrWhiteSpace($engineInfo.signature_version) -or $engineInfo.signature_version -eq "0.0.0.0") {
        $failures.Add("Microsoft Defender antivirus signature version is empty or 0.0.0.0.")
    }

    if ($failures.Count -eq 0) {
        $engineInfo.engine_available = $true
    }
} catch {
    $errMsg = Protect-SanitizedText "$_" $allKnownPaths
    $failures.Add("Failed to query Microsoft Defender status: $errMsg")
}

# Snapshot pre-existing threat detection IDs so historical unrelated detections do not cause false alarms,
# while ANY new detection during the scan window OR any detection referencing our target files is caught.
$preDetectionIds = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
if ($engineInfo.engine_available) {
    try {
        foreach ($d in @(Get-MpThreatDetection -ErrorAction Stop)) {
            if ($null -ne $d -and -not [string]::IsNullOrWhiteSpace("$($d.DetectionID)")) {
                [void]$preDetectionIds.Add("$($d.DetectionID)")
            }
        }
    } catch {
        $errMsg = Protect-SanitizedText "$_" $allKnownPaths
        $failures.Add("Failed to read baseline Get-MpThreatDetection records: $errMsg")
        $engineInfo.engine_available = $false
    }
}

$fileResults = New-Object System.Collections.Generic.List[object]

foreach ($t in $targets) {
    $role = $t.Role
    $fullPath = $t.Path
    $fileName = [System.IO.Path]::GetFileName($fullPath)

    $preExists = Test-Path -LiteralPath $fullPath -PathType Leaf
    $preSha = ""
    $preSize = 0L
    if ($preExists) {
        $preItem = Get-Item -LiteralPath $fullPath
        $preSize = [int64]$preItem.Length
        $preSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $fullPath).Hash.ToLowerInvariant()
    } else {
        $failures.Add("Target file '$fileName' ($role) missing before scan.")
    }

    $exitCode = -1
    $cmdOutput = ""
    if ($engineInfo.engine_available -and $preExists) {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $rawOut = (& $mpCmdRun -Scan -ScanType 3 -File $fullPath 2>&1 | Out-String)
            $exitCode = $LASTEXITCODE
            $cmdOutput = Protect-SanitizedText $rawOut $allKnownPaths
        } finally {
            $ErrorActionPreference = $prevEap
        }
        if ($exitCode -ne 0) {
            $failures.Add("MpCmdRun.exe returned non-zero exit code ($exitCode) for '$fileName' ($role).")
        }
    }

    # Re-check target file existence & SHA-256 immediately after MpCmdRun completes
    $postExists = Test-Path -LiteralPath $fullPath -PathType Leaf
    $postSha = ""
    $postSize = 0L
    if ($postExists) {
        $postItem = Get-Item -LiteralPath $fullPath
        $postSize = [int64]$postItem.Length
        $postSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $fullPath).Hash.ToLowerInvariant()
    } else {
        $failures.Add("Target file '$fileName' ($role) missing after Defender scan (possible quarantine/remediation despite exit code $exitCode)!")
    }

    $shaUnchanged = ($preExists -and $postExists -and ($preSha -ne "") -and ($preSha -eq $postSha))
    if ($preExists -and $postExists -and -not $shaUnchanged) {
        $failures.Add("Target file '$fileName' ($role) SHA-256 mutated during Defender scan ($preSha -> $postSha)!")
    }

    # Inspect Get-MpThreatDetection even when MpCmdRun returned exit code 0!
    $matchedThreats = New-Object System.Collections.Generic.List[object]
    if ($engineInfo.engine_available) {
        try {
            $normTarget = ($fullPath -replace '/', '\')
            foreach ($d in @(Get-MpThreatDetection -ErrorAction Stop)) {
                if ($null -eq $d) { continue }
                $detId = "$($d.DetectionID)"
                $isNewId = (-not [string]::IsNullOrWhiteSpace($detId)) -and (-not $preDetectionIds.Contains($detId))

                $inTimeWindow = $false
                $initUtcStr = ""
                if ($null -ne $d.InitialDetectionTime) {
                    $initUtc = ([DateTime]$d.InitialDetectionTime).ToUniversalTime()
                    $initUtcStr = $initUtc.ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)
                    if ($initUtc -ge $windowFloorUtc) { $inTimeWindow = $true }
                }
                if ($null -ne $d.LastThreatStatusChangeTime) {
                    $chgUtc = ([DateTime]$d.LastThreatStatusChangeTime).ToUniversalTime()
                    if ($chgUtc -ge $windowFloorUtc) { $inTimeWindow = $true }
                }

                $matchesPath = $false
                foreach ($res in @($d.Resources)) {
                    if ([string]::IsNullOrWhiteSpace("$res")) { continue }
                    $normRes = ("$res" -replace '/', '\')
                    if ($normRes.IndexOf($normTarget, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                        $matchesPath = $true
                        break
                    }
                }

                if ($matchesPath -or $isNewId -or $inTimeWindow) {
                    $matchedThreats.Add([ordered]@{
                        detection_id               = $detId
                        threat_id                  = "$($d.ThreatID)"
                        initial_detection_time_utc = $initUtcStr
                        matched_target_path        = $matchesPath
                        detected_in_scan_window    = ($isNewId -or $inTimeWindow)
                        action_success             = [bool]$d.ActionSuccess
                    })
                }
            }
        } catch {
            $errMsg = Protect-SanitizedText "$_" $allKnownPaths
            $failures.Add("Failed to query post-scan Get-MpThreatDetection for '$fileName' ($role): $errMsg")
        }
    }

    if ($matchedThreats.Count -gt 0) {
        $failures.Add("Defender recorded $($matchedThreats.Count) threat detection(s) for '$fileName' ($role) (exit_code=$exitCode)!")
    }

    $fileStatus = if (
        $engineInfo.engine_available -and
        $preExists -and
        $postExists -and
        ($exitCode -eq 0) -and
        $shaUnchanged -and
        ($matchedThreats.Count -eq 0)
    ) { "clean" } else { "failed" }

    $fileResults.Add([ordered]@{
        role                 = $role
        file_name            = $fileName
        status               = $fileStatus
        mpcmdrun_exit_code   = $exitCode
        pre_exists           = $preExists
        post_exists          = $postExists
        pre_size             = $preSize
        post_size            = $postSize
        pre_sha256           = $preSha
        post_sha256          = $postSha
        sha256_unchanged     = $shaUnchanged
        threat_detections    = @($matchedThreats.ToArray())
        mpcmdrun_output      = $cmdOutput
    })
}

$scanCompletedUtc = [DateTime]::UtcNow
$overallStatus = if ($failures.Count -eq 0) { "passed" } else { "failed" }

$report = [ordered]@{
    schema_version     = 1
    scanner            = "microsoft-defender"
    overall_status     = $overallStatus
    scan_started_utc   = $scanStartedUtc.ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)
    scan_completed_utc = $scanCompletedUtc.ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)
    engine             = $engineInfo
    files_scanned      = $fileResults.Count
    targets            = @($fileResults.ToArray())
    failures           = @($failures.ToArray())
}

$reportAbs = [System.IO.Path]::GetFullPath($ReportOut)
$reportDir = [System.IO.Path]::GetDirectoryName($reportAbs)
if (-not [string]::IsNullOrWhiteSpace($reportDir) -and -not (Test-Path -LiteralPath $reportDir)) {
    New-Item -ItemType Directory -Force -Path $reportDir | Out-Null
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$jsonText = ($report | ConvertTo-Json -Depth 8) + "`n"
[System.IO.File]::WriteAllText($reportAbs, $jsonText, $utf8NoBom)

if ($overallStatus -ne "passed") {
    foreach ($f in $failures) {
        Write-Error "[DEFENDER SCAN BLOCKED] $f" -ErrorAction Continue
    }
    exit 1
}

Write-Host "[PASS] Microsoft Defender scan verified $($fileResults.Count) file(s) clean (sig=$($engineInfo.signature_version), 0 detections, 100% pre/post SHA-256 parity)."
exit 0
