<#
.SYNOPSIS
    Deterministic release-candidate packager and flat-archive contract verifier.

.DESCRIPTION
    Packages `stellaris_mt_universal_win64.zip` (strictly 7 root entries, zero subfolders),
    writes `SHA256SUMS.txt` and `CANDIDATE_MANIFEST.json`, and optionally renders
    `RELEASE_NOTES.md` from `mt/dist/release_notes/<Tag>.md` (never falling back to a
    hardcoded default tag).
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = "",

    [string]$DllPath = "",

    [Parameter(Mandatory = $true)]
    [string]$OutDir,

    [string]$CommitSha = "",

    [string]$Tag = "",

    [switch]$RenderReleaseNotes
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
} else {
    $RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path
}

if ([string]::IsNullOrWhiteSpace($DllPath)) {
    $DllPath = Join-Path $RepoRoot "mt\build\stellaris_mt.dll"
} else {
    $DllPath = [System.IO.Path]::GetFullPath($DllPath)
}

if (-not (Test-Path -LiteralPath $DllPath -PathType Leaf)) {
    throw "Candidate DLL does not exist: $DllPath"
}

if ([string]::IsNullOrWhiteSpace($CommitSha)) {
    $CommitSha = (& git -C $RepoRoot rev-parse HEAD 2>$null | Out-String).Trim()
}
if ($CommitSha -notmatch '^([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$') {
    throw "Invalid 40/64-char git CommitSha: '$CommitSha'"
}
$CommitSha = $CommitSha.ToLowerInvariant()

# Parse mts::kMtsPluginVersion from mt/src/version_info.h
$verHeader = Join-Path $RepoRoot "mt\src\version_info.h"
if (-not (Test-Path -LiteralPath $verHeader)) {
    throw "Missing version header: $verHeader"
}
$verText = Get-Content -LiteralPath $verHeader -Raw
$m = [regex]::Match($verText, 'kMtsPluginVersion\s*=\s*"([^"]+)"')
if (-not $m.Success) {
    throw "Could not parse mts::kMtsPluginVersion from $verHeader"
}
$pluginVersion = $m.Groups[1].Value

$OutDir = [System.IO.Path]::GetFullPath($OutDir)
if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
}

$stageDir = Join-Path $OutDir "_stage_flat"
if (Test-Path -LiteralPath $stageDir) {
    Remove-Item -LiteralPath $stageDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

try {
    Copy-Item -LiteralPath $DllPath -Destination (Join-Path $stageDir "version.dll") -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot "mt\dist\stellaris_mt.ini.example") -Destination (Join-Path $stageDir "stellaris_mt.ini") -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot "mt\dist\stellaris_mt.ini.example") -Destination (Join-Path $stageDir "stellaris_mt.ini.example") -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot "mt\dist\README.md") -Destination (Join-Path $stageDir "INSTALL.md") -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot "LICENSE") -Destination (Join-Path $stageDir "LICENSE") -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot "THIRD_PARTY_NOTICES.md") -Destination (Join-Path $stageDir "THIRD_PARTY_NOTICES.md") -Force

    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $dllHash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $stageDir "version.dll")).Hash.ToLowerInvariant()
    [System.IO.File]::WriteAllText((Join-Path $stageDir "SHA256SUMS.txt"), "$dllHash  version.dll`n", $utf8NoBom)

    $zipName = "stellaris_mt_universal_win64.zip"
    $zipPath = Join-Path $OutDir $zipName
    if (Test-Path -LiteralPath $zipPath) {
        Remove-Item -LiteralPath $zipPath -Force
    }
    Compress-Archive -Path "$stageDir\*" -DestinationPath $zipPath -CompressionLevel Optimal

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        $entries = @($zip.Entries | ForEach-Object { $_.FullName })
    } finally {
        $zip.Dispose()
    }

    $expected = @(
        "version.dll",
        "stellaris_mt.ini",
        "stellaris_mt.ini.example",
        "INSTALL.md",
        "LICENSE",
        "THIRD_PARTY_NOTICES.md",
        "SHA256SUMS.txt"
    )
    foreach ($e in $expected) {
        if ($entries -notcontains $e) {
            throw "Missing expected flat root entry '$e' in $zipName! Found: $($entries -join ', ')"
        }
    }
    if ($entries.Count -ne $expected.Count) {
        throw "Unexpected archive entry count ($($entries.Count)) in $zipName! Found: $($entries -join ', ')"
    }

    Copy-Item -LiteralPath (Join-Path $stageDir "version.dll") -Destination (Join-Path $OutDir "version.dll") -Force

    $zipHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zipPath).Hash.ToLowerInvariant()
    $topSums = "$dllHash  version.dll`n$zipHash  $zipName`n"
    [System.IO.File]::WriteAllText((Join-Path $OutDir "SHA256SUMS.txt"), $topSums, $utf8NoBom)

    $manifest = [ordered]@{
        schema_version = 1
        commit_sha     = $CommitSha
        plugin_version = $pluginVersion
        zip_name       = $zipName
        dll_sha256     = $dllHash
        zip_sha256     = $zipHash
        entry_count    = $entries.Count
    }
    $manifestJson = ($manifest | ConvertTo-Json -Depth 4) + "`n"
    [System.IO.File]::WriteAllText((Join-Path $OutDir "CANDIDATE_MANIFEST.json"), $manifestJson, $utf8NoBom)

    if ($RenderReleaseNotes) {
        if ([string]::IsNullOrWhiteSpace($Tag)) {
            throw "-RenderReleaseNotes requires an explicit -Tag (no default fallback allowed)."
        }
        if ($Tag -ne $pluginVersion) {
            throw "Tag '$Tag' does not match mts::kMtsPluginVersion '$pluginVersion' in mt/src/version_info.h!"
        }
        $notesSrc = Join-Path $RepoRoot "mt\dist\release_notes\$Tag.md"
        if (-not (Test-Path -LiteralPath $notesSrc -PathType Leaf)) {
            throw "Missing versioned release notes file for tag '$Tag': $notesSrc"
        }
        $rawNotes = [System.IO.File]::ReadAllText($notesSrc, [System.Text.Encoding]::UTF8)
        $rendered = ($rawNotes -replace "`r`n", "`n").
            Replace("__TAG__", $Tag).
            Replace("__COMMIT_SHA__", $CommitSha).
            Replace("__DLL_SHA256__", $dllHash).
            Replace("__ZIP_SHA256__", $zipHash).TrimEnd() + "`n"
        [System.IO.File]::WriteAllText((Join-Path $OutDir "RELEASE_NOTES.md"), $rendered, $utf8NoBom)
    }

    Write-Host "  [PASS] Packaged candidate in ${OutDir}:"
    Write-Host "         commit_sha     = $CommitSha"
    Write-Host "         plugin_version = $pluginVersion"
    Write-Host "         version.dll    = $dllHash"
    Write-Host "         $zipName = $zipHash"
} finally {
    if (Test-Path -LiteralPath $stageDir) {
        Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
