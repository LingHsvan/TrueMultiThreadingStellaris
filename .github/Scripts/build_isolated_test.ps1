<#
.SYNOPSIS
    Hermetic single-suite C++20 compiler and test runner for parallel coding agents.

.DESCRIPTION
    Compiles and runs any single `mt/test/test_*.cpp` suite (or `rip_profiler`) inside a
    unique temporary `/Fo` + `/Fd` scratch directory completely outside `mt\build\`.
    Prevents concurrent `cl.exe` workers from colliding on `mt\build\obj\vc140.pdb` (C1041),
    never writes `stellaris_mt.ini` beside `test_hook.exe`, enforces a process execution
    timeout so crashed Win32 dialogs cannot hang an agent, and supports atomic
    `*.unfinished` -> `*.log` log output.

.EXAMPLE
    & "$PWD\.github\Scripts\build_isolated_test.ps1" -Test test_hook
    & "$PWD\.github\Scripts\build_isolated_test.ps1" -Test test_ai -CompileOnly
    & "$PWD\.github\Scripts\build_isolated_test.ps1" -Test test_v314_daily_micro -TimeoutSec 240
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Test,

    [string]$ScratchDir = "",

    [string]$LogPath = "",

    [int]$TimeoutSec = 180,

    [string[]]$ExtraSources = @(),

    [string[]]$ExtraDefines = @(),

    [string]$TestArgs = "",

    [switch]$CompileOnly,

    [switch]$KeepScratch
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$mtRoot   = Join-Path $repoRoot "mt"

# Normalize suite name (accepts "test_hook", "test_hook.cpp", "mt/test/test_hook.cpp", or "rip_profiler")
$suiteName = [System.IO.Path]::GetFileNameWithoutExtension($Test)
if ([string]::IsNullOrWhiteSpace($suiteName)) {
    throw "Invalid -Test value: '$Test'"
}

function Find-VcVars64 {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path -LiteralPath $vswhere) {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $instPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null | Select-Object -First 1
        $ErrorActionPreference = $prevEap
        if (-not [string]::IsNullOrWhiteSpace($instPath)) {
            $cand = Join-Path $instPath.Trim() "VC\Auxiliary\Build\vcvars64.bat"
            if (Test-Path -LiteralPath $cand) {
                return $cand
            }
        }
    }
    foreach ($drv in @("C", "D", "E", "F")) {
        foreach ($yr in @("2026", "18", "2022", "2019")) {
            foreach ($ed in @("Community", "Professional", "Enterprise", "BuildTools", "Preview")) {
                foreach ($layout in @(
                    "${drv}:\Program Files\Microsoft Visual Studio\${yr}\${ed}\VC\Auxiliary\Build\vcvars64.bat",
                    "${drv}:\Program Files (x86)\Microsoft Visual Studio\${yr}\${ed}\VC\Auxiliary\Build\vcvars64.bat",
                    "${drv}:\VisualStudio\${yr}\${ed}\VC\Auxiliary\Build\vcvars64.bat"
                )) {
                    if (Test-Path -LiteralPath $layout) {
                        return $layout
                    }
                }
            }
        }
        $flat = "${drv}:\VisualStudio\VC\Auxiliary\Build\vcvars64.bat"
        if (Test-Path -LiteralPath $flat) {
            return $flat
        }
    }
    throw "Could not locate Visual Studio x64 C++ Build Tools (vcvars64.bat)."
}

# Dependency matrix matching mt\build.bat
$suiteTable = @{
    "test_hook" = @{
        TestSrc  = "test\test_hook.cpp"
        Asm      = $true
        Mimalloc = $false
        Sources  = @("src\config.cpp", "src\hook.cpp", "src\mem_diag.cpp", "src\topology.cpp", "src\target_detect.cpp", "src\probe.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_mem_diag" = @{
        TestSrc  = "test\test_mem_diag.cpp"
        Asm      = $false
        Mimalloc = $true
        Sources  = @("src\hook.cpp", "src\mem_diag.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib", "advapi32.lib", "bcrypt.lib")
    }
    "test_target_detect" = @{
        TestSrc  = "test\test_target_detect.cpp"
        Asm      = $true
        Mimalloc = $true
        Sources  = @(
            "src\config.cpp", "src\hook.cpp", "src\mem_diag.cpp", "src\topology.cpp", "src\target_detect.cpp", "src\probe.cpp",
            "src\v314\v314_dispatch.cpp", "src\v314\opt_v314_allocator.cpp", "src\v314\opt_v314_fastmath.cpp",
            "src\v314\opt_v314_distmatrix.cpp", "src\v314\opt_v314_scheduler.cpp", "src\v314\opt_v314_ai.cpp",
            "src\v314\opt_v314_daily.cpp", "src\v314\opt_v314_micro.cpp", "src\v314\opt_v314_pops_trade.cpp",
            "src\v314\opt_v314_render.cpp"
        )
        Defines  = @("/DMTS_ENABLE_V314_MODULES")
        Libs     = @("kernel32.lib", "user32.lib", "advapi32.lib", "bcrypt.lib")
    }
    "test_distmatrix" = @{
        TestSrc  = "test\test_distmatrix.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\hook.cpp", "src\opt_distmatrix.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_allocator" = @{
        TestSrc  = "test\test_allocator.cpp"
        Asm      = $false
        Mimalloc = $true
        Sources  = @("src\hook.cpp", "src\opt_allocator.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib", "advapi32.lib", "bcrypt.lib")
    }
    "test_scheduler" = @{
        TestSrc  = "test\test_scheduler.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\hook.cpp", "src\topology.cpp", "src\opt_scheduler.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_ai" = @{
        TestSrc  = "test\test_ai.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\hook.cpp", "src\opt_ai.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_daily" = @{
        TestSrc  = "test\test_daily.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\hook.cpp", "src\opt_daily.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_micro" = @{
        TestSrc  = "test\test_micro.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\hook.cpp", "src\opt_micro.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s4_daily" = @{
        TestSrc  = "test\test_s4_daily.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\hook.cpp", "src\opt_s4_daily.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s4_micro" = @{
        TestSrc  = "test\test_s4_micro.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\hook.cpp", "src\opt_s4_micro.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s4_ai" = @{
        TestSrc  = "test\test_s4_ai.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\hook.cpp", "src\opt_s4_ai.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s5_daily" = @{
        TestSrc  = "test\test_s5_daily.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\hook.cpp", "src\opt_s5_daily.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s6_render" = @{
        TestSrc  = "test\test_s6_render.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\hook.cpp", "src\opt_s6_render.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s7m_species_ethic" = @{
        TestSrc  = "test\test_s7m_species_ethic.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\config.cpp", "src\hook.cpp", "src\opt_s7m_species_ethic.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s7m_army" = @{
        TestSrc  = "test\test_s7m_army.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\config.cpp", "src\hook.cpp", "src\opt_s7m_army.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s7m_colony" = @{
        TestSrc  = "test\test_s7m_colony.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\config.cpp", "src\hook.cpp", "src\topology.cpp", "src\opt_s7m_colony.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s7m_border" = @{
        TestSrc  = "test\test_s7m_border.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\config.cpp", "src\hook.cpp", "src\opt_s7m_border.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s7_interior" = @{
        TestSrc  = "test\test_s7_interior.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\config.cpp", "src\hook.cpp", "src\opt_s7_interior.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s7_popmod" = @{
        TestSrc  = "test\test_s7_popmod.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\config.cpp", "src\hook.cpp", "src\opt_s7_popmod.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s8a_popmod_lazy" = @{
        TestSrc  = "test\test_s8a_popmod_lazy.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\config.cpp", "src\hook.cpp", "src\opt_s8a_popmod_lazy.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s8b_fleet_serial" = @{
        TestSrc  = "test\test_s8b_fleet_serial.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\config.cpp", "src\hook.cpp", "src\opt_s8b_fleet_serial.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s8c_pop_daily" = @{
        TestSrc  = "test\test_s8c_pop_daily.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\config.cpp", "src\hook.cpp", "src\opt_s8c_pop_daily.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s8d_storm_vis" = @{
        TestSrc  = "test\test_s8d_storm_vis.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\config.cpp", "src\hook.cpp", "src\topology.cpp", "src\opt_s8d_storm_vis.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s9a_phase4_fleet" = @{
        TestSrc  = "test\test_s9a_phase4_fleet.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\config.cpp", "src\hook.cpp", "src\opt_s9a_phase4_fleet.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s9b_weapon_target" = @{
        TestSrc  = "test\test_s9b_weapon_target.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\config.cpp", "src\hook.cpp", "src\opt_s9b_weapon_target.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s9c_ship_dmgmath" = @{
        TestSrc  = "test\test_s9c_ship_dmgmath.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\config.cpp", "src\hook.cpp", "src\opt_s9c_ship_dmgmath.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s9d_sys3d_render" = @{
        TestSrc  = "test\test_s9d_sys3d_render.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\config.cpp", "src\hook.cpp", "src\opt_s9d_sys3d_render.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_s9_umbrella" = @{
        TestSrc  = "test\test_s9_umbrella.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\config.cpp", "src\hook.cpp", "src\opt_s9_combat.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_v314_alloc_math" = @{
        TestSrc  = "test\test_v314_alloc_math.cpp"
        Asm      = $false
        Mimalloc = $true
        Sources  = @("src\hook.cpp", "src\v314\opt_v314_allocator.cpp", "src\v314\opt_v314_fastmath.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib", "advapi32.lib", "bcrypt.lib")
    }
    "test_v314_scheduler" = @{
        TestSrc  = "test\test_v314_scheduler.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\hook.cpp", "src\topology.cpp", "src\v314\opt_v314_scheduler.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_v314_graph_ai" = @{
        TestSrc  = "test\test_v314_graph_ai.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\hook.cpp", "src\v314\opt_v314_distmatrix.cpp", "src\v314\opt_v314_ai.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_v314_daily_micro" = @{
        TestSrc  = "test\test_v314_daily_micro.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\hook.cpp", "src\v314\opt_v314_daily.cpp", "src\v314\opt_v314_micro.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_v314_pops_trade" = @{
        TestSrc  = "test\test_v314_pops_trade.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\hook.cpp", "src\v314\opt_v314_pops_trade.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "test_v314_render" = @{
        TestSrc  = "test\test_v314_render.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @("src\hook.cpp", "src\v314\opt_v314_render.cpp")
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
    "rip_profiler" = @{
        TestSrc  = "tools\rip_profiler.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = @()
        Defines  = @()
        Libs     = @("dbghelp.lib", "winmm.lib", "kernel32.lib")
    }
}

$spec = $null
if ($suiteTable.ContainsKey($suiteName)) {
    $spec = $suiteTable[$suiteName]
} else {
    $candidateTest = Join-Path $mtRoot "test\$suiteName.cpp"
    if (-not (Test-Path -LiteralPath $candidateTest)) {
        throw "Unknown test suite '$suiteName' and '$candidateTest' was not found."
    }
    $stem = $suiteName -replace '^test_', ''
    $inferred = @("src\hook.cpp")
    if (Test-Path -LiteralPath (Join-Path $mtRoot "src\opt_$stem.cpp")) {
        $inferred += "src\opt_$stem.cpp"
    } elseif (Test-Path -LiteralPath (Join-Path $mtRoot "src\v314\opt_$stem.cpp")) {
        $inferred += "src\v314\opt_$stem.cpp"
    }
    $spec = @{
        TestSrc  = "test\$suiteName.cpp"
        Asm      = $false
        Mimalloc = $false
        Sources  = $inferred
        Defines  = @()
        Libs     = @("kernel32.lib", "user32.lib")
    }
}

$testSrcAbs = Join-Path $mtRoot $spec.TestSrc
if (-not (Test-Path -LiteralPath $testSrcAbs)) {
    throw "Test source file does not exist: $testSrcAbs"
}

$autoCreatedScratch = $false
if ([string]::IsNullOrWhiteSpace($ScratchDir)) {
    $uid = [guid]::NewGuid().ToString("N").Substring(0, 8)
    $ScratchDir = Join-Path ([System.IO.Path]::GetTempPath()) "mts_iso_${suiteName}_${PID}_${uid}"
    $autoCreatedScratch = $true
} else {
    $ScratchDir = [System.IO.Path]::GetFullPath($ScratchDir)
    # Refuse to collide directly with mt\build or mt\build\obj
    $mtBuildNorm = [System.IO.Path]::GetFullPath((Join-Path $mtRoot "build")).TrimEnd('\')
    $scratchNorm = $ScratchDir.TrimEnd('\')
    if (($scratchNorm -ieq $mtBuildNorm) -or ($scratchNorm -ieq "$mtBuildNorm\obj")) {
        throw "Refusing to use shared '$ScratchDir' as -ScratchDir! Pass an isolated scratch subdirectory or omit -ScratchDir."
    }
}

$objDir = Join-Path $ScratchDir "obj"
$runBuildDir = Join-Path $ScratchDir "build\w_scaffold"
New-Item -ItemType Directory -Force -Path $objDir | Out-Null
New-Item -ItemType Directory -Force -Path $runBuildDir | Out-Null

# Enforce test_hook contract: never allow a stray stellaris_mt.ini inside the scratch workspace
Remove-Item -Force -ErrorAction SilentlyContinue `
    (Join-Path $ScratchDir "stellaris_mt.ini"), `
    (Join-Path $ScratchDir "build\stellaris_mt.ini")

$logUnfinished = ""
if (-not [string]::IsNullOrWhiteSpace($LogPath)) {
    $LogPath = [System.IO.Path]::GetFullPath($LogPath)
    $logParent = Split-Path -Parent $LogPath
    if (-not (Test-Path -LiteralPath $logParent)) {
        New-Item -ItemType Directory -Force -Path $logParent | Out-Null
    }
    $logUnfinished = "$LogPath.unfinished"
    Remove-Item -Force -ErrorAction SilentlyContinue $LogPath, $logUnfinished
}

function Write-StepLog([string]$Text) {
    Write-Host $Text
    if (-not [string]::IsNullOrWhiteSpace($logUnfinished)) {
        Add-Content -LiteralPath $logUnfinished -Value $Text -Encoding UTF8
    }
}

$exitCode = 0
try {
    $clInPath = $null -ne (Get-Command cl.exe -ErrorAction SilentlyContinue)
    $vcvars = ""
    if (-not $clInPath) {
        $vcvars = Find-VcVars64
    }

    $exeOut = Join-Path $ScratchDir "$suiteName.exe"
    $pdbOut = Join-Path $objDir "vc.pdb"
    $srcInc = Join-Path $mtRoot "src"

    $extraObjs = @()
    $cmdLines = @("@echo off")
    if (-not $clInPath) {
        $cmdLines += "call `"$vcvars`" >nul"
        $cmdLines += "if errorlevel 1 exit /b 1"
    }

    if ($spec.Asm) {
        $asmSrc = Join-Path $mtRoot "src\trampoline.asm"
        $asmObj = Join-Path $objDir "trampoline.obj"
        $cmdLines += "ml64 /nologo /c /Fo`"$asmObj`" `"$asmSrc`""
        $cmdLines += "if errorlevel 1 exit /b 1"
        $extraObjs += "`"$asmObj`""
    }

    $mimallocFlags = @()
    if ($spec.Mimalloc) {
        $miSrc = Join-Path $mtRoot "third_party\mimalloc\src\static.c"
        $miInc = Join-Path $mtRoot "third_party\mimalloc\include"
        $miObj = Join-Path $objDir "mimalloc_static.obj"
        $miPdb = Join-Path $objDir "vc_mi.pdb"
        $cmdLines += "cl /nologo /c /O2 /Oi /MT /W3 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX /DMI_STATIC_LIB /DMI_BUILD_RELEASE /DMI_DEBUG=0 /DMI_WIN_USE_FLS /DMI_SKIP_COLLECT_ON_EXIT /DMI_USE_RTLGENRANDOM /I`"$miInc`" /Fo`"$miObj`" /Fd`"$miPdb`" `"$miSrc`""
        $cmdLines += "if errorlevel 1 exit /b 1"
        $extraObjs += "`"$miObj`""
        $mimallocFlags = @("/DMI_STATIC_LIB", "/DMI_BUILD_RELEASE", "/DMI_DEBUG=0", "/I`"$miInc`"")
    }

    $cppInputs = @("`"$testSrcAbs`"")
    foreach ($relSrc in $spec.Sources) {
        $absSrc = Join-Path $mtRoot $relSrc
        if (-not (Test-Path -LiteralPath $absSrc)) {
            throw "Required dependency source missing: $absSrc"
        }
        $cppInputs += "`"$absSrc`""
    }
    foreach ($es in $ExtraSources) {
        $absEs = if ([System.IO.Path]::IsPathRooted($es)) { $es } else { Join-Path $repoRoot $es }
        $cppInputs += "`"$absEs`""
    }

    $allDefines = @($spec.Defines) + @($ExtraDefines)
    $defStr  = ($allDefines -join " ")
    $miStr   = ($mimallocFlags -join " ")
    $srcStr  = ($cppInputs -join " ")
    $objStr  = ($extraObjs -join " ")
    $libStr  = ($spec.Libs -join " ")

    $clCmd = "cl /nologo /MP /O2 /Oi /EHsc /MT /W4 /std:c++20 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX $defStr $miStr /I`"$srcInc`" /Fo`"$objDir\\`" /Fd`"$pdbOut`" /Fe`"$exeOut`" $srcStr $objStr /link /INCREMENTAL:NO $libStr"
    $cmdLines += $clCmd
    $cmdLines += "exit /b %ERRORLEVEL%"

    $compileBat = Join-Path $ScratchDir "_compile_isolated.bat"
    [System.IO.File]::WriteAllText($compileBat, (($cmdLines -join "`r`n") + "`r`n"), [System.Text.Encoding]::ASCII)

    Write-StepLog "=== [1/2] Isolated Compile: $suiteName (scratch=$ScratchDir) ==="
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $compileOut = & cmd.exe /c "`"$compileBat`"" 2>&1
    $compileExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    foreach ($line in $compileOut) {
        Write-StepLog "$line"
    }
    if ($compileExit -ne 0 -or -not (Test-Path -LiteralPath $exeOut)) {
        Write-StepLog "[FAIL] Compilation failed for $suiteName (exit=$compileExit)"
        $exitCode = if ($compileExit -ne 0) { $compileExit } else { 1 }
    } elseif (-not $CompileOnly) {
        $effectiveArgs = $TestArgs
        if ($suiteName -eq "rip_profiler" -and [string]::IsNullOrWhiteSpace($effectiveArgs)) {
            $effectiveArgs = "--selftest"
        }
        Write-StepLog "=== [2/2] Isolated Run: $exeOut $effectiveArgs (timeout=${TimeoutSec}s) ==="

        $stdoutFile = Join-Path $ScratchDir "_stdout.txt"
        $stderrFile = Join-Path $ScratchDir "_stderr.txt"
        $runBat     = Join-Path $ScratchDir "_run_isolated.bat"
        $runLine    = "`"$exeOut`" $effectiveArgs 1>`"$stdoutFile`" 2>`"$stderrFile`"`r`nexit /b %ERRORLEVEL%`r`n"
        [System.IO.File]::WriteAllText($runBat, "@echo off`r`n$runLine", [System.Text.Encoding]::ASCII)

        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName               = "cmd.exe"
        $psi.Arguments              = "/d /c `"$runBat`""
        $psi.WorkingDirectory       = $ScratchDir
        $psi.UseShellExecute        = $false
        $psi.CreateNoWindow         = $true

        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        try {
            [void]$proc.Start()
            if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
                & taskkill.exe /F /T /PID $proc.Id *> $null
                Write-StepLog "[FAIL] TIMEOUT: $suiteName.exe exceeded ${TimeoutSec}s and was terminated!"
                $exitCode = 124
            } else {
                $proc.WaitForExit()
                $exitCode = [int]$proc.ExitCode
            }
        } finally {
            $proc.Dispose()
        }

        if (Test-Path -LiteralPath $stdoutFile) {
            $outText = Get-Content -LiteralPath $stdoutFile -Raw -ErrorAction SilentlyContinue
            if (-not [string]::IsNullOrEmpty($outText)) {
                Write-StepLog $outText.TrimEnd()
            }
        }
        if (Test-Path -LiteralPath $stderrFile) {
            $errText = Get-Content -LiteralPath $stderrFile -Raw -ErrorAction SilentlyContinue
            if (-not [string]::IsNullOrEmpty($errText)) {
                Write-StepLog "[STDERR]`n$($errText.TrimEnd())"
            }
        }

        if ($exitCode -eq 0) {
            Write-StepLog "=== [OK] $suiteName PASSED (exit=0) ==="
        } else {
            Write-StepLog "=== [FAIL] $suiteName FAILED (exit=$exitCode) ==="
        }
    } else {
        Write-StepLog "=== [OK] $suiteName COMPILED (-CompileOnly) ==="
    }
} finally {
    if (-not [string]::IsNullOrWhiteSpace($logUnfinished) -and (Test-Path -LiteralPath $logUnfinished)) {
        Move-Item -LiteralPath $logUnfinished -Destination $LogPath -Force
    }
    if (-not $KeepScratch -and ($autoCreatedScratch -or $exitCode -eq 0)) {
        if (-not ($CompileOnly -and -not $autoCreatedScratch)) {
            Remove-Item -LiteralPath $ScratchDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    } else {
        Write-Host "Retained scratch directory: $ScratchDir"
    }
}

exit $exitCode
