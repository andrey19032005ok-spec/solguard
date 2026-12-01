#requires -Version 5.1
<#
.SYNOPSIS
    Reproducible SolGuard benchmark on the pinned 395-file Solidity corpus.

.DESCRIPTION
    The corpus is assembled from four pinned repositories:
      * OpenZeppelin contracts v5.0.2 (contracts + certora, mocks excluded)
      * Solady v0.1.27 (src)
      * Uniswap v3-periphery 24ccf01 (contracts, test excluded)
      * Uniswap v4-periphery c6e4754 (src)

    Each repository is scanned separately so duplicate contract names in
    different repositories cannot collide in the workspace index. Times and
    findings are then summed for the 395-file total.

    "Cold" is the first scan of a repository after corpus assembly (or after
    -DropCacheCommand). "Warm" is the median of -Runs subsequent scans. RSS is
    the peak working set of the SolGuard process.

.PARAMETER Binary
    Path to solguard. Defaults to target/release/solguard[.exe] and builds it
    with `cargo build --release` when missing.

.PARAMETER CorpusRoot
    Existing 395-file corpus root. Defaults to benchmarks/.corpus.

.PARAMETER SourceRoot
    Directory containing the four source checkouts (see corpus.lock.json).
    Use this to avoid re-downloading repositories that are already available.

.PARAMETER Download
    Clone/fetch the pinned repositories into benchmarks/.cache when a source
    checkout is missing.

.PARAMETER RefreshCorpus
    Rebuild the default benchmarks/.corpus directory from the source checkouts.

.PARAMETER Runs
    Number of warm scans per repository and profile (default: 5).

.PARAMETER DropCacheCommand
    Optional shell command executed before each cold scan, for example
    `RAMMap.exe -Es` on Windows or
    `bash -c "sync; echo 3 | sudo tee /proc/sys/vm/drop_caches"` on Linux.
#>
[CmdletBinding()]
param(
    [string]$Binary = "",
    [string]$CorpusRoot = "",
    [string]$SourceRoot = "",
    [switch]$Download,
    [switch]$RefreshCorpus,
    [int]$Runs = 5,
    [int]$TimeoutSec = 300,
    [string]$DropCacheCommand = "",
    [string]$OutputJson = ""
)

$ErrorActionPreference = "Stop"
$scriptDir = $PSScriptRoot
$repoRoot = Split-Path -Parent $scriptDir
$benchDir = Join-Path $repoRoot "benchmarks"
$lockPath = Join-Path $benchDir "corpus.lock.json"

if (-not (Test-Path $lockPath)) {
    throw "Missing corpus lock file: $lockPath"
}
$lock = Get-Content $lockPath -Raw | ConvertFrom-Json
$profiles = @("default", "ci", "audit")

function Format-Seconds([double]$milliseconds) {
    return ($milliseconds / 1000.0).ToString("0.00", [System.Globalization.CultureInfo]::InvariantCulture) + " s"
}

function Format-Milliseconds([double]$milliseconds) {
    return $milliseconds.ToString("0.0", [System.Globalization.CultureInfo]::InvariantCulture) + " ms"
}

function Format-Megabytes([double]$bytes) {
    return ($bytes / 1MB).ToString("0.0", [System.Globalization.CultureInfo]::InvariantCulture) + " MB"
}

function Get-Median {
    param([double[]]$Values)
    $sorted = @($Values | Sort-Object)
    if ($sorted.Count -eq 0) {
        return 0.0
    }
    $middle = [int][Math]::Floor($sorted.Count / 2)
    if ($sorted.Count % 2 -eq 1) {
        return [double]$sorted[$middle]
    }
    return ([double]$sorted[$middle - 1] + [double]$sorted[$middle]) / 2.0
}

function Initialize-Repo {
    param($Repo, [string]$Destination)

    $parent = Split-Path -Parent $Destination
    if (-not (Test-Path $parent)) {
        New-Item -ItemType Directory -Force $parent | Out-Null
    }
    if (-not (Test-Path (Join-Path $Destination ".git"))) {
        New-Item -ItemType Directory -Force $Destination | Out-Null
        git -C $Destination init | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "git init failed for $($Repo.name)"
        }
    }

    git -C $Destination remote set-url origin $Repo.url 2>$null
    if ($LASTEXITCODE -ne 0) {
        git -C $Destination remote add origin $Repo.url | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "cannot configure origin for $($Repo.name)"
        }
    }

    Write-Host "  fetching $($Repo.name) @ $($Repo.commit.Substring(0, 8))"
    git -C $Destination fetch --depth 1 origin $Repo.commit
    if ($LASTEXITCODE -ne 0) {
        throw "git fetch failed for $($Repo.name)"
    }
    git -C $Destination checkout --detach FETCH_HEAD | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "git checkout failed for $($Repo.name)"
    }
}

function Copy-RepoFiles {
    param($Repo, [string]$Source)

    $sourcePath = (Resolve-Path $Source).Path.TrimEnd('\', '/')
    $targetRepo = Join-Path $CorpusRoot $Repo.name
    if (Test-Path $targetRepo) {
        Remove-Item $targetRepo -Recurse -Force
    }
    New-Item -ItemType Directory -Force $targetRepo | Out-Null

    $include = @($Repo.include)
    $exclude = @($Repo.exclude)
    foreach ($file in Get-ChildItem $sourcePath -Recurse -Filter *.sol -File) {
        $relative = $file.FullName.Substring($sourcePath.Length).TrimStart('\', '/').Replace('\', '/')
        $selected = $false
        foreach ($pattern in $include) {
            if ($relative -eq $pattern -or $relative.StartsWith("$pattern/")) {
                $selected = $true
                break
            }
        }
        foreach ($pattern in $exclude) {
            if ($relative -eq $pattern -or $relative.StartsWith("$pattern/")) {
                $selected = $false
                break
            }
        }
        if ($selected) {
            $separator = [System.IO.Path]::DirectorySeparatorChar
            $target = Join-Path $targetRepo $relative.Replace('/', $separator)
            $targetDir = Split-Path -Parent $target
            if (-not (Test-Path $targetDir)) {
                New-Item -ItemType Directory -Force $targetDir | Out-Null
            }
            Copy-Item $file.FullName $target -Force
        }
    }

    $count = @(Get-ChildItem $targetRepo -Recurse -Filter *.sol -File).Count
    Write-Host ("  {0}: {1} files" -f $Repo.name, $count)
}

function Measure-Solguard {
    param([string]$Arguments)

    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $Binary
    $startInfo.Arguments = $Arguments
    $startInfo.UseShellExecute = $false
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.CreateNoWindow = $true
    $startInfo.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $startInfo.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    if (-not $process.Start()) {
        throw "cannot start $Binary"
    }
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $peak = [int64]0

    while (-not $process.HasExited) {
        try {
            $process.Refresh()
            $current = $process.PeakWorkingSet64
            if ($current -gt $peak) {
                $peak = $current
            }
        } catch {
        }
        if ($stopwatch.Elapsed.TotalSeconds -gt $TimeoutSec) {
            try { $process.Kill() } catch { }
            throw "solguard timed out after $TimeoutSec seconds: $Arguments"
        }
        Start-Sleep -Milliseconds 5
    }

    $process.WaitForExit()
    $stopwatch.Stop()
    try {
        $process.Refresh()
        $current = $process.PeakWorkingSet64
        if ($current -gt $peak) {
            $peak = $current
        }
    } catch {
    }

    $result = [pscustomobject]@{
        ExitCode = $process.ExitCode
        Milliseconds = [Math]::Round($stopwatch.Elapsed.TotalMilliseconds, 1)
        PeakBytes = $peak
        Stdout = $stdoutTask.Result
        Stderr = $stderrTask.Result
    }
    $process.Dispose()
    return $result
}

function Invoke-DropCache {
    if ([string]::IsNullOrWhiteSpace($DropCacheCommand)) {
        return
    }
    Write-Host "  dropping caches: $DropCacheCommand"
    if ($env:OS -eq "Windows_NT") {
        & cmd.exe /c $DropCacheCommand
    } else {
        & bash -c $DropCacheCommand
    }
    if ($LASTEXITCODE -ne 0) {
        throw "cache-drop command failed with exit code $LASTEXITCODE"
    }
}

# ---------------------------------------------------------------------------
# Binary
# ---------------------------------------------------------------------------
if ([string]::IsNullOrWhiteSpace($Binary)) {
    $exeName = if ($env:OS -eq "Windows_NT") { "solguard.exe" } else { "solguard" }
    $releaseDir = Join-Path (Join-Path $repoRoot "target") "release"
    $Binary = Join-Path $releaseDir $exeName
}
if (-not (Test-Path $Binary)) {
    Write-Host "Release binary not found; building with cargo build --release..."
    Push-Location $repoRoot
    try {
        & cargo build --release
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release failed"
        }
    } finally {
        Pop-Location
    }
}
$Binary = (Resolve-Path $Binary).Path
Write-Host "Binary: $Binary"

# ---------------------------------------------------------------------------
# Corpus
# ---------------------------------------------------------------------------
if ([string]::IsNullOrWhiteSpace($CorpusRoot)) {
    $CorpusRoot = Join-Path $benchDir ".corpus"
}
$CorpusRoot = [System.IO.Path]::GetFullPath($CorpusRoot)

if ($RefreshCorpus -and (Test-Path $CorpusRoot)) {
    if ($PSBoundParameters.ContainsKey("CorpusRoot")) {
        throw "Refusing to delete an explicit -CorpusRoot. Remove it manually or omit -CorpusRoot."
    }
    Remove-Item $CorpusRoot -Recurse -Force
}

$corpusFiles = @()
if (Test-Path $CorpusRoot) {
    $corpusFiles = @(Get-ChildItem $CorpusRoot -Recurse -Filter *.sol -File)
}
if ($corpusFiles.Count -eq 0) {
    Write-Host "Assembling corpus in $CorpusRoot"
    New-Item -ItemType Directory -Force $CorpusRoot | Out-Null
    $cacheDir = Join-Path $benchDir ".cache"
    New-Item -ItemType Directory -Force $cacheDir | Out-Null

    foreach ($repo in $lock.repositories) {
        if ([string]::IsNullOrWhiteSpace($SourceRoot)) {
            $source = Join-Path $cacheDir $repo.name
        } else {
            $source = Join-Path $SourceRoot $repo.source_dir
        }
        if (-not (Test-Path $source)) {
            if (-not $Download) {
                throw "Corpus source '$source' is missing. Re-run with -Download or pass -SourceRoot."
            }
            Initialize-Repo -Repo $repo -Destination $source
        }
        Copy-RepoFiles -Repo $repo -Source $source
    }
    $corpusFiles = @(Get-ChildItem $CorpusRoot -Recurse -Filter *.sol -File)
}
if ($corpusFiles.Count -ne [int]$lock.total_files) {
    throw "Corpus contains $($corpusFiles.Count) .sol files, expected $($lock.total_files). Use -RefreshCorpus."
}
Write-Host "Corpus: $CorpusRoot ($($corpusFiles.Count) files)"

# ---------------------------------------------------------------------------
# Startup
# ---------------------------------------------------------------------------
Write-Host "Measuring process startup..."
Invoke-DropCache
$startupCold = Measure-Solguard -Arguments "--version"
if ($startupCold.ExitCode -ne 0) {
    throw "solguard --version failed: $($startupCold.Stderr)"
}
$startupWarm = @()
for ($index = 0; $index -lt $Runs; $index++) {
    $startupWarm += (Measure-Solguard -Arguments "--version").Milliseconds
}
$startupWarmMedian = Get-Median $startupWarm
$startupPeak = $startupCold.PeakBytes
$binaryVersion = $startupCold.Stdout.Trim()

# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------
$rows = @()
foreach ($repo in $lock.repositories) {
    $repoPath = Join-Path $CorpusRoot $repo.name
    $repoFileCount = @(Get-ChildItem $repoPath -Recurse -Filter *.sol -File).Count
    Write-Host "Benchmarking $($repo.name) ($repoFileCount files)..."

    $row = [ordered]@{
        name = $repo.name
        tag = $repo.tag
        commit = $repo.commit
        files = $repoFileCount
        profiles = [ordered]@{}
    }

    foreach ($profile in $profiles) {
        if ($profile -eq "default") {
            Invoke-DropCache
        }
        $coldMilliseconds = 0.0
        $coldPeak = [int64]0
        $warmTimes = @()
        $peaks = @()
        $findingCounts = @()

        for ($index = 0; $index -le $Runs; $index++) {
            $arguments = 'scan "{0}" --format json --profile {1} --include-libs' -f $repoPath, $profile
            $measurement = Measure-Solguard -Arguments $arguments
            if ($measurement.ExitCode -ne 0 -and $measurement.ExitCode -ne 1) {
                throw "solguard scan exited $($measurement.ExitCode) for $($repo.name)/$profile`: $($measurement.Stderr)"
            }
            $report = $measurement.Stdout | ConvertFrom-Json
            $findings = @($report.findings).Count
            $findingCounts += $findings
            if ($report.files_scanned -ne $repoFileCount) {
                Write-Warning "$($repo.name)/$profile scanned $($report.files_scanned) files, expected $repoFileCount"
            }
            $peaks += $measurement.PeakBytes
            if ($index -eq 0) {
                $coldMilliseconds = $measurement.Milliseconds
                $coldPeak = $measurement.PeakBytes
            } else {
                $warmTimes += $measurement.Milliseconds
            }
        }

        $uniqueFindings = @($findingCounts | Select-Object -Unique)
        if ($uniqueFindings.Count -ne 1) {
            Write-Warning "$($repo.name)/$profile findings changed between runs: $($findingCounts -join ', ')"
        }

        $row.profiles[$profile] = [ordered]@{
            cold_ms = [Math]::Round($coldMilliseconds, 1)
            warm_median_ms = [Math]::Round((Get-Median $warmTimes), 1)
            warm_min_ms = ($warmTimes | Measure-Object -Minimum).Minimum
            warm_max_ms = ($warmTimes | Measure-Object -Maximum).Maximum
            peak_rss_bytes = ($peaks | Measure-Object -Maximum).Maximum
            findings = $uniqueFindings[0]
            findings_consistent = ($uniqueFindings.Count -eq 1)
        }
    }

    $rows += $row
}

$totalFiles = ($rows | ForEach-Object { $_.files } | Measure-Object -Sum).Sum
$totalCold = ($rows | ForEach-Object { $_.profiles["default"].cold_ms } | Measure-Object -Sum).Sum
$totalWarmDefault = ($rows | ForEach-Object { $_.profiles["default"].warm_median_ms } | Measure-Object -Sum).Sum
$totalPeak = ($rows | ForEach-Object { ($_.profiles.Values | ForEach-Object { $_.peak_rss_bytes }) } | Measure-Object -Maximum).Maximum
$totalFindings = [ordered]@{}
foreach ($profile in $profiles) {
    $totalFindings[$profile] = ($rows | ForEach-Object { $_.profiles[$profile].findings } | Measure-Object -Sum).Sum
}

# ---------------------------------------------------------------------------
# Environment and report
# ---------------------------------------------------------------------------
$osName = [System.Environment]::OSVersion.VersionString
$cpuName = "n/a"
$memoryGb = 0.0
if ($env:OS -eq "Windows_NT") {
    try {
        $os = Get-CimInstance Win32_OperatingSystem
        $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
        $osName = "$($os.Caption) $($os.Version)"
        $cpuName = $cpu.Name.Trim()
        $memoryGb = [Math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
    } catch {
    }
}
$rustcVersion = "n/a"
try {
    $rustcVersion = (& rustc --version 2>$null)
} catch {
}
$gitCommit = "n/a"
try {
    $gitCommit = (& git -C $repoRoot rev-parse --short HEAD 2>$null)
} catch {
}

$environment = [ordered]@{
    os = $osName
    cpu = $cpuName
    memory_gb = $memoryGb
    rustc = $rustcVersion
    git_commit = $gitCommit
}

$payload = [ordered]@{
    generated_at = (Get-Date).ToUniversalTime().ToString("o")
    binary = $Binary
    binary_version = $binaryVersion
    corpus_root = $CorpusRoot
    corpus_files = $totalFiles
    runs = $Runs
    environment = $environment
    startup = [ordered]@{
        cold_ms = $startupCold.Milliseconds
        warm_median_ms = [Math]::Round($startupWarmMedian, 1)
        peak_rss_bytes = $startupPeak
    }
    repositories = $rows
    total = [ordered]@{
        files = $totalFiles
        cold_default_ms = [Math]::Round($totalCold, 1)
        warm_default_median_ms = [Math]::Round($totalWarmDefault, 1)
        peak_rss_bytes = $totalPeak
        findings = $totalFindings
    }
}

$jsonPath = if ([string]::IsNullOrWhiteSpace($OutputJson)) { Join-Path $benchDir "results.json" } else { $OutputJson }
$json = $payload | ConvertTo-Json -Depth 8
[System.IO.File]::WriteAllText($jsonPath, $json, (New-Object System.Text.UTF8Encoding($false)))

$lines = @()
$lines += "Environment: $($environment.os); $($environment.cpu); $($environment.memory_gb) GB RAM; $binaryVersion"
$lines += ""
$lines += "Process startup (``--version``): cold $(Format-Milliseconds $startupCold.Milliseconds), warm median $(Format-Milliseconds $startupWarmMedian)."
$lines += ""
$lines += "| Repository | Files | First scan | Warm scan (median) | Peak RSS | default | ci | audit |"
$lines += "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
foreach ($row in $rows) {
    $label = if ([string]::IsNullOrWhiteSpace($row.tag)) { $row.name } else { "$($row.name) $($row.tag)" }
    $lines += "| $label | $($row.files) | $(Format-Seconds $row.profiles['default'].cold_ms) | $(Format-Seconds $row.profiles['default'].warm_median_ms) | $(Format-Megabytes $row.profiles['default'].peak_rss_bytes) | $($row.profiles['default'].findings) | $($row.profiles['ci'].findings) | $($row.profiles['audit'].findings) |"
}
$lines += "| **Total** | **$totalFiles** | **$(Format-Seconds $totalCold)** | **$(Format-Seconds $totalWarmDefault)** | **$(Format-Megabytes $totalPeak)** | **$($totalFindings['default'])** | **$($totalFindings['ci'])** | **$($totalFindings['audit'])** |"
$lines += ""
$lines += "Results JSON: ``$jsonPath``"

$markdown = $lines -join [Environment]::NewLine
Write-Host ""
Write-Host $markdown
