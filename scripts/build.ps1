param(
    [string]$Python = "python",
    [switch]$SkipInstall
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$project = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
Set-Location -LiteralPath $project
$venv = Join-Path $project ".venv-build"
$venvPython = Join-Path $venv "Scripts\python.exe"

function Assert-NativeSuccess([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "$Step failed with exit code $LASTEXITCODE" }
}

function Get-ReleaseEntries([string]$Directory) {
    $prefix = $Directory.TrimEnd('\') + '\'
    $sumFile = Join-Path $Directory "SHA256SUMS.txt"
    @(Get-ChildItem -LiteralPath $Directory -File -Recurse | Where-Object {
        $_.FullName -ine $sumFile
    } | ForEach-Object {
        [pscustomobject]@{
            Path = $_.FullName.Substring($prefix.Length).Replace('\', '/')
            Hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
        }
    } | Sort-Object Path)
}

function Write-ReleaseHashes([string]$Directory) {
    $entries = @(Get-ReleaseEntries $Directory)
    if ($entries.Count -eq 0) { throw "empty release" }
    $lines = @($entries | ForEach-Object { "$($_.Hash)  $($_.Path)" })
    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines((Join-Path $Directory "SHA256SUMS.txt"), [string[]]$lines, $encoding)
}

function Assert-ReleaseHashes([string]$Directory) {
    $sumFile = Join-Path $Directory "SHA256SUMS.txt"
    if (-not (Test-Path -LiteralPath $sumFile -PathType Leaf)) { throw "missing checksums" }
    $expected = @(Get-Content -LiteralPath $sumFile -Encoding UTF8)
    $actual = @(Get-ReleaseEntries $Directory)
    if ($expected.Count -ne $actual.Count) { throw "release file inventory mismatch" }
    for ($i = 0; $i -lt $actual.Count; $i++) {
        $line = "$($actual[$i].Hash)  $($actual[$i].Path)"
        if ($expected[$i] -cne $line) { throw "release hash mismatch" }
    }
}

function Assert-DestinationDrive([string]$Destination) {
    $expected = "D:\WeChatTextExporter"
    $full = [System.IO.Path]::GetFullPath($Destination).TrimEnd('\')
    if ($full -ine $expected) { throw "installation destination must be D:\WeChatTextExporter" }
    if ([System.IO.Path]::GetPathRoot($full) -ine "D:\") { throw "destination drive is not D:" }
    $driveRoot = (Resolve-Path -LiteralPath "D:\").Path
    if ([System.IO.Path]::GetPathRoot($driveRoot) -ine "D:\") { throw "resolved drive is not D:" }
    $driveItem = Get-Item -LiteralPath $driveRoot -Force
    if (($driveItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "D: root is a reparse point"
    }
    if (Test-Path -LiteralPath $full) {
        $item = Get-Item -LiteralPath $full -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "existing installation is a reparse point"
        }
        if (-not $item.PSIsContainer) { throw "existing destination is not a directory" }
    }
    return $full
}

function Install-Release([string]$Release) {
    # All names are direct children of D: so directory moves stay on one volume.
    $target = Assert-DestinationDrive "D:\WeChatTextExporter"
    $suffix = [guid]::NewGuid().ToString("N")
    $stage = "D:\WeChatTextExporter.stage-$suffix"
    $backup = "D:\WeChatTextExporter.backup-$suffix"
    $failed = "D:\WeChatTextExporter.failed-$suffix"
    $oldMoved = $false
    $newMoved = $false
    try {
        Copy-Item -LiteralPath $Release -Destination $stage -Recurse -ErrorAction Stop
        Assert-ReleaseHashes $stage
        # Recheck immediately before renaming; never follow an existing junction.
        $target = Assert-DestinationDrive $target
        if (Test-Path -LiteralPath $target) {
            Move-Item -LiteralPath $target -Destination $backup -ErrorAction Stop
            $oldMoved = $true
        }
        Move-Item -LiteralPath $stage -Destination $target -ErrorAction Stop
        $newMoved = $true
        Assert-ReleaseHashes $target
    } catch {
        if ($newMoved -and (Test-Path -LiteralPath $target)) {
            Move-Item -LiteralPath $target -Destination $failed -ErrorAction Stop
        }
        if ($oldMoved -and -not (Test-Path -LiteralPath $target)) {
            Move-Item -LiteralPath $backup -Destination $target -ErrorAction Stop
        }
        throw
    }
    Write-Output "INSTALLED: $target"
    if ($oldMoved) { Write-Output "ROLLBACK_BACKUP: $backup" }
}

if (-not (Test-Path -LiteralPath $venvPython -PathType Leaf)) {
    & $Python -m venv $venv
    Assert-NativeSuccess "create .venv-build"
}
& $venvPython -m pip install --requirement (Join-Path $project "requirements-build.txt")
Assert-NativeSuccess "install locked build requirements"
& $venvPython -m pytest -q --cov=wtx --cov-report=term-missing --cov-fail-under=85
Assert-NativeSuccess "full test suite"
& $venvPython (Join-Path $project "scripts\check_no_network.py") (Join-Path $project "src\wtx")
Assert-NativeSuccess "offline source check"
$buildHome = Join-Path $project ".build-home"
$priorHome = @{}
foreach ($name in @("USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA")) {
    $priorHome[$name] = [Environment]::GetEnvironmentVariable($name, "Process")
}
try {
    foreach ($directory in @($buildHome, (Join-Path $buildHome "AppData\Roaming"),
                             (Join-Path $buildHome "AppData\Local"))) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }
    $env:USERPROFILE = $buildHome
    $env:HOME = $buildHome
    $env:APPDATA = Join-Path $buildHome "AppData\Roaming"
    $env:LOCALAPPDATA = Join-Path $buildHome "AppData\Local"
    & $venvPython -m PyInstaller --clean --noconfirm (Join-Path $project "WeChatTextExporter.spec")
    Assert-NativeSuccess "PyInstaller build"
} finally {
    foreach ($name in $priorHome.Keys) {
        [Environment]::SetEnvironmentVariable($name, $priorHome[$name], "Process")
    }
}

$release = Join-Path $project "dist\WeChatTextExporter"
if (-not (Test-Path -LiteralPath (Join-Path $release "WeChatTextExporter.exe") -PathType Leaf)) {
    throw "release executable is missing"
}
Copy-Item -LiteralPath (Join-Path $project "README.md") -Destination $release -ErrorAction Stop
Copy-Item -LiteralPath (Join-Path $project "THIRD_PARTY_NOTICES.txt") -Destination $release -ErrorAction Stop
$sitePackages = Join-Path $venv "Lib\site-packages"
$licenseDirectory = Join-Path $release "licenses"
New-Item -ItemType Directory -Path $licenseDirectory -Force | Out-Null
$licenseFiles = @{
    "pycryptodome-LICENSE.rst" = "pycryptodome-3.23.0.dist-info\LICENSE.rst"
    "zstandard-LICENSE" = "zstandard-0.25.0.dist-info\licenses\LICENSE"
    "pyinstaller-COPYING.txt" = "pyinstaller-6.16.0.dist-info\licenses\COPYING.txt"
}
foreach ($name in $licenseFiles.Keys) {
    Copy-Item -LiteralPath (Join-Path $sitePackages $licenseFiles[$name]) `
              -Destination (Join-Path $licenseDirectory $name) -ErrorAction Stop
}
Write-ReleaseHashes $release
Assert-ReleaseHashes $release
Write-Output "BUILT: $release"
if (-not $SkipInstall) { Install-Release $release }
