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
$dataDirectories = @("work", "snapshots", "exports", "logs")
. (Join-Path $PSScriptRoot "drive_policy.ps1")

function Assert-NativeSuccess([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "$Step failed with exit code $LASTEXITCODE" }
}

function Get-ReleaseEntries([string]$Directory) {
    $prefix = $Directory.TrimEnd('\') + '\'
    $sumFile = Join-Path $Directory "SHA256SUMS.txt"
    $canonicalSumFile = Join-Path $Directory "checksums.sha256"
    @(Get-ChildItem -LiteralPath $Directory -File -Recurse | Where-Object {
        $relative = $_.FullName.Substring($prefix.Length).Replace('\', '/')
        $top = $relative.Split('/')[0]
        $_.FullName -ine $sumFile -and $_.FullName -ine $canonicalSumFile -and
            $dataDirectories -notcontains $top
    } | ForEach-Object {
        [pscustomobject]@{
            Path = $_.FullName.Substring($prefix.Length).Replace('\', '/')
            Hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
        }
    } | Sort-Object Path)
}

function Assert-ReleaseHashes([string]$Directory) {
    $sumFile = Join-Path $Directory "checksums.sha256"
    $aliasFile = Join-Path $Directory "SHA256SUMS.txt"
    if (-not (Test-Path -LiteralPath $sumFile -PathType Leaf) -or
        -not (Test-Path -LiteralPath $aliasFile -PathType Leaf)) {
        throw "missing checksums"
    }
    $expected = @(Get-Content -LiteralPath $sumFile -Encoding UTF8)
    $alias = @(Get-Content -LiteralPath $aliasFile -Encoding UTF8)
    if (($expected -join "`n") -cne ($alias -join "`n")) {
        throw "checksum alias mismatch"
    }
    $actual = @(Get-ReleaseEntries $Directory)
    if ($expected.Count -ne $actual.Count) { throw "release file inventory mismatch" }
    $expectedHashes = [System.Collections.Generic.Dictionary[string,string]]::new(
        [System.StringComparer]::Ordinal
    )
    foreach ($line in $expected) {
        if ($line -cnotmatch '^([0-9A-F]{64})  (.+)$' -or
            $expectedHashes.ContainsKey($Matches[2])) {
            throw "invalid checksum inventory"
        }
        $expectedHashes.Add($Matches[2], $Matches[1])
    }
    foreach ($entry in $actual) {
        if (-not $expectedHashes.ContainsKey($entry.Path) -or
            $expectedHashes[$entry.Path] -cne $entry.Hash) {
            throw "release hash mismatch"
        }
    }
}

function Install-Release([string]$Release) {
    # All names are direct children of D: so directory moves stay on one volume.
    $target = "D:\WeChatTextExporter"
    $volume = Assert-InstallPath $target
    $suffix = [guid]::NewGuid().ToString("N")
    $stage = "D:\WeChatTextExporter.stage-$suffix"
    $backup = "D:\WeChatTextExporter.backup-$suffix"
    $failed = "D:\WeChatTextExporter.failed-$suffix"
    $oldMoved = $false
    $newMoved = $false
    $migratedData = [System.Collections.Generic.List[string]]::new()
    try {
        $null = Assert-InstallPath $stage $volume
        $null = Assert-InstallPath $backup $volume
        $null = Assert-InstallPath $failed $volume
        Copy-Item -LiteralPath $Release -Destination $stage -Recurse -ErrorAction Stop
        $null = Assert-InstallPath $stage $volume
        Assert-ReleaseHashes $stage
        # Recheck immediately before renaming; never follow an existing junction.
        $null = Assert-InstallPath $target $volume
        if (Test-Path -LiteralPath $target) {
            Move-Item -LiteralPath $target -Destination $backup -ErrorAction Stop
            $oldMoved = $true
            $null = Assert-InstallPath $backup $volume
        }
        $null = Assert-InstallPath $stage $volume
        Move-Item -LiteralPath $stage -Destination $target -ErrorAction Stop
        $newMoved = $true
        $null = Assert-InstallPath $target $volume
        if ($oldMoved) {
            foreach ($name in $dataDirectories) {
                $oldData = Join-Path $backup $name
                $newData = Join-Path $target $name
                if (Test-Path -LiteralPath $oldData) {
                    if (Test-Path -LiteralPath $newData) {
                        throw "release unexpectedly contains mutable data: $name"
                    }
                    Move-Item -LiteralPath $oldData -Destination $newData -ErrorAction Stop
                    $migratedData.Add($name)
                }
            }
        }
        Assert-ReleaseHashes $target
    } catch {
        if ($oldMoved -and $newMoved) {
            foreach ($name in $migratedData) {
                $newData = Join-Path $target $name
                $oldData = Join-Path $backup $name
                if (Test-Path -LiteralPath $newData) {
                    Move-Item -LiteralPath $newData -Destination $oldData -ErrorAction SilentlyContinue
                }
            }
        }
        if ($newMoved -and (Test-Path -LiteralPath $target)) {
            $null = Assert-InstallPath $target $volume
            Move-Item -LiteralPath $target -Destination $failed -ErrorAction Stop
            $null = Assert-InstallPath $failed $volume
        }
        if ($oldMoved -and -not (Test-Path -LiteralPath $target)) {
            $null = Assert-InstallPath $backup $volume
            Move-Item -LiteralPath $backup -Destination $target -ErrorAction Stop
            $null = Assert-InstallPath $target $volume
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
$evidenceDirectory = Join-Path $project ".build-evidence"
New-Item -ItemType Directory -Path $evidenceDirectory -Force | Out-Null
$junitPath = Join-Path $evidenceDirectory "junit.xml"
$coveragePath = Join-Path $evidenceDirectory "coverage.xml"
& $venvPython -m pip install --requirement (Join-Path $project "requirements-build.txt")
Assert-NativeSuccess "install locked build requirements"
& $venvPython -m pytest -q --junitxml=$junitPath --cov=wtx `
    --cov-report=term-missing --cov-report=xml:$coveragePath --cov-fail-under=85
Assert-NativeSuccess "full test suite"
& $venvPython (Join-Path $project "scripts\check_no_network.py") (Join-Path $project "src\wtx")
Assert-NativeSuccess "offline source check"
$priorPythonPath = $env:PYTHONPATH
try {
    $env:PYTHONPATH = Join-Path $project "src"
    & $venvPython -m wtx.main --demo-fixture
    Assert-NativeSuccess "fixture smoke"
} finally {
    $env:PYTHONPATH = $priorPythonPath
}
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
Copy-Item -LiteralPath (Join-Path $project "README.html") -Destination $release -ErrorAction Stop
Copy-Item -LiteralPath (Join-Path $project "THIRD_PARTY_NOTICES.txt") -Destination $release -ErrorAction Stop
Copy-Item -LiteralPath (Join-Path $project "requirements-build.txt") -Destination $release -ErrorAction Stop
$sourceRequirements = (Get-FileHash -LiteralPath (Join-Path $project "requirements-build.txt") -Algorithm SHA256).Hash
$packedRequirements = (Get-FileHash -LiteralPath (Join-Path $release "requirements-build.txt") -Algorithm SHA256).Hash
if ($sourceRequirements -cne $packedRequirements) { throw "packaged dependency list mismatch" }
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
# This audited release uses the local CPython 3.9.0 distribution. Its bundled
# LICENSE.txt includes both OpenSSL 1.1.1g license texts. Refuse an unreviewed
# interpreter or DLL rather than silently ship incorrect notices.
$pythonBase = (& $venvPython -c "import sys; print(sys.base_prefix)")
Assert-NativeSuccess "identify Python base"
$pythonLicense = Join-Path $pythonBase "LICENSE.txt"
if (-not (Test-Path -LiteralPath $pythonLicense -PathType Leaf)) {
    throw "Python runtime license is missing"
}
$licenseText = Get-Content -LiteralPath $pythonLicense -Raw -Encoding UTF8
if ($licenseText -notmatch 'OpenSSL License' -or
    $licenseText -notmatch 'Original SSLeay License') {
    throw "Python license lacks the bundled OpenSSL 1.1 texts"
}
$runtimeBinaries = @{
    "python39.dll" = @("python39.dll", "3.9.0")
    "libcrypto-1_1.dll" = @("DLLs\libcrypto-1_1.dll", "1.1.1g")
    "libssl-1_1.dll" = @("DLLs\libssl-1_1.dll", "1.1.1g")
}
foreach ($name in $runtimeBinaries.Keys) {
    $source = Join-Path $pythonBase $runtimeBinaries[$name][0]
    $packed = Join-Path $release "_internal\$name"
    if (-not (Test-Path -LiteralPath $source -PathType Leaf) -or
        -not (Test-Path -LiteralPath $packed -PathType Leaf)) {
        throw "runtime binary missing: $name"
    }
    $version = (Get-Item -LiteralPath $packed).VersionInfo.FileVersion
    if ($version -cne $runtimeBinaries[$name][1] -or
        (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -cne
        (Get-FileHash -LiteralPath $packed -Algorithm SHA256).Hash) {
        throw "unreviewed runtime binary: $name"
    }
}
Copy-Item -LiteralPath $pythonLicense -Destination `
          (Join-Path $licenseDirectory "python-3.9.0-LICENSE.txt") -ErrorAction Stop
& $venvPython (Join-Path $project "scripts\release_evidence.py") `
    --release $release --junit $junitPath --coverage $coveragePath `
    --application-version "4.1.13.65" --coverage-threshold 85 `
    --acceptance-report (Join-Path $project "docs\validation\4.1.13.65-acceptance.md")
Assert-NativeSuccess "write release evidence"
Assert-ReleaseHashes $release
Write-Output "BUILT: $release"
if (-not $SkipInstall) { Install-Release $release }
