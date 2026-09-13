# Dot-source only; no drive is modified here.

if (-not ("WtxDriveNative" -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class WtxDriveNative {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern uint GetDriveTypeW(string rootPath);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetVolumePathNameW(string path, StringBuilder result, uint capacity);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetVolumeNameForVolumeMountPointW(string mountPoint, StringBuilder result, uint capacity);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern uint QueryDosDeviceW(string device, StringBuilder result, uint capacity);
}
'@
}

function Get-DriveMetadata([string]$Path) {
    $full = [System.IO.Path]::GetFullPath($Path)
    $root = [System.IO.Path]::GetPathRoot($full)
    $mount = New-Object System.Text.StringBuilder 512
    if (-not [WtxDriveNative]::GetVolumePathNameW($full, $mount, 512)) {
        throw "GetVolumePathNameW failed"
    }
    $volume = New-Object System.Text.StringBuilder 512
    if (-not [WtxDriveNative]::GetVolumeNameForVolumeMountPointW($mount.ToString(), $volume, 512)) {
        throw "GetVolumeNameForVolumeMountPointW failed"
    }
    $dos = New-Object System.Text.StringBuilder 1024
    if ([WtxDriveNative]::QueryDosDeviceW($root.Substring(0, 2), $dos, 1024) -eq 0) {
        throw "QueryDosDeviceW failed"
    }
    [pscustomobject]@{
        DriveType = [WtxDriveNative]::GetDriveTypeW($root)
        MountPoint = $mount.ToString()
        VolumeName = $volume.ToString()
        DosTarget = $dos.ToString().Split([char]0)[0]
    }
}

function Assert-VolumeMetadata($Metadata, [string]$ExpectedVolumeName = "") {
    # 3 = DRIVE_FIXED. A SUBST alias can also report 3; DOS target rejects it.
    if ($Metadata.DriveType -ne 3) { throw "D: is not a fixed drive" }
    if ($Metadata.MountPoint -ine "D:\") { throw "path is not on D: mount point" }
    if ($Metadata.VolumeName -notmatch '^\\\\\?\\Volume\{[0-9A-Fa-f-]{36}\}\\$') {
        throw "D: has no stable volume GUID"
    }
    if ($Metadata.DosTarget -notmatch '^\\Device\\HarddiskVolume[0-9]+$') {
        throw "D: is a mapped, substituted, or unsupported device"
    }
    if ($ExpectedVolumeName -and $Metadata.VolumeName -ine $ExpectedVolumeName) {
        throw "installation volume changed"
    }
    return $Metadata.VolumeName
}

function Assert-InstallPath(
    [string]$Path,
    [string]$ExpectedVolumeName = "",
    [scriptblock]$MetadataProvider = $null
) {
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ([System.IO.Path]::GetPathRoot($full) -ine "D:\") {
        throw "installation path must be on D:"
    }
    $leaf = [System.IO.Path]::GetFileName($full)
    if ($leaf -cnotmatch '^WeChatTextExporter(?:\.(?:stage|backup|failed)-[0-9a-f]{32})?$') {
        throw "unexpected installation path"
    }
    $driveItem = Get-Item -LiteralPath "D:\" -Force
    if (($driveItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "D: root is a reparse point"
    }
    if (Test-Path -LiteralPath $full) {
        $item = Get-Item -LiteralPath $full -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "installation path is a reparse point"
        }
        if (-not $item.PSIsContainer) { throw "installation path is not a directory" }
    }
    $metadata = if ($null -ne $MetadataProvider) { & $MetadataProvider $full }
                else { Get-DriveMetadata $full }
    Assert-VolumeMetadata $metadata $ExpectedVolumeName
}
