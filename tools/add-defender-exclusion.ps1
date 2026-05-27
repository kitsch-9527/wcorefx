# Add Windows Defender exclusion for the wcorefx project directory and Go build cache.
# Run this script as Administrator to prevent false-positive detections on
# compiled security tooling (ReadProcessMemory, VirtualQueryEx, etc.).
#
# If you use Huorong (火绒), add exclusions through the GUI instead:
#   Right-click tray icon → 安全设置 → 文件实时监控 → 排除设置
#   Add: <project-root>  and  C:\msys64\tmp  and  %LOCALAPPDATA%\go-build
#
# Usage:  Run PowerShell as Administrator, then:
#         .\tools\add-defender-exclusion.ps1

$projectRoot = Resolve-Path "$PSScriptRoot\.."
$goBuildCache = "$env:LOCALAPPDATA\go-build"
$goTestCache = "$env:LOCALAPPDATA\go-build\test"

# Add MSYS2/Cygwin temp directory if it exists (common Go build output location).
$unixTmp = "C:\msys64\tmp"
if (-not (Test-Path $unixTmp)) {
    $unixTmp = "C:\cygwin64\tmp"
}
if (-not (Test-Path $unixTmp)) {
    $unixTmp = $null
}

Write-Host "Adding Defender exclusions for wcorefx development..." -ForegroundColor Cyan

try {
    # Add process exclusion for Go compiler and linker (link.exe writes test binaries)
    Add-MpPreference -ExclusionProcess "go.exe" -ErrorAction Stop
    Add-MpPreference -ExclusionProcess "link.exe" -ErrorAction Stop

    # Add path exclusion for the project root (compiled test binaries)
    Add-MpPreference -ExclusionPath $projectRoot -ErrorAction Stop

    # Add path exclusion for Go build cache (compiled package cache)
    Add-MpPreference -ExclusionPath $goBuildCache -ErrorAction Stop

    # Add path exclusion for MSYS2 temp directory (go test -c output location)
    if ($unixTmp) {
        Add-MpPreference -ExclusionPath $unixTmp -ErrorAction Stop
        Write-Host "  Temp: $unixTmp"
    }

    Write-Host "Exclusions added successfully." -ForegroundColor Green
    Write-Host "  Project: $projectRoot"
    Write-Host "  Build cache: $goBuildCache"
} catch {
    Write-Host "Failed to add exclusions. Run as Administrator and try again." -ForegroundColor Red
    Write-Host "Error: $_"
    exit 1
}
