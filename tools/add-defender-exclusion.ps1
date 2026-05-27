# Add Windows Defender exclusion for the wcorefx project directory and Go build cache.
# Run this script as Administrator to prevent false-positive detections on
# compiled security tooling (ReadProcessMemory, VirtualQueryEx, etc.).
#
# Usage:  Run PowerShell as Administrator, then:
#         .\tools\add-defender-exclusion.ps1

$projectRoot = Resolve-Path "$PSScriptRoot\.."
$goBuildCache = "$env:LOCALAPPDATA\go-build"
$goTestCache = "$env:LOCALAPPDATA\go-build\test"

Write-Host "Adding Defender exclusions for wcorefx development..." -ForegroundColor Cyan

try {
    # Add process exclusion for Go compiler and linker (not strictly needed but helps)
    Add-MpPreference -ExclusionProcess "go.exe" -ErrorAction Stop
    Add-MpPreference -ExclusionProcess "go-link.exe" -ErrorAction Stop

    # Add path exclusion for the project root (compiled test binaries)
    Add-MpPreference -ExclusionPath $projectRoot -ErrorAction Stop

    # Add path exclusion for Go build cache (compiled package cache)
    Add-MpPreference -ExclusionPath $goBuildCache -ErrorAction Stop

    Write-Host "Exclusions added successfully." -ForegroundColor Green
    Write-Host "  Project: $projectRoot"
    Write-Host "  Build cache: $goBuildCache"
} catch {
    Write-Host "Failed to add exclusions. Run as Administrator and try again." -ForegroundColor Red
    Write-Host "Error: $_"
    exit 1
}
