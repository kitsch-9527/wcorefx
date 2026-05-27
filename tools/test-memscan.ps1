# Build and run memscan tests.
# Uses go test -c to output to a non-temp location, bypassing
# AV real-time scanning of Go-linker output in the temp directory.
#
# Usage:  .\tools\test-memscan.ps1
#         .\tools\test-memscan.ps1 -Verbose
#         .\tools\test-memscan.ps1 -Run TestName

param(
    [switch]$Verbose,
    [string]$Run
)

$output = Join-Path $PSScriptRoot ".." "ps_memscan.test.exe"
$output = Resolve-Path $output -ErrorAction SilentlyContinue
if (-not $output) {
    $output = Join-Path (Resolve-Path "$PSScriptRoot\..") "ps_memscan.test.exe"
}

Write-Host "Building memscan test binary..." -ForegroundColor Cyan
go test -c -o $output .\ps\memscan\ 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "Build failed." -ForegroundColor Red
    exit $LASTEXITCODE
}
Write-Host "  -> $( (Get-Item $output).Length / 1KB ) KB" -ForegroundColor Green

$argsList = @("-test.v")
if ($Run) {
    $argsList += "-test.run"
    $argsList += $Run
}

Write-Host "Running tests..." -ForegroundColor Cyan
& $output $argsList 2>&1

$exitCode = $LASTEXITCODE
Remove-Item $output -Force -ErrorAction SilentlyContinue

if ($exitCode -eq 0) {
    Write-Host "All tests passed." -ForegroundColor Green
} else {
    Write-Host "Tests failed (exit: $exitCode)." -ForegroundColor Red
}
exit $exitCode
