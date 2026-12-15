# Build the Windows program with PyInstaller (owner: Ali).
#
#   powershell -ExecutionPolicy Bypass -File tools\build_exe.ps1          normal build
#   powershell -ExecutionPolicy Bypass -File tools\build_exe.ps1 -Clean   clear the cache first
#
# Output: dist\UnifiedEvidenceAnalyzer\UnifiedEvidenceAnalyzer.exe
# Zip the whole dist\UnifiedEvidenceAnalyzer folder to give the program to someone.
param([switch]$Clean)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

python -c "import PyInstaller" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "PyInstaller is not installed. Run: pip install pyinstaller" -ForegroundColor Red
    exit 1
}

$opts = @("--noconfirm")
if ($Clean) { $opts += "--clean" }
python -m PyInstaller @opts uea.spec
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$exe = "dist\UnifiedEvidenceAnalyzer\UnifiedEvidenceAnalyzer.exe"
Write-Host ""
Write-Host "Built $exe" -ForegroundColor Green
Write-Host "Test it:  .\$exe --sample" -ForegroundColor Green