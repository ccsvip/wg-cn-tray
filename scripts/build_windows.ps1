# Build a windowed wg-cn-tray folder on Windows.
# Requires 64-bit Python 3.11+ so registry writes are not redirected to Wow6432Node.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

python -m pip install -e ".[dev]" pyinstaller
python -m pytest
pyinstaller --noconfirm --clean --windowed --name wg-cn-tray `
    --paths src `
    --add-data "src/wgcn/resources;wgcn/resources" `
    --hidden-import pystray._win32 `
    --collect-submodules pystray `
    src/wgcn/__main__.py

Write-Host ""
Write-Host "Output: dist\wg-cn-tray\wg-cn-tray.exe"
Write-Host "Install official WireGuard for Windows separately."
Write-Host "The exe does not embed the WireGuard driver."
Write-Host "Connecting asks for administrator rights (UAC)."
