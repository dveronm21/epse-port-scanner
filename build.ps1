param(
    [string]$Version = "1.0.0",
    [string]$Company = "EPSE",
    [string]$Product = "EPSE Port Scanner"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$iconCustom = Join-Path $root "icon.ico"
$iconDefault = Join-Path $root "assets\epse.ico"
$icon = $iconCustom
$buildDir = Join-Path $root "build"
$distDir = Join-Path $root "dist"

if (-not (Test-Path $iconCustom)) {
    $icon = $iconDefault
    if (-not (Test-Path $iconDefault)) {
        Write-Host "Creating icon at $iconDefault"
        python .\tools\make_icon.py $iconDefault
    }
}

$versionGui = Join-Path $buildDir "version_info_gui.txt"
$versionCli = Join-Path $buildDir "version_info_cli.txt"

python .\tools\make_version_file.py `
    --version $Version `
    --product $Product `
    --company $Company `
    --filedesc "EPSE Port Scanner GUI" `
    --internal "EPSE-PortScanner-GUI" `
    --original "EPSE-PortScanner-GUI.exe" `
    --outfile $versionGui

python .\tools\make_version_file.py `
    --version $Version `
    --product $Product `
    --company $Company `
    --filedesc "EPSE Port Scanner CLI" `
    --internal "EPSE-PortScanner-CLI" `
    --original "EPSE-PortScanner-CLI.exe" `
    --outfile $versionCli

Write-Host "Building GUI..."
pyinstaller --clean --onefile --windowed --name "EPSE-PortScanner-GUI" --icon $icon --version-file $versionGui .\pscan_gui.py

Write-Host "Building CLI..."
pyinstaller --clean --onefile --name "EPSE-PortScanner-CLI" --icon $icon --version-file $versionCli .\pscan.py

Write-Host "Done. Output in $distDir"
