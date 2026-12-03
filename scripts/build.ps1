[CmdletBinding()]
param(
    [string]$LlvmMingwBin,
    [switch]$Offline
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $root
$previousPath = $env:Path
$previousCargoHome = $env:CARGO_HOME
try {
    if (!$env:CARGO_HOME -and (Test-Path -LiteralPath '.cargo-cache')) {
        $env:CARGO_HOME = Join-Path $root '.cargo-cache'
    }
    $rust = rustc -vV
    if ($LASTEXITCODE -ne 0) { throw 'Rust is required.' }
    $hostTarget = @($rust -match '^host: ')[0].Substring(6)
    if ($hostTarget -eq 'x86_64-pc-windows-gnullvm') {
        if (!$LlvmMingwBin) {
            $bundled = Join-Path $root '.tools\llvm-mingw-20261202-ucrt-x86_64\bin'
            if (Test-Path -LiteralPath $bundled) { $LlvmMingwBin = $bundled }
        }
        if ($LlvmMingwBin) {
            $env:Path = "$(Resolve-Path -LiteralPath $LlvmMingwBin);$env:Path"
        }
        if (!(Get-Command x86_64-w64-mingw32-clang -ErrorAction SilentlyContinue) -or
            !(Get-Command x86_64-w64-mingw32-windres -ErrorAction SilentlyContinue)) {
            throw 'Add LLVM-MinGW to PATH or pass -LlvmMingwBin.'
        }
    } elseif ($hostTarget -eq 'x86_64-pc-windows-msvc') {
        if (!(Get-Command rc.exe -ErrorAction SilentlyContinue)) {
            throw 'Run from a Visual Studio x64 Developer PowerShell with the Windows SDK.'
        }
    } else {
        throw "Unsupported Rust host target: $hostTarget"
    }

    $cargoArgs = @('build', '--locked', '--release')
    if ($Offline) { $cargoArgs += '--offline' }
    cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) { throw 'Release build failed.' }
    $metadata = cargo metadata --format-version 1 --locked --no-deps | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'Cargo metadata failed.' }
    $exe = Join-Path $metadata.target_directory 'release\swiftparcel.exe'
    if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { throw "Missing executable: $exe" }
    [pscustomobject]@{ Executable = $exe; Target = $hostTarget; Version = $metadata.packages[0].version }
} finally {
    $env:Path = $previousPath
    $env:CARGO_HOME = $previousCargoHome
    Pop-Location
}
