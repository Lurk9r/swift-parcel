[CmdletBinding()]
param(
    [string]$LlvmMingwBin,
    [switch]$Offline,
    [string]$OutputDirectory = 'dist'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$build = & "$PSScriptRoot\build.ps1" -LlvmMingwBin $LlvmMingwBin -Offline:$Offline
Push-Location -LiteralPath $root
$previousCargoHome = $env:CARGO_HOME
try {
    if (!$env:CARGO_HOME -and (Test-Path -LiteralPath '.cargo-cache')) {
        $env:CARGO_HOME = Join-Path $root '.cargo-cache'
    }
    $dist = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
    New-Item -ItemType Directory -Force -Path $dist | Out-Null
    $exe = Join-Path $dist 'SwiftParcel.exe'
    Copy-Item -LiteralPath $build.Executable -Destination $exe -Force

    $cargoArgs = @('metadata', '--format-version', '1', '--locked', '--filter-platform', $build.Target)
    if ($Offline) { $cargoArgs += '--offline' }
    $metadata = cargo @cargoArgs | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'Could not resolve dependency notices.' }
    $manifests = @{}
    foreach ($pkg in $metadata.packages) { $manifests[$pkg.id] = $pkg }
    $resolved = @{}
    foreach ($node in $metadata.resolve.nodes) { $resolved[$node.id] = $node }
    $dependencies = [System.Collections.Generic.HashSet[string]]::new()
    $queue = [System.Collections.Generic.Queue[string]]::new()
    $queue.Enqueue($metadata.resolve.root)
    while ($queue.Count -gt 0) {
        $id = $queue.Dequeue()
        foreach ($dep in $resolved[$id].deps) {
            if (@($dep.dep_kinds | Where-Object { $null -eq $_.kind }).Count -and $dependencies.Add($dep.pkg)) {
                $queue.Enqueue($dep.pkg)
            }
        }
    }
    $notices = Join-Path $dist 'THIRD-PARTY-NOTICES.txt'
    $writer = [System.IO.StreamWriter]::new($notices, $false, [System.Text.UTF8Encoding]::new($false))
    try {
        $writer.WriteLine('SwiftParcel dependency notices')
        $writer.WriteLine('Rust standard library: MIT OR Apache-2.0. https://github.com/rust-lang/rust/tree/master/library')
        if ($build.Target -like '*gnullvm') {
            $writer.WriteLine('LLVM and compiler runtime: https://github.com/llvm/llvm-project/blob/main/LICENSE.TXT')
            $writer.WriteLine('MinGW-w64 runtime: https://github.com/mingw-w64/mingw-w64/tree/master/mingw-w64-crt')
        }
        foreach ($pkg in ($dependencies | ForEach-Object { $manifests[$_] } | Sort-Object name, version)) {
            $writer.WriteLine()
            $writer.WriteLine("$($pkg.name) $($pkg.version) | $($pkg.license)")
            $writer.WriteLine("Source: https://crates.io/crates/$($pkg.name)/$($pkg.version)")
            $directory = Split-Path -Parent $pkg.manifest_path
            $licenseFiles = @(Get-ChildItem -LiteralPath $directory -File | Where-Object {
                $_.Name -match '^(COPYING|LICEN[CS]E|NOTICE|UNLICENSE)([-._].+)?$'
            } | Select-Object -ExpandProperty FullName)
            if ($pkg.license_file) {
                $licenseFile = Join-Path $directory $pkg.license_file
                if (Test-Path -LiteralPath $licenseFile -PathType Leaf) {
                    $licenseFiles += (Resolve-Path -LiteralPath $licenseFile).Path
                }
            }
            foreach ($file in ($licenseFiles | Sort-Object -Unique)) {
                $writer.WriteLine("[$(Split-Path -Leaf $file)]")
                $writer.WriteLine([System.IO.File]::ReadAllText($file))
            }
        }
    } finally { $writer.Dispose() }

    $archive = Join-Path $dist "SwiftParcel-$($build.Version)-windows-x64.zip"
    Compress-Archive -LiteralPath @($exe, $notices, (Join-Path $root 'README.md')) -DestinationPath $archive -Force
    Get-FileHash -LiteralPath $exe, $archive -Algorithm SHA256 | ForEach-Object {
        "$($_.Hash.ToLowerInvariant())  $(Split-Path -Leaf $_.Path)"
    } | Set-Content -LiteralPath (Join-Path $dist 'SHA256SUMS.txt') -Encoding ascii
    Get-Item -LiteralPath $exe, $archive
} finally {
    $env:CARGO_HOME = $previousCargoHome
    Pop-Location
}
