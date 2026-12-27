$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$msvcBin = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64'
$msvcLib = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207\lib\x64'
$winLibs = Join-Path $root 'backend\rust_core\.win_libs'

if (Test-Path $msvcBin) { $env:PATH = "$msvcBin;$env:PATH" }
$env:PATH = "$env:USERPROFILE\.cargo\bin;C:\Program Files\LLVM\bin;$env:PATH"
if ((Test-Path $msvcLib) -and (Test-Path $winLibs)) { $env:LIB = "$msvcLib;$winLibs" }

Write-Host '[Nexium Engine] Running workspace unit tests...'
Push-Location $root
cargo test --workspace
if ($LASTEXITCODE -ne 0) { Pop-Location; exit $LASTEXITCODE }

Write-Host '[Nexium Engine] Running WASM physics unit tests...'
Push-Location (Join-Path $root 'backend\rust_physics_wasm')
cargo test
$r2 = $LASTEXITCODE
Pop-Location
if ($r2 -ne 0) { Pop-Location; exit $r2 }

Write-Host '[Nexium Engine] Checking Android native Rust crate...'
Push-Location (Join-Path $root 'backend\rust_android_core')
cargo test
$r3 = $LASTEXITCODE
Pop-Location
Pop-Location
exit $r3
