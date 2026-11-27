$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$Build = Join-Path $Root "build"

cmake -S $Root -B $Build -DTW_BUILD_TESTS=ON
cmake --build $Build --config Release
ctest --test-dir $Build -C Release --output-on-failure

Write-Host "TWILIGHT native library: $Build\bin\twilight_native.dll"

