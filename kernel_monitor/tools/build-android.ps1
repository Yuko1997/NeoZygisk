param(
    [string]$NdkRoot = (Join-Path $env:LOCALAPPDATA "Android\Sdk\ndk")
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $NdkRoot -PathType Container)) {
    throw "NDK root not found: $NdkRoot"
}

$ndk = Get-ChildItem -LiteralPath $NdkRoot -Directory |
    Sort-Object { [version]$_.Name } -Descending |
    Select-Object -First 1

$bin = Join-Path $ndk.FullName "toolchains\llvm\prebuilt\windows-x86_64\bin"
$linker = Join-Path $bin "aarch64-linux-android27-clang.cmd"

if (-not (Test-Path -LiteralPath $linker -PathType Leaf)) {
    throw "Android linker not found: $linker"
}

$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = $linker
$env:CC_aarch64_linux_android = $linker
$env:AR_aarch64_linux_android = Join-Path $bin "llvm-ar.exe"
$env:RANLIB_aarch64_linux_android = Join-Path $bin "llvm-ranlib.exe"
cargo build --workspace --release --target aarch64-linux-android

Write-Host ""
Write-Host "Built:"
Write-Host "  target/aarch64-linux-android/release/argusd"
Write-Host "  target/aarch64-linux-android/release/argusctl"
