param(
    [ValidateSet("windows", "android", "all")]
    [string]$Target = "windows"
)

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..")
$CoreDir = Join-Path $Root "core"
$SidecarDir = Join-Path $Root "src-tauri\sidecar"

New-Item -ItemType Directory -Force -Path $SidecarDir | Out-Null

$ChecksumFile = Join-Path $SidecarDir "checksums.sha256"

function Update-ChecksumFile {
    param([string]$FilePath)
    $Hash = (Get-FileHash -Algorithm SHA256 -Path $FilePath).Hash.ToLowerInvariant()
    $Name = [System.IO.Path]::GetFileName($FilePath)
    $Lines = @()
    if (Test-Path $ChecksumFile) {
        $Lines = Get-Content -Path $ChecksumFile | Where-Object { $_ -and ($_ -notmatch "\s+$([regex]::Escape($Name))$") }
    }
    $Lines += "$Hash  $Name"
    Set-Content -Path $ChecksumFile -Value ($Lines | Sort-Object) -Encoding ascii
    Write-Host "[build-core] Recorded SHA-256 ($Name): $Hash"
}

function Build-WindowsCore {
    $OutExe = Join-Path $SidecarDir "weige-core-x86_64-pc-windows-msvc.exe"
    Write-Host "[build-core] Building Windows weige-core -> $OutExe"
    Push-Location $CoreDir
    try {
        $env:GOOS = "windows"
        $env:GOARCH = "amd64"
        $env:CGO_ENABLED = "0"
        go build -trimpath -tags "with_gvisor" -ldflags "-s -w" -o $OutExe ./cmd/weige-core
        if ($LASTEXITCODE -ne 0) { throw "go build failed for windows" }
    } finally {
        Pop-Location
        Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
    }
    Update-ChecksumFile -FilePath $OutExe
}

function Build-AndroidCore {
    if (-not $env:ANDROID_NDK_HOME) {
        throw "ANDROID_NDK_HOME is not set. Please set it to your Android NDK root path."
    }
    $JniRoot = Join-Path $Root "src-tauri\gen\android\app\src\main\jniLibs"
    $BuildTmp = Join-Path $CoreDir "build\android"
    $HostTag = "windows-x86_64"
    $Toolchain = Join-Path $env:ANDROID_NDK_HOME "toolchains\llvm\prebuilt\$HostTag\bin"

    $Abis = @(
        @{ Abi = "arm64-v8a"; GoArch = "arm64"; GoArm = ""; CC = (Join-Path $Toolchain "aarch64-linux-android24-clang.cmd") },
        @{ Abi = "x86_64";    GoArch = "amd64"; GoArm = ""; CC = (Join-Path $Toolchain "x86_64-linux-android24-clang.cmd") }
    )

    Push-Location $CoreDir
    try {
        foreach ($entry in $Abis) {
            $OutDir = Join-Path $JniRoot $entry.Abi
            New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

            $SoPath = Join-Path $OutDir "libweige_core.so"

            Write-Host "[build-core] Building Android $($entry.Abi) -> $SoPath"
            $env:GOOS = "android"
            $env:GOARCH = $entry.GoArch
            $env:CGO_ENABLED = "1"
            $env:CC = $entry.CC
            $env:CGO_LDFLAGS = "-llog -landroid -Wl,-soname,libweige_core.so"

            go build -trimpath -buildmode=c-shared -tags "with_gvisor,cmfa" -ldflags "-s -w" -o $SoPath ./mobile
            if ($LASTEXITCODE -ne 0) { throw "go build failed for Android $($entry.Abi)" }
            Remove-Item -Force -ErrorAction SilentlyContinue ($SoPath -replace '\.so$', '.h')
        }
    } finally {
        Pop-Location
        Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED, Env:CC, Env:CGO_LDFLAGS -ErrorAction SilentlyContinue
    }
}

if ($Target -eq "windows" -or $Target -eq "all") { Build-WindowsCore }
if ($Target -eq "android" -or $Target -eq "all") { Build-AndroidCore }
Write-Host "[build-core] Done."
