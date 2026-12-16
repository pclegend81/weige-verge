# Weige Verge Core Build Scripts & Sidecar Directory

本目录用于放置 Tauri 打包时通过 `include_bytes!` 或 `bundle.externalBin` 嵌入的 `weige-core` 可执行二进制。

由于仓库源码包刻意不包含约 70 MB 的预编译 Go 二进制文件，首次在本地构建桌面端或 Android 端之前，请先运行根目录脚本（构建桌面端会同时生成 `checksums.sha256` 校验清单，`build.rs` 会在编译期强校验）：

- **桌面端（跨平台统一命令）**:
  ```bash
  npm run build:core
  ```
- **Windows 手动脚本**:
  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts\build-core.ps1 -Target desktop
  ```
- **macOS / Linux / Android**:
  ```bash
  bash scripts/build-core.sh [desktop|android|all]
  ```

输出目标文件名对应关系：
- Windows x64: `src-tauri/sidecar/weige-core-x86_64-pc-windows-msvc.exe` + `src-tauri/sidecar/checksums.sha256`
- macOS / Linux: `src-tauri/sidecar/weige-core-<target-triple>`、`src-tauri/sidecar/weige-core` + `src-tauri/sidecar/checksums.sha256`
- Android（仅 64 位 `arm64-v8a` / `x86_64`）: `src-tauri/gen/android/app/src/main/jniLibs/<abi>/libweige_core.so`
