# Weige Verge

跨平台代理客户端（Tauri v2 + React/TypeScript + Rust + Go `weige-core`）。

## 环境依赖
- Node.js >= 20 & npm
- Rust Toolchain（`rustup` / `cargo`）
- Go >= 1.24
- Android 端（可选）：Android SDK & Android NDK（设置 `ANDROID_NDK_HOME`）

## 构建步骤

### 1. 安装前端依赖
```bash
npm install
```

### 2. 编译 Go 内核 (`weige-core`) 与校验清单
源码压缩包不包含约 70 MB 的预编译二进制文件，构建桌面端前会强制校验 `src-tauri/sidecar/checksums.sha256`；请先使用统一脚本生成二进制与 SHA-256 清单：
- **桌面端（自动适配 Windows / macOS / Linux）**:
  ```bash
  npm run build:core
  ```
- **Android 64 位（`arm64-v8a`、`x86_64`，含 `jni_bridge.c` 导出的 7 个 JNI 符号，不构建已淘汰的 32 位 ABI）**:
  ```bash
  npm run build:core:android
  ```

### 3. 测试与静态检查
```bash
npm run build
cd src-tauri && cargo clippy --all-targets -- -D warnings && cargo test --lib
```

### 4. 打包客户端
- **Windows / macOS / Linux**:
  ```bash
  npx tauri build --no-bundle
  ```
- **跨机器重新构建 Android**（如 `src-tauri/gen/android/tauri.settings.gradle` 指向原开发机路径，请先执行 `npx tauri android init`，再执行 `npm run build:core:android`，避免 `init` 覆盖 `jniLibs`）：
  ```bash
  npx tauri android init
  npm run build:core:android
  npx tauri android build --apk --target aarch64 --target x86_64
  ```
