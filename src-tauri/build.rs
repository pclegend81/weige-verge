use sha2::{Digest, Sha256};
use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=icons/icon.ico");
    println!("cargo:rerun-if-changed=icons/32x32.png");
    println!("cargo:rerun-if-changed=icons/128x128.png");
    println!("cargo:rerun-if-changed=icons/128x128@2x.png");
    println!("cargo:rerun-if-changed=icons/icon.icns");
    println!("cargo:rerun-if-changed=tauri.conf.json");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_triple = std::env::var("TARGET").unwrap_or_default();
    println!("cargo:rustc-env=WEIGE_TARGET_TRIPLE={}", target_triple);
    if target_os != "android" {
        let sidecar_name = if target_os == "windows" {
            "sidecar/weige-core-x86_64-pc-windows-msvc.exe".to_string()
        } else {
            let triple_bin = format!("sidecar/weige-core-{}", target_triple);
            if Path::new(&triple_bin).exists() {
                triple_bin
            } else {
                "sidecar/weige-core".to_string()
            }
        };
        println!("cargo:rerun-if-changed={}", sidecar_name);
        println!("cargo:rerun-if-changed=sidecar/checksums.sha256");

        let bytes = std::fs::read(&sidecar_name).unwrap_or_else(|_| {
            panic!(
                "缺少桌面端 Go 内核二进制 {}，请先运行 `scripts/build-core` 脚本构建内核并生成校验清单",
                sidecar_name
            );
        });
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let digest = hasher.finalize();
        let hex: String = digest.iter().map(|b| format!("{:02x}", b)).collect();

        // 强制核对独立清单 sidecar/checksums.sha256，防止构建前 sidecar 被篡改后“自算自证”
        let checksums_raw = std::fs::read_to_string("sidecar/checksums.sha256").unwrap_or_else(|_| {
            panic!(
                "缺少 sidecar/checksums.sha256 校验清单（请重新运行 scripts/build-core 生成）"
            );
        });
        let base_name = Path::new(&sidecar_name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("weige-core");
        let recorded = checksums_raw.lines().find_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 && parts[1] == base_name {
                Some(parts[0].trim().to_ascii_lowercase())
            } else {
                None
            }
        });
        match recorded {
            Some(expected) if expected == hex => {}
            Some(expected) => {
                panic!(
                    "sidecar 二进制 {} 的 SHA-256 ({}) 与 sidecar/checksums.sha256 ({}) 不一致，疑似被篡改或未重新生成校验清单！",
                    sidecar_name, hex, expected
                );
            }
            None => {
                panic!(
                    "sidecar/checksums.sha256 中未找到 {} 的 SHA-256 记录，请重新运行 scripts/build-core！",
                    base_name
                );
            }
        }

        println!("cargo:rustc-env=WEIGE_CORE_EXPECTED_SHA256={}", hex);
    }

    tauri_build::build()
}
