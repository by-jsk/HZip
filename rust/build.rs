use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/hzip.ico");
    println!("cargo:rerun-if-changed=assets/hzip.rc");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let rc_file = PathBuf::from("assets/hzip.rc");

    if target_env == "gnu" {
        let res_obj = out_dir.join("hzip_res.o");
        let status = Command::new("windres")
            .args([
                "-i",
                rc_file.to_str().unwrap(),
                "-I",
                "assets",
                "-o",
                res_obj.to_str().unwrap(),
                "-O",
                "coff",
            ])
            .status()
            .expect("Failed to run windres");
        assert!(status.success(), "windres failed");
        println!("cargo:rustc-link-arg-bin=HZip={}", res_obj.display());
    } else if target_env == "msvc" {
        let res_file = out_dir.join("hzip_res.res");
        let status = Command::new("rc.exe")
            .args([
                "/nologo",
                "/fo",
                res_file.to_str().unwrap(),
                "/I",
                "assets",
                rc_file.to_str().unwrap(),
            ])
            .status();
        if let Ok(s) = status {
            if s.success() {
                println!("cargo:rustc-link-arg-bin=HZip={}", res_file.display());
            }
        }
    }
}
