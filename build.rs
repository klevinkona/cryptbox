use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=packaging/cryptbox.rc");
    println!("cargo:rerun-if-changed=packaging/cryptbox.ico");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "windows" {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
        let res_obj = out_dir.join("cryptbox_res.o");
        let windres_candidates = ["x86_64-w64-mingw32-windres", "windres"];
        for bin in windres_candidates {
            if let Ok(status) = Command::new(bin)
                .args(["packaging/cryptbox.rc", "-O", "coff", "-o"])
                .arg(&res_obj)
                .status()
                && status.success()
            {
                println!("cargo:rustc-link-arg={}", res_obj.display());
                return;
            }
        }
        println!("cargo:warning=windres not found; Windows binary will build without embedded icon resource");
    }
}
