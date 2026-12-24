fn main() {
    // Rebuild native resources (including Windows resource.lib) on icon-only changes.
    println!("cargo:rerun-if-changed=icons");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=src/app_lock.m");
        cc::Build::new()
            .file("src/app_lock.m")
            .flag("-fobjc-arc")
            .flag("-fblocks")
            .compile("ssh_access_local_auth");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
        println!("cargo:rustc-link-lib=framework=AppKit");
    }
    tauri_build::build()
}
