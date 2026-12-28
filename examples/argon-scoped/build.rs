fn main() {
    let b = std::env::var("CLAM_BUILD").expect("Set CLAM_BUILD");
    let src = std::env::var("CLAM_SRC").expect("Set CLAM_SRC");
    cc::Build::new()
        .file("bridge.c")
        .include(format!("{src}/libclamav"))
        .include(&b)
        .include(format!("{b}/libclamav"))
        .compile("scan_bridge");
    println!("cargo:rustc-link-search=native={b}/libclamav");
    println!("cargo:rustc-link-arg-bin=argon-scoped-scan=-lscan_bridge");
    println!("cargo:rustc-link-arg-bin=argon-scoped-scan=-lclamav");
    println!("cargo:rerun-if-changed=bridge.c");
    println!("cargo:rerun-if-env-changed=CLAM_BUILD");
    println!("cargo:rerun-if-env-changed=CLAM_SRC");
}
