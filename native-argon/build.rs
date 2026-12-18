fn main() {
    println!("cargo:rerun-if-changed=http.c");
    cc::Build::new().file("http.c").compile("clam_argon_http");
    println!("cargo:rustc-link-lib=curl");
    println!("cargo:rustc-link-arg-cdylib=-Wl,-soname,libclam_argon.so");
}
