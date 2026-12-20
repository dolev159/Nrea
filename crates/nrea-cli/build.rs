// Reserve an 8 MiB main-thread stack for the `nrea` binary on Windows MSVC.
//
// The default Windows main-thread stack is 1 MiB. Unoptimized (debug) builds of
// the CLI overflow it while parsing the full command tree, so `cargo test` on
// Windows failed unless RUSTFLAGS added `/STACK` by hand. Linux and macOS
// default to 8 MiB, so this only aligns Windows with them.
fn main() {
    let target = std::env::var("TARGET").unwrap_or_default();
    if target.contains("windows") && target.contains("msvc") {
        println!("cargo:rustc-link-arg-bins=/STACK:8388608");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
