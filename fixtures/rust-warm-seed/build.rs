use std::fs;
use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=assets/stamp.txt");
    println!("cargo:rerun-if-env-changed=WARM_BUILD_TAG");

    let stamp = if Path::new("assets/stamp.txt").is_file() {
        fs::read_to_string("assets/stamp.txt")
            .unwrap_or_else(|_| "READ_ERR".to_string())
            .trim()
            .to_string()
    } else {
        "MISSING_STAMP".to_string()
    };
    let tag = std::env::var("WARM_BUILD_TAG").unwrap_or_else(|_| "default-tag".to_string());
    println!("cargo:rustc-env=WARM_STAMP={stamp}|{tag}");
}
