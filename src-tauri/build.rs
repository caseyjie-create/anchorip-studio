fn main() {
    println!("cargo:rerun-if-env-changed=ANCHORIP_CATALOG_PUBKEY_HEX");
    println!("cargo:rerun-if-env-changed=ANCHORIP_OFFICIAL_BUILD_KEY");
    if let Ok(pubkey) = std::env::var("ANCHORIP_CATALOG_PUBKEY_HEX") {
        let trimmed = pubkey.trim();
        if !trimmed.is_empty()
            && (trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            panic!(
                "ANCHORIP_CATALOG_PUBKEY_HEX must be empty or exactly 64 hex characters (got len={})",
                trimmed.len()
            );
        }
    }
    tauri_build::build()
}
