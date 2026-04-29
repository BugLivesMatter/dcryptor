fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default() == "windows" {
        let mut res = winres::WindowsResource::new();
        // Icon is optional — skip if file not present (CI environments)
        if std::path::Path::new("assets/dcrypt.ico").exists() {
            res.set_icon("assets/dcrypt.ico");
        }
        res.set("ProductName", "dcrypt");
        res.set("FileDescription", "Secure Document Encryption Tool");
        res.set("LegalCopyright", "");
        if let Err(e) = res.compile() {
            eprintln!("winres compile warning: {}", e);
        }
    }
}
