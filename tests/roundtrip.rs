use std::fs;
use std::process::Command;
use tempfile::tempdir;

/// Locate the debug or release binary.
fn bin_path(name: &str) -> std::path::PathBuf {
    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    // Try debug first, then release
    let debug = std::path::Path::new(&manifest)
        .join("target")
        .join("debug")
        .join(format!("{}.exe", name));
    if debug.exists() {
        return debug;
    }
    std::path::Path::new(&manifest)
        .join("target")
        .join("release")
        .join(format!("{}.exe", name))
}

#[test]
#[cfg(windows)]
fn full_roundtrip_baseline() {
    let dencrypt = bin_path("dencrypt");
    let ddecrypt = bin_path("ddecrypt");
    if !dencrypt.exists() || !ddecrypt.exists() {
        eprintln!("Skipping integration test — binaries not built yet");
        return;
    }

    let dir = tempdir().unwrap();
    let input = dir.path().join("secret.txt");
    fs::write(&input, b"Hello, secret world!").unwrap();

    // Encrypt with --nohwid so the test is portable across machines
    let enc_status = Command::new(&dencrypt)
        .args([
            input.to_str().unwrap(),
            "testpassword123",
            "--nohwid",
            "--no-progress",
            "--out",
            dir.path().to_str().unwrap(),
        ])
        .status()
        .expect("dencrypt failed to run");
    assert!(enc_status.success(), "dencrypt exited with non-zero status");

    // Find the .key file
    let key_file = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("key"))
        .expect("no .key file found after encryption");

    let enc_file = key_file.with_extension("");

    // Decrypt using .key file
    let dec_status = Command::new(&ddecrypt)
        .args([
            enc_file.to_str().unwrap(),
            key_file.to_str().unwrap(),
            "--no-progress",
            "--out",
            dir.path().join("recovered.txt").to_str().unwrap(),
        ])
        .status()
        .expect("ddecrypt failed to run");
    assert!(dec_status.success(), "ddecrypt exited with non-zero status");

    let recovered = fs::read(dir.path().join("recovered.txt")).unwrap();
    assert_eq!(recovered, b"Hello, secret world!");
}

#[test]
#[cfg(windows)]
fn wrong_password_fails() {
    let dencrypt = bin_path("dencrypt");
    let ddecrypt = bin_path("ddecrypt");
    if !dencrypt.exists() || !ddecrypt.exists() {
        return;
    }

    let dir = tempdir().unwrap();
    let input = dir.path().join("data.bin");
    fs::write(&input, b"sensitive data").unwrap();

    let enc_status = Command::new(&dencrypt)
        .args([
            input.to_str().unwrap(),
            "correctpassword",
            "--nohwid",
            "--no-progress",
            "--out",
            dir.path().to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(enc_status.success());

    let enc_file = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().is_none() && p.file_name().unwrap().len() == 10)
        .expect("no encrypted file found");

    let out_path = dir.path().join("should_not_exist.txt");
    let dec_status = Command::new(&ddecrypt)
        .args([
            enc_file.to_str().unwrap(),
            "wrongpassword",
            "--no-progress",
            "--out",
            out_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();

    assert!(!dec_status.success(), "ddecrypt should fail with wrong password");
    assert!(!out_path.exists(), "output file must not be created on auth failure");
}
