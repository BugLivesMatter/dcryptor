mod cli;
mod crypto;
mod hwid;
mod keyfile;
mod util;

use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::process;

use clap::Parser;
use rand::RngCore;
use zeroize::Zeroizing;

use cli::EncryptCli;
use crypto::{
    cipher::encrypt_stream,
    header::{encrypt_filename, write_header, FileHeader},
    kdf::{derive, KdfInput},
    CipherMode,
};
use hwid::HwidFingerprint;
use keyfile::{write_keyfile, KeyFileData};
use util::random_alnum;

fn main() {
    let cli = EncryptCli::parse();
    if let Err(e) = run_encrypt(&cli) {
        eprintln!("[✗] Error: {}", e);
        process::exit(match e {
            AppError::FileNotFound(_) => 1,
            AppError::HwidError(_) => 2,
            AppError::IoError(_) => 4,
            _ => 5,
        });
    }
}

#[derive(Debug)]
enum AppError {
    FileNotFound(String),
    HwidError(String),
    KdfError(String),
    CryptoError(String),
    IoError(String),
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AppError::FileNotFound(s) => write!(f, "File not found: {}", s),
            AppError::HwidError(s) => write!(f, "HWID error: {}", s),
            AppError::KdfError(s) => write!(f, "KDF error: {}", s),
            AppError::CryptoError(s) => write!(f, "Crypto error: {}", s),
            AppError::IoError(s) => write!(f, "I/O error: {}", s),
        }
    }
}

fn run_encrypt(cli: &EncryptCli) -> Result<(), AppError> {
    let input_path = PathBuf::from(&cli.filename);
    if !input_path.exists() {
        return Err(AppError::FileNotFound(cli.filename.clone()));
    }

    let original_name = input_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_string();

    let original_size = input_path
        .metadata()
        .map_err(|e| AppError::IoError(e.to_string()))?
        .len();

    let out_dir = match &cli.out {
        Some(d) => PathBuf::from(d),
        None => input_path.parent().unwrap_or(Path::new(".")).to_path_buf(),
    };

    // Step 1: Collect HWID
    if !cli.no_progress {
        eprint!("[*] Collecting hardware fingerprint...");
    }
    let hwid = if cli.nohwid {
        HwidFingerprint::zeroed()
    } else {
        HwidFingerprint::collect().map_err(|e| AppError::HwidError(e.to_string()))?
    };
    if !cli.no_progress {
        eprintln!(" done");
    }

    // Step 2: Generate random values
    let enc_name = random_alnum(10);
    let mut file_salt = [0u8; 32];
    let mut nonce_chacha = [0u8; 24];
    let mut nonce_aes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut file_salt);
    rand::thread_rng().fill_bytes(&mut nonce_chacha);
    rand::thread_rng().fill_bytes(&mut nonce_aes);

    let mode = if cli.paranoid { CipherMode::Paranoid } else { CipherMode::Baseline };

    // Step 3: Derive keys
    if !cli.no_progress {
        eprint!("[*] Deriving keys (this may take a few seconds)...");
    }
    let kdf_input = KdfInput {
        password: &cli.password,
        hwid: hwid.as_bytes(),
        filename: &enc_name,
        salt: &file_salt,
        mode,
    };
    let keys = derive(&kdf_input).map_err(|e| AppError::KdfError(e.to_string()))?;
    if !cli.no_progress {
        eprintln!(" done");
    }

    // Step 4: Encrypt the original filename
    let enc_filename = encrypt_filename(&*keys.header_key, &file_salt, &original_name)
        .map_err(|e| AppError::CryptoError(e.to_string()))?;

    // Step 5: Build header
    let mut hwid_short = [0u8; 8];
    hwid_short.copy_from_slice(&hwid.as_bytes()[..8]);

    let header = FileHeader {
        version: 1,
        mode,
        nohwid: cli.nohwid,
        kdf_m_cost: if cli.paranoid { 1048576 } else { 262144 },
        kdf_t_cost: if cli.paranoid { 8 } else { 4 },
        kdf_p_cost: 4,
        file_salt,
        nonce_chacha,
        nonce_aes,
        original_size,
        hwid_short,
        enc_filename,
        header_mac: [0u8; 64],
    };

    // Step 6: Write encrypted file
    let enc_file_path = out_dir.join(&enc_name);
    if !cli.no_progress {
        eprintln!("[*] Encrypting: {} → {}", original_name, enc_name);
    }

    {
        let out_file = File::create(&enc_file_path)
            .map_err(|e| AppError::IoError(e.to_string()))?;
        let mut writer = BufWriter::new(out_file);

        write_header(&mut writer, &header, &*keys.mac_key)
            .map_err(|e| AppError::CryptoError(e.to_string()))?;

        let in_file = File::open(&input_path)
            .map_err(|e| AppError::IoError(e.to_string()))?;
        let mut reader = BufReader::new(in_file);

        encrypt_stream(
            &mut reader,
            &mut writer,
            &keys,
            &nonce_chacha,
            &nonce_aes,
            mode,
        )
        .map_err(|e| AppError::CryptoError(e.to_string()))?;
    }

    // Step 7: Write .key file
    let key_file_path = out_dir.join(format!("{}.key", enc_name));
    let key_data = KeyFileData {
        encrypted_filename: enc_name.clone(),
        password: Zeroizing::new(cli.password.clone()),
        hwid_hex: hwid.to_hex(),
        nohwid: cli.nohwid,
        mode,
        created_at: chrono::Local::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    };
    write_keyfile(&key_file_path, &key_data)
        .map_err(|e| AppError::IoError(e.to_string()))?;

    // Step 8: Output summary
    let enc_abs = enc_file_path.canonicalize().unwrap_or(enc_file_path.clone());
    let key_abs = key_file_path.canonicalize().unwrap_or(key_file_path.clone());
    let inp_abs = input_path.canonicalize().unwrap_or(input_path.clone());

    eprintln!("[✓] Done!");
    eprintln!("    Encrypted:  {}", enc_abs.display());
    eprintln!("    Key file:   {}", key_abs.display());
    eprintln!("[!] Original kept intact: {}", inp_abs.display());
    eprintln!();

    let hwid_label = if cli.nohwid {
        "no HWID binding (--nohwid)".to_string()
    } else {
        format!("{}... (bound to this machine)", hwid.short_hex())
    };

    eprintln!("┌────────────────────────────────────────────────────┐");
    eprintln!("│  DECRYPTION KEY                                    │");
    eprintln!("│  {:<48}│", format!("{}.key — keep it safe!", enc_name));
    eprintln!("│  HWID: {:<42}│", hwid_label);
    eprintln!("│  Mode: {:<42}│", mode.to_string());
    eprintln!("└────────────────────────────────────────────────────┘");

    Ok(())
}
