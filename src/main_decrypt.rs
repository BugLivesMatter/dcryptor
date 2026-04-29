mod cli;
mod crypto;
mod hwid;
mod keyfile;
mod util;

use std::fs::{self, File};
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::process;

use clap::Parser;
use cli::DecryptCli;
use crypto::{
    cipher::decrypt_stream,
    header::{decrypt_filename, read_header, verify_header_mac},
    kdf::{derive, KdfInput},
};
use hwid::HwidFingerprint;
use keyfile::{parse_key_arg, KeyArg};

fn main() {
    let cli = DecryptCli::parse();
    match run_decrypt(&cli) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("[✗] {}", e);
            process::exit(match e {
                AppError::FileNotFound(_) => 1,
                AppError::HwidError(_) => 2,
                AppError::AuthFailed => 3,
                AppError::IoError(_) => 4,
                _ => 5,
            });
        }
    }
}

#[derive(Debug)]
enum AppError {
    FileNotFound(String),
    HwidError(String),
    AuthFailed,
    KdfError(String),
    CryptoError(String),
    IoError(String),
    KeyFileError(String),
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AppError::FileNotFound(s) => write!(f, "File not found: {}", s),
            AppError::HwidError(s) => write!(f, "HWID error: {}", s),
            AppError::AuthFailed => write!(f, concat!(
                "Authentication failed.\n",
                "    The file cannot be decrypted with the provided credentials\n",
                "    and/or this hardware. Decryption aborted.\n",
                "    Hint: use the .key file that was generated with dencrypt.\n",
                "    (Use --force to write corrupted output for demonstration purposes)"
            )),
            AppError::KdfError(s) => write!(f, "KDF error: {}", s),
            AppError::CryptoError(s) => write!(f, "Crypto error: {}", s),
            AppError::IoError(s) => write!(f, "I/O error: {}", s),
            AppError::KeyFileError(s) => write!(f, "Key file error: {}", s),
        }
    }
}

fn run_decrypt(cli: &DecryptCli) -> Result<(), AppError> {
    let input_path = PathBuf::from(&cli.filename);
    if !input_path.exists() {
        return Err(AppError::FileNotFound(cli.filename.clone()));
    }

    // Step 1: Parse key argument
    if !cli.no_progress {
        eprint!("[*] Reading key...");
    }
    let key_arg = parse_key_arg(&cli.key_or_keyfile)
        .map_err(|e| AppError::KeyFileError(e.to_string()))?;

    let (password, hwid_source, filename_source) = match &key_arg {
        KeyArg::KeyFile(data) => {
            (data.password.as_str().to_string(), Some(data.hwid_hex.clone()), Some(data.encrypted_filename.clone()))
        }
        KeyArg::Composite { password, hwid_hex, filename } => {
            (password.as_str().to_string(), Some(hwid_hex.clone()), Some(filename.clone()))
        }
        KeyArg::Password(pw) => (pw.as_str().to_string(), None, None),
    };
    if !cli.no_progress {
        eprintln!(" done");
    }

    // Step 2: Read header
    if !cli.no_progress {
        eprint!("[*] Reading header...");
    }
    let enc_file = File::open(&input_path).map_err(|e| AppError::IoError(e.to_string()))?;
    let mut reader = BufReader::new(enc_file);
    let (header, body) = read_header(&mut reader)
        .map_err(|e| AppError::CryptoError(e.to_string()))?;
    if !cli.no_progress {
        eprintln!(" done");
    }

    // Step 3: Resolve hwid and filename
    if !cli.no_progress {
        eprint!("[*] Collecting hardware fingerprint...");
    }
    let hwid = if header.nohwid {
        HwidFingerprint::zeroed()
    } else if let Some(ref hex) = hwid_source {
        HwidFingerprint::from_hex(hex).map_err(|e| AppError::HwidError(e.to_string()))?
    } else {
        HwidFingerprint::collect().map_err(|e| AppError::HwidError(e.to_string()))?
    };
    if !cli.no_progress {
        eprintln!(" done");
    }

    // Filename used in KDF: from key arg or from current file basename
    let kdf_filename = filename_source.unwrap_or_else(|| {
        input_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string()
    });

    // Step 4: Derive keys
    if !cli.no_progress {
        eprint!("[*] Deriving keys...");
    }
    let kdf_input = KdfInput {
        password: &password,
        hwid: hwid.as_bytes(),
        filename: &kdf_filename,
        salt: &header.file_salt,
        mode: header.mode,
    };
    let keys = derive(&kdf_input).map_err(|e| AppError::KdfError(e.to_string()))?;
    if !cli.no_progress {
        eprintln!(" done");
    }

    // Step 5: Verify header MAC
    let mac_ok = verify_header_mac(&body, &header.header_mac, &*keys.mac_key);
    if !mac_ok {
        if cli.force {
            eprintln!("[!] WARNING: Key mismatch detected. Proceeding anyway (--force).");
            eprintln!("[!] Output will be CORRUPTED and unreadable.");
        } else {
            return Err(AppError::AuthFailed);
        }
    }

    // Step 6: Decrypt original filename
    let orig_name = if mac_ok {
        decrypt_filename(&*keys.header_key, &header.file_salt, &header.enc_filename)
            .map_err(|e| AppError::CryptoError(e.to_string()))?
    } else {
        "corrupted_output".to_string()
    };

    // Step 7: Determine output path
    let out_path = if let Some(ref o) = cli.out {
        PathBuf::from(o)
    } else {
        let parent = input_path.parent().unwrap_or(Path::new("."));
        if mac_ok {
            parent.join(&orig_name)
        } else {
            parent.join(format!("{}.corrupt", orig_name))
        }
    };

    if mac_ok {
        eprintln!("[~] Decrypting: {} → {}", input_path.file_name().unwrap().to_string_lossy(), orig_name);
    } else {
        eprintln!("[~] Writing corrupted output: {}", out_path.display());
    }

    // Step 8: Decrypt stream
    {
        let out_file = File::create(&out_path).map_err(|e| AppError::IoError(e.to_string()))?;
        let mut writer = BufWriter::new(out_file);

        let result = decrypt_stream(
            &mut reader,
            &mut writer,
            &keys,
            &header.nonce_chacha,
            &header.nonce_aes,
            header.mode,
            cli.force,
        );

        match result {
            Ok(_) => {}
            Err(e) => {
                // Remove partial output on auth failure
                drop(writer);
                let _ = fs::remove_file(&out_path);
                return Err(AppError::CryptoError(e.to_string()));
            }
        }
    }

    if mac_ok {
        eprintln!("[✓] Decrypted: {} → {}", input_path.file_name().unwrap().to_string_lossy(), orig_name);
    }

    Ok(())
}
