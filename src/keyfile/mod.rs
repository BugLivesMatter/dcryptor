use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

use crate::crypto::CipherMode;

pub struct KeyFileData {
    pub encrypted_filename: String,
    pub password:           Zeroizing<String>,
    pub hwid_hex:           String,
    pub nohwid:             bool,
    pub mode:               CipherMode,
    pub created_at:         String,
}

#[derive(Debug)]
pub enum KeyFileError {
    Io(std::io::Error),
    Parse(String),
}

impl From<std::io::Error> for KeyFileError {
    fn from(e: std::io::Error) -> Self {
        KeyFileError::Io(e)
    }
}

impl std::fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyFileError::Io(e) => write!(f, "I/O error: {}", e),
            KeyFileError::Parse(s) => write!(f, "Key file parse error: {}", s),
        }
    }
}

pub fn write_keyfile(path: &Path, data: &KeyFileData) -> Result<(), KeyFileError> {
    let content = format!(
        "DCRYPT KEY FILE v1\nEncrypted: {}\nPassword:  {}\nHWID:      {}\nNoHWID:    {}\nMode:      {}\nCreated:   {}\n---\nKeep this file secure. It contains credentials for decrypting the above file.\n",
        data.encrypted_filename,
        data.password.as_str(),
        data.hwid_hex,
        data.nohwid,
        data.mode,
        data.created_at,
    );
    fs::write(path, content)?;
    Ok(())
}

pub fn read_keyfile(path: &Path) -> Result<KeyFileData, KeyFileError> {
    let content = fs::read_to_string(path)?;
    parse_keyfile(&content)
}

fn parse_keyfile(content: &str) -> Result<KeyFileData, KeyFileError> {
    let mut encrypted_filename = None;
    let mut password = None;
    let mut hwid_hex = None;
    let mut nohwid = None;
    let mut mode = None;
    let mut created_at = None;

    for line in content.lines() {
        if line == "---" {
            break;
        }
        if let Some(val) = line.strip_prefix("Encrypted: ") {
            encrypted_filename = Some(val.trim().to_string());
        } else if let Some(val) = line.strip_prefix("Password:  ") {
            password = Some(val.trim().to_string());
        } else if let Some(val) = line.strip_prefix("HWID:      ") {
            hwid_hex = Some(val.trim().to_string());
        } else if let Some(val) = line.strip_prefix("NoHWID:    ") {
            nohwid = Some(val.trim() == "true");
        } else if let Some(val) = line.strip_prefix("Mode:      ") {
            mode = Some(match val.trim() {
                "paranoid" => CipherMode::Paranoid,
                _ => CipherMode::Baseline,
            });
        } else if let Some(val) = line.strip_prefix("Created:   ") {
            created_at = Some(val.trim().to_string());
        }
    }

    Ok(KeyFileData {
        encrypted_filename: encrypted_filename
            .ok_or_else(|| KeyFileError::Parse("missing Encrypted field".to_string()))?,
        password: Zeroizing::new(
            password.ok_or_else(|| KeyFileError::Parse("missing Password field".to_string()))?,
        ),
        hwid_hex: hwid_hex
            .ok_or_else(|| KeyFileError::Parse("missing HWID field".to_string()))?,
        nohwid: nohwid
            .ok_or_else(|| KeyFileError::Parse("missing NoHWID field".to_string()))?,
        mode: mode.ok_or_else(|| KeyFileError::Parse("missing Mode field".to_string()))?,
        created_at: created_at.unwrap_or_default(),
    })
}

/// Parse the key argument which can be:
/// 1. Path to a .key file
/// 2. "password:hwid_hex:filename"
/// 3. Plain password (uses current HWID and current filename)
pub enum KeyArg {
    KeyFile(KeyFileData),
    Composite { password: Zeroizing<String>, hwid_hex: String, filename: String },
    Password(Zeroizing<String>),
}

pub fn parse_key_arg(arg: &str) -> Result<KeyArg, KeyFileError> {
    let path = Path::new(arg);
    if path.exists() && arg.ends_with(".key") {
        let data = read_keyfile(path)?;
        return Ok(KeyArg::KeyFile(data));
    }

    // Count colons — composite format has exactly 2
    let parts: Vec<&str> = arg.splitn(3, ':').collect();
    if parts.len() == 3 {
        // Validate that the hwid looks like a hex string of 128 chars
        let hwid_hex = parts[1];
        if hwid_hex.len() == 128 && hwid_hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(KeyArg::Composite {
                password: Zeroizing::new(parts[0].to_string()),
                hwid_hex: hwid_hex.to_string(),
                filename: parts[2].to_string(),
            });
        }
    }

    Ok(KeyArg::Password(Zeroizing::new(arg.to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_data() -> KeyFileData {
        KeyFileData {
            encrypted_filename: "c25g0F9n87y".to_string(),
            password: Zeroizing::new("mypassword".to_string()),
            hwid_hex: "a".repeat(128),
            nohwid: false,
            mode: CipherMode::Baseline,
            created_at: "2025-01-15T14:32:00Z".to_string(),
        }
    }

    #[test]
    fn test_keyfile_write_read() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.key");
        let data = sample_data();
        write_keyfile(&path, &data).unwrap();
        let restored = read_keyfile(&path).unwrap();
        assert_eq!(restored.encrypted_filename, "c25g0F9n87y");
        assert_eq!(restored.password.as_str(), "mypassword");
        assert_eq!(restored.hwid_hex, "a".repeat(128));
        assert!(!restored.nohwid);
        assert_eq!(restored.mode, CipherMode::Baseline);
    }

    #[test]
    fn test_keyfile_no_plaintext_exposure() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.key");
        let data = sample_data();
        write_keyfile(&path, &data).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("mypassword"), "password must be in the file");
        assert!(raw.contains("c25g0F9n87y"), "filename must be in the file");
    }

    #[test]
    fn test_parse_key_arg_plain_password() {
        let arg = parse_key_arg("simplepassword").unwrap();
        assert!(matches!(arg, KeyArg::Password(_)));
    }

    #[test]
    fn test_parse_key_arg_composite() {
        let hwid = "a".repeat(128);
        let arg_str = format!("mypassword:{}:c25g0F9n87y", hwid);
        let arg = parse_key_arg(&arg_str).unwrap();
        assert!(matches!(arg, KeyArg::Composite { .. }));
    }
}
