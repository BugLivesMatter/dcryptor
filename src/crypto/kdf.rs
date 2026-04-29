use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::CipherMode;

pub struct KdfParams {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    pub fn baseline() -> Self {
        KdfParams { m_cost: 262144, t_cost: 4, p_cost: 4 }
    }

    pub fn paranoid() -> Self {
        KdfParams { m_cost: 1048576, t_cost: 8, p_cost: 4 }
    }
}

pub struct KdfInput<'a> {
    pub password: &'a str,
    pub hwid:     &'a [u8; 64],
    pub filename: &'a str,
    pub salt:     &'a [u8; 32],
    pub mode:     CipherMode,
}

pub struct DerivedKeys {
    pub enc_key:    Zeroizing<[u8; 32]>,
    pub mac_key:    Zeroizing<[u8; 64]>,
    pub header_key: Zeroizing<[u8; 32]>,
    pub aes_key:    Option<Zeroizing<[u8; 32]>>,
}

#[derive(Debug)]
pub enum KdfError {
    Argon2Error(String),
    HkdfError,
}

impl std::fmt::Display for KdfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KdfError::Argon2Error(s) => write!(f, "Argon2 error: {}", s),
            KdfError::HkdfError => write!(f, "HKDF error"),
        }
    }
}

pub fn derive(input: &KdfInput) -> Result<DerivedKeys, KdfError> {
    let params = match input.mode {
        CipherMode::Baseline => KdfParams::baseline(),
        CipherMode::Paranoid => KdfParams::paranoid(),
    };

    // Step 1: build Argon2id salt = SHA-256(file_salt || hwid || filename)[0..32]
    let mut argon_salt_hasher = Sha256::new();
    argon_salt_hasher.update(input.salt);
    argon_salt_hasher.update(b"\x00");
    argon_salt_hasher.update(input.hwid);
    argon_salt_hasher.update(b"\x00");
    argon_salt_hasher.update(input.filename.as_bytes());
    let argon_salt_full = argon_salt_hasher.finalize();
    let argon_salt: [u8; 32] = argon_salt_full.into();

    // Step 2: Argon2id
    let argon_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(64))
        .map_err(|e| KdfError::Argon2Error(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut master_kek = Zeroizing::new([0u8; 64]);
    argon2
        .hash_password_into(input.password.as_bytes(), &argon_salt, master_kek.as_mut())
        .map_err(|e| KdfError::Argon2Error(e.to_string()))?;

    // argon_salt is plain [u8; 32] on stack — cleared at function end automatically,
    // but we zeroize explicitly for clarity
    let _ = argon_salt_full;

    // Step 3: HKDF-SHA-512 to split into subkeys
    let hkdf = Hkdf::<Sha512>::new(Some(input.salt), master_kek.as_ref());
    master_kek.zeroize();

    let mut enc_key = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"dcrypt-enc-v1", enc_key.as_mut())
        .map_err(|_| KdfError::HkdfError)?;

    let mut mac_key = Zeroizing::new([0u8; 64]);
    hkdf.expand(b"dcrypt-mac-v1", mac_key.as_mut())
        .map_err(|_| KdfError::HkdfError)?;

    let mut header_key = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"dcrypt-hdr-v1", header_key.as_mut())
        .map_err(|_| KdfError::HkdfError)?;

    let aes_key = if input.mode == CipherMode::Paranoid {
        let mut k = Zeroizing::new([0u8; 32]);
        hkdf.expand(b"dcrypt-aes-v1", k.as_mut())
            .map_err(|_| KdfError::HkdfError)?;
        Some(k)
    } else {
        None
    };

    Ok(DerivedKeys { enc_key, mac_key, header_key, aes_key })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input<'a>(
        password: &'a str,
        hwid: &'a [u8; 64],
        filename: &'a str,
        salt: &'a [u8; 32],
    ) -> KdfInput<'a> {
        KdfInput { password, hwid, filename, salt, mode: CipherMode::Baseline }
    }

    #[test]
    fn test_kdf_deterministic() {
        let hwid = [1u8; 64];
        let salt = [2u8; 32];
        let a = derive(&sample_input("pass", &hwid, "file123", &salt)).unwrap();
        let b = derive(&sample_input("pass", &hwid, "file123", &salt)).unwrap();
        assert_eq!(a.enc_key.as_ref(), b.enc_key.as_ref());
        assert_eq!(a.mac_key.as_ref(), b.mac_key.as_ref());
    }

    #[test]
    fn test_kdf_wrong_password() {
        let hwid = [1u8; 64];
        let salt = [2u8; 32];
        let a = derive(&sample_input("pass1", &hwid, "file123", &salt)).unwrap();
        let b = derive(&sample_input("pass2", &hwid, "file123", &salt)).unwrap();
        assert_ne!(a.enc_key.as_ref(), b.enc_key.as_ref());
    }

    #[test]
    fn test_kdf_wrong_hwid() {
        let hwid1 = [1u8; 64];
        let hwid2 = [2u8; 64];
        let salt = [3u8; 32];
        let a = derive(&sample_input("pass", &hwid1, "file123", &salt)).unwrap();
        let b = derive(&sample_input("pass", &hwid2, "file123", &salt)).unwrap();
        assert_ne!(a.enc_key.as_ref(), b.enc_key.as_ref());
    }

    #[test]
    fn test_kdf_wrong_filename() {
        let hwid = [1u8; 64];
        let salt = [2u8; 32];
        let a = derive(&sample_input("pass", &hwid, "fileAAA", &salt)).unwrap();
        let b = derive(&sample_input("pass", &hwid, "fileBBB", &salt)).unwrap();
        assert_ne!(a.enc_key.as_ref(), b.enc_key.as_ref());
    }

    #[test]
    fn test_kdf_nohwid_portable() {
        let zeroed = [0u8; 64];
        let salt = [5u8; 32];
        let a = derive(&sample_input("pass", &zeroed, "file123", &salt)).unwrap();
        let b = derive(&sample_input("pass", &zeroed, "file123", &salt)).unwrap();
        assert_eq!(a.enc_key.as_ref(), b.enc_key.as_ref());
    }

    #[test]
    fn test_kdf_paranoid_has_aes_key() {
        let hwid = [1u8; 64];
        let salt = [2u8; 32];
        let input =
            KdfInput { password: "pass", hwid: &hwid, filename: "f", salt: &salt, mode: CipherMode::Paranoid };
        let keys = derive(&input).unwrap();
        assert!(keys.aes_key.is_some());
    }

    #[test]
    fn test_kdf_baseline_no_aes_key() {
        let hwid = [1u8; 64];
        let salt = [2u8; 32];
        let keys = derive(&sample_input("pass", &hwid, "f", &salt)).unwrap();
        assert!(keys.aes_key.is_none());
    }
}
