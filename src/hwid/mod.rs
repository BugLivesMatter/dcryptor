use sha2::{Digest, Sha512};
use zeroize::Zeroize;

#[derive(Debug, Clone)]
pub struct HwidFingerprint([u8; 64]);

impl Zeroize for HwidFingerprint {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for HwidFingerprint {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl HwidFingerprint {
    pub fn collect() -> Result<Self, HwidError> {
        let mut hasher = Sha512::new();
        hasher.update(b"DCRYPT_HWID_v1\x00");

        // SMBIOS UUID
        let smbios = read_smbios_uuid().unwrap_or_else(|_| b"SMBIOS_UNAVAILABLE".to_vec());
        hasher.update(&smbios);
        hasher.update(b"\x00");

        // MachineGuid
        let guid = read_machine_guid()?;
        hasher.update(guid.as_bytes());

        let result: [u8; 64] = hasher.finalize().into();
        Ok(HwidFingerprint(result))
    }

    pub fn zeroed() -> Self {
        HwidFingerprint([0u8; 64])
    }

    pub fn from_hex(s: &str) -> Result<Self, HwidError> {
        let bytes = hex::decode(s).map_err(|_| HwidError::InvalidHex)?;
        if bytes.len() != 64 {
            return Err(HwidError::InvalidHex);
        }
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&bytes);
        Ok(HwidFingerprint(arr))
    }

    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn short_hex(&self) -> String {
        hex::encode(&self.0[..8])
    }
}

#[derive(Debug)]
pub enum HwidError {
    RegistryError(String),
    InvalidHex,
}

impl std::fmt::Display for HwidError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HwidError::RegistryError(s) => write!(f, "Registry error: {}", s),
            HwidError::InvalidHex => write!(f, "Invalid HWID hex string"),
        }
    }
}

#[cfg(windows)]
fn read_machine_guid() -> Result<String, HwidError> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_SZ, REG_VALUE_TYPE,
    };

    let subkey: Vec<u16> = "SOFTWARE\\Microsoft\\Cryptography\0"
        .encode_utf16()
        .collect();
    let value_name: Vec<u16> = "MachineGuid\0".encode_utf16().collect();

    unsafe {
        let mut hkey = HKEY::default();
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
        .ok()
        .map_err(|e| HwidError::RegistryError(e.to_string()))?;

        let mut data_type = REG_VALUE_TYPE::default();
        let mut data_size = 0u32;
        RegQueryValueExW(
            hkey,
            PCWSTR(value_name.as_ptr()),
            None,
            Some(&mut data_type),
            None,
            Some(&mut data_size),
        )
        .ok()
        .map_err(|e| {
            let _ = RegCloseKey(hkey);
            HwidError::RegistryError(e.to_string())
        })?;

        let mut buf: Vec<u8> = vec![0u8; data_size as usize];
        RegQueryValueExW(
            hkey,
            PCWSTR(value_name.as_ptr()),
            None,
            Some(&mut data_type),
            Some(buf.as_mut_ptr()),
            Some(&mut data_size),
        )
        .ok()
        .map_err(|e| {
            let _ = RegCloseKey(hkey);
            HwidError::RegistryError(e.to_string())
        })?;

        let _ = RegCloseKey(hkey);

        if data_type != REG_SZ {
            return Err(HwidError::RegistryError("Expected REG_SZ".to_string()));
        }

        // buf is UTF-16 LE
        let u16_len = data_size as usize / 2;
        let u16_slice: &[u16] = std::slice::from_raw_parts(buf.as_ptr() as *const u16, u16_len);
        let s = String::from_utf16_lossy(u16_slice);
        Ok(s.trim_end_matches('\0').to_string())
    }
}

#[cfg(not(windows))]
fn read_machine_guid() -> Result<String, HwidError> {
    Ok("NON_WINDOWS_MACHINE_GUID".to_string())
}

#[cfg(windows)]
fn read_smbios_uuid() -> Result<Vec<u8>, HwidError> {
    use windows::Win32::System::SystemInformation::{
        GetSystemFirmwareTable, FIRMWARE_TABLE_PROVIDER,
    };

    // Provider signature "RSMB" and table ID 0
    let provider_sig = FIRMWARE_TABLE_PROVIDER(u32::from_be_bytes(*b"RSMB"));
    let table_id = 0u32;

    unsafe {
        let size = GetSystemFirmwareTable(provider_sig, table_id, None);
        if size == 0 {
            return Err(HwidError::RegistryError("SMBIOS not available".to_string()));
        }

        let mut buf: Vec<u8> = vec![0u8; size as usize];
        let written = GetSystemFirmwareTable(provider_sig, table_id, Some(buf.as_mut_slice()));
        if written == 0 {
            return Err(HwidError::RegistryError(
                "Failed to read SMBIOS".to_string(),
            ));
        }

        // Raw SMBIOS table starts with a 8-byte header, then SMBIOS structures.
        // Type 1 (System Information) has UUID at offset 8 (16 bytes).
        // We need to find Type 1 structure in the raw SMBIOS data.
        find_smbios_type1_uuid(&buf)
    }
}

fn find_smbios_type1_uuid(raw: &[u8]) -> Result<Vec<u8>, HwidError> {
    // Raw SMBIOS buffer starts with: Used20CallingMethod(1), SMBIOSMajorVersion(1),
    // SMBIOSMinorVersion(1), DmiRevision(1), Length(4), then the actual SMBIOS table data.
    if raw.len() < 8 {
        return Err(HwidError::RegistryError("SMBIOS too short".to_string()));
    }

    let table_data = &raw[8..];
    let mut offset = 0;

    while offset + 4 <= table_data.len() {
        let struct_type = table_data[offset];
        let struct_len = table_data[offset + 1] as usize;

        if struct_type == 1 && struct_len >= 25 {
            // UUID is at offset 8 within the structure, 16 bytes
            let uuid_start = offset + 8;
            if uuid_start + 16 <= table_data.len() {
                return Ok(table_data[uuid_start..uuid_start + 16].to_vec());
            }
        }

        if struct_type == 127 {
            break; // End-of-table
        }

        // Skip to end of string table following the formatted area
        let mut end = offset + struct_len;
        if end >= table_data.len() {
            break;
        }
        // Skip string table: look for double null
        while end + 1 < table_data.len() {
            if table_data[end] == 0 && table_data[end + 1] == 0 {
                end += 2;
                break;
            }
            end += 1;
        }
        offset = end;
    }

    Err(HwidError::RegistryError(
        "SMBIOS Type 1 not found".to_string(),
    ))
}

#[cfg(not(windows))]
fn read_smbios_uuid() -> Result<Vec<u8>, HwidError> {
    Err(HwidError::RegistryError("Not on Windows".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hwid_collect_not_empty() {
        let hwid = HwidFingerprint::collect().expect("HWID collection failed");
        assert_ne!(hwid.as_bytes(), &[0u8; 64]);
    }

    #[test]
    fn test_hwid_deterministic() {
        let a = HwidFingerprint::collect().unwrap();
        let b = HwidFingerprint::collect().unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn test_hwid_hex_roundtrip() {
        let hwid = HwidFingerprint::collect().unwrap();
        let hex = hwid.to_hex();
        assert_eq!(hex.len(), 128);
        let restored = HwidFingerprint::from_hex(&hex).unwrap();
        assert_eq!(hwid.as_bytes(), restored.as_bytes());
    }

    #[test]
    fn test_hwid_zeroed_differs_from_real() {
        let real = HwidFingerprint::collect().unwrap();
        let zeroed = HwidFingerprint::zeroed();
        assert_ne!(real.as_bytes(), zeroed.as_bytes());
    }
}
