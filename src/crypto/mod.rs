pub mod cipher;
pub mod header;
pub mod kdf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CipherMode {
    Baseline = 0,
    Paranoid = 1,
}

impl std::fmt::Display for CipherMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CipherMode::Baseline => write!(f, "baseline"),
            CipherMode::Paranoid => write!(f, "paranoid"),
        }
    }
}
