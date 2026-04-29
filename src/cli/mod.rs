use clap::Parser;

#[derive(Parser)]
#[command(name = "dencrypt", about = "DCrypt — secure document encryption")]
pub struct EncryptCli {
    /// File to encrypt
    pub filename: String,

    /// Password for encryption
    pub password: String,

    /// Use paranoid mode (XChaCha20 + AES-256-GCM-SIV, Argon2id 1 GiB)
    #[arg(long)]
    pub paranoid: bool,

    /// Do not bind to hardware (file will decrypt on any machine)
    #[arg(long)]
    pub nohwid: bool,

    /// Output directory (default: same as input file)
    #[arg(long)]
    pub out: Option<String>,

    /// Suppress progress output
    #[arg(long)]
    pub no_progress: bool,
}

#[derive(Parser)]
#[command(name = "ddecrypt", about = "DCrypt — secure document decryption")]
pub struct DecryptCli {
    /// Encrypted file to decrypt
    pub filename: String,

    /// Password, path to .key file, or "password:hwid_hex:filename"
    pub key_or_keyfile: String,

    /// Output file path (default: restore original name alongside input)
    #[arg(long)]
    pub out: Option<String>,

    /// Skip authentication check and write corrupted output (for demonstration)
    #[arg(long)]
    pub force: bool,

    /// Suppress progress output
    #[arg(long)]
    pub no_progress: bool,
}
