//! `fcrypt`: encrypt, decrypt, hash, sign and verify files.

use clap::{Args, Parser, Subcommand, ValueEnum};
use ferrocrypt_core::{
    Argon2Params, HashAlgorithm, Password, SecretKey, Signature, SigningKey, VerifyingKey,
};
use ferrocrypt_file::{
    Credential, EncryptOptions, KeySource, Overwrite, decrypt_file, encrypt_file, inspect_file,
    is_exposed, is_same_file, read_text_file, remove_temporary_files_and_exit, write_public_file,
    write_secret_file,
};
use std::{
    error::Error,
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Authenticated file encryption, hashing and signing.
///
/// Secrets are never accepted as command-line arguments. Existing files are
/// never replaced without --force. This software has not been independently
/// audited.
#[derive(Parser)]
#[command(name = "fcrypt", version, arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Encrypt a file with a password (default) or a key file
    Encrypt {
        /// File to encrypt
        input: PathBuf,
        /// Where to write the encrypted file
        #[arg(short, long)]
        out: PathBuf,
        #[command(flatten)]
        credential: CredentialArgs,
        /// Cost of guessing the password: low, standard or strong
        #[arg(long, value_enum, default_value_t = KdfCost::Standard, conflicts_with = "key_file")]
        kdf: KdfCost,
        /// Label stored UNENCRYPTED but tamper-evident in the file header
        #[arg(
            long,
            value_name = "TEXT",
            default_value = "",
            hide_default_value = true
        )]
        metadata: String,
        /// Replace the output file if it exists
        #[arg(short, long)]
        force: bool,
    },
    /// Decrypt a file; the output only appears if all of it is authentic
    Decrypt {
        /// File to decrypt
        input: PathBuf,
        /// Where to write the decrypted file
        #[arg(short, long)]
        out: PathBuf,
        #[command(flatten)]
        credential: CredentialArgs,
        /// Replace the output file if it exists
        #[arg(short, long)]
        force: bool,
    },
    /// Print the hash of one or more files
    Hash {
        /// Hash function
        algorithm: Algorithm,
        /// Files to hash
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Generate a key or key pair
    #[command(subcommand)]
    Keygen(Keygen),
    /// Create a detached Ed25519 signature
    Sign {
        /// File to sign
        input: PathBuf,
        /// Ed25519 private key file
        #[arg(short, long)]
        key_file: PathBuf,
        /// Where to write the signature
        #[arg(short, long)]
        out: PathBuf,
        /// Replace the output file if it exists
        #[arg(short, long)]
        force: bool,
    },
    /// Verify a detached Ed25519 signature
    Verify {
        /// File that was signed
        input: PathBuf,
        /// Signature file
        #[arg(short, long)]
        signature: PathBuf,
        /// Ed25519 public key file, obtained from a trusted source
        #[arg(short, long)]
        public_key: PathBuf,
    },
    /// Show the visible header of an encrypted file, without verifying it
    Inspect {
        /// Encrypted file
        input: PathBuf,
    },
}

#[derive(Subcommand)]
enum Keygen {
    /// Generate a symmetric key for encrypt/decrypt
    Symmetric {
        /// Where to write the key
        #[arg(short, long)]
        out: PathBuf,
        /// Replace the output file if it exists
        #[arg(short, long)]
        force: bool,
    },
    /// Generate an Ed25519 key pair for sign/verify
    Ed25519 {
        /// Where to write the private key
        #[arg(long)]
        private: PathBuf,
        /// Where to write the public key
        #[arg(long)]
        public: PathBuf,
        /// Replace the output files if they exist
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Args)]
struct CredentialArgs {
    /// Use a symmetric key file instead of a password
    #[arg(short, long, value_name = "PATH")]
    key_file: Option<PathBuf>,
    /// Read the password from the first line of standard input
    #[arg(long, conflicts_with = "key_file")]
    password_stdin: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum KdfCost {
    /// 64 MiB, 2 passes
    Low,
    /// 256 MiB, 3 passes
    Standard,
    /// 1 GiB, 4 passes
    Strong,
}

#[derive(Clone, Copy, ValueEnum)]
enum Algorithm {
    /// SHA-256
    Sha256,
    /// BLAKE3
    Blake3,
}

enum Secret {
    Key(SecretKey),
    Password(Password),
}

impl Secret {
    fn as_credential(&self) -> Credential<'_> {
        match self {
            Self::Key(k) => Credential::Key(k),
            Self::Password(p) => Credential::Password(p),
        }
    }
}

impl CredentialArgs {
    fn load(&self, confirm: bool) -> Result<Secret> {
        if let Some(path) = &self.key_file {
            let text = read_secret(path)?;
            let key = SecretKey::from_key_file(&text).map_err(|e| at(path, e))?;
            return Ok(Secret::Key(key));
        }
        if self.password_stdin {
            return Ok(Secret::Password(password_from_stdin()?));
        }
        let password = Password::new(rpassword::prompt_password("Password: ")?)?;
        if confirm {
            let again = Password::new(rpassword::prompt_password("Repeat password: ")?)?;
            if !password.matches(&again) {
                return Err("passwords do not match".into());
            }
        }
        Ok(Secret::Password(password))
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    clean_up_when_interrupted();
    match run(cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fcrypt: error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Exit code after an interruption: what shells report for Ctrl-C.
const INTERRUPTED: i32 = 130;

/// On Ctrl-C, and on Unix also SIGTERM and SIGHUP, removes partial output
/// before exiting. The handler runs on its own thread, not in signal context.
fn clean_up_when_interrupted() {
    match ctrlc::try_set_handler(|| remove_temporary_files_and_exit(INTERRUPTED)) {
        // `MultipleHandlers`: a signal is being ignored, as under `nohup`.
        // Taking it over would let it stop us, so leave all of them alone.
        Ok(()) | Err(ctrlc::Error::MultipleHandlers) => {}
        Err(e) => {
            eprintln!("fcrypt: warning: partial output will not be removed if interrupted: {e}")
        }
    }
}

fn run(command: Command) -> Result<()> {
    match command {
        Command::Encrypt {
            input,
            out,
            credential,
            kdf,
            metadata,
            force,
        } => {
            check_outputs(&[&out], force)?;
            protect_key(credential.key_file.as_deref(), &out)?;
            open(&input)?;
            let secret = credential.load(true)?;
            let options = EncryptOptions {
                kdf: match kdf {
                    KdfCost::Low => Argon2Params::LOW,
                    KdfCost::Standard => Argon2Params::STANDARD,
                    KdfCost::Strong => Argon2Params::STRONG,
                },
                metadata: metadata.into_bytes(),
            };
            encrypt_file(
                &input,
                &out,
                secret.as_credential(),
                &options,
                overwrite(force),
            )?;
        }
        Command::Decrypt {
            input,
            out,
            credential,
            force,
        } => {
            check_outputs(&[&out], force)?;
            protect_key(credential.key_file.as_deref(), &out)?;
            // Report a wrong kind of file or credential before prompting.
            let source = inspect_file(&input).map_err(|e| at(&input, e))?;
            if source.header.key_source() == KeySource::Key && credential.key_file.is_none() {
                return Err(ferrocrypt_file::Error::KeyRequired.into());
            }
            let secret = credential.load(false)?;
            decrypt_file(&input, &out, secret.as_credential(), overwrite(force))?;
        }
        Command::Hash { algorithm, files } => {
            let algorithm = match algorithm {
                Algorithm::Sha256 => HashAlgorithm::Sha256,
                Algorithm::Blake3 => HashAlgorithm::Blake3,
            };
            let mut stdout = io::stdout().lock();
            for path in files {
                let digest =
                    open(&path).and_then(|f| algorithm.hash_reader(f).map_err(|e| at(&path, e)))?;
                writeln!(stdout, "{digest}  {}", path.display())?;
            }
        }
        Command::Keygen(Keygen::Symmetric { out, force }) => {
            let key = SecretKey::generate()?;
            write_secret_file(&out, &key.to_key_file(), overwrite(force))?;
        }
        Command::Keygen(Keygen::Ed25519 {
            private,
            public,
            force,
        }) => {
            // Check both first, to avoid leaving half a key pair behind.
            check_outputs(&[&private, &public], force)?;
            if std::path::absolute(&private)? == std::path::absolute(&public)? {
                return Err("private and public key need different files".into());
            }
            let key = SigningKey::generate()?;
            write_secret_file(&private, &key.to_key_file(), overwrite(force))?;
            // Only now can paths differing in case, or through links, be compared.
            if is_same_file(&private, &public) {
                return Err("private and public key need different files; \
                            only the private key was written"
                    .into());
            }
            write_public_file(
                &public,
                &key.verifying_key().to_key_file(),
                overwrite(force),
            )?;
        }
        Command::Sign {
            input,
            key_file,
            out,
            force,
        } => {
            check_outputs(&[&out], force)?;
            protect_key(Some(&key_file), &out)?;
            let key = SigningKey::from_key_file(&read_secret(&key_file)?)
                .map_err(|e| at(&key_file, e))?;
            let signature = key.sign(open(&input)?)?;
            write_public_file(&out, &signature.to_signature_file(), overwrite(force))?;
        }
        Command::Verify {
            input,
            signature,
            public_key,
        } => {
            let key = VerifyingKey::from_key_file(&read_text(&public_key)?)
                .map_err(|e| at(&public_key, e))?;
            let signature = Signature::from_signature_file(&read_text(&signature)?)
                .map_err(|e| at(&signature, e))?;
            key.verify(open(&input)?, &signature)?;
            println!("signature OK");
        }
        Command::Inspect { input } => inspect(&input)?,
    }
    Ok(())
}

fn inspect(input: &Path) -> Result<()> {
    let info = inspect_file(input).map_err(|e| at(input, e))?;
    let mut out = io::stdout().lock();
    writeln!(out, "format:      FCR1, version 1")?;
    writeln!(out, "cipher:      XChaCha20-Poly1305 STREAM, 1 MiB chunks")?;
    match info.header.key_source() {
        KeySource::Key => writeln!(out, "key:         key file")?,
        KeySource::Password(p) => writeln!(
            out,
            "key:         password, Argon2id (memory {} MiB, iterations {}, lanes {})",
            p.memory_kib() / 1024,
            p.iterations(),
            p.parallelism()
        )?,
    }
    writeln!(out, "chunks:      {}", info.chunks)?;
    writeln!(out, "plaintext:   {} bytes", info.plaintext_len)?;
    if !info.header.metadata().is_empty() {
        // Escaped: this is untrusted text headed for a terminal.
        let text = String::from_utf8_lossy(info.header.metadata());
        writeln!(out, "metadata:    \"{}\"", text.escape_debug())?;
    }
    writeln!(
        out,
        "\nNothing above is verified; only successful decryption proves it authentic."
    )?;
    Ok(())
}

/// Fails before prompting or deriving keys if an output is in the way. The
/// library checks again, atomically, when it publishes the file.
fn check_outputs(outputs: &[&Path], force: bool) -> Result<()> {
    for out in outputs {
        if !force && out.symlink_metadata().is_ok() {
            return Err(format!(
                "output already exists: {} (use --force to replace it)",
                out.display()
            )
            .into());
        }
        if let Some(dir) = out.parent()
            && !dir.as_os_str().is_empty()
            && !dir.is_dir()
        {
            return Err(at(dir, "output directory does not exist"));
        }
    }
    Ok(())
}

/// Refuses to replace the key in use, even with --force: the result could
/// never be decrypted, or the signing key would be gone.
fn protect_key(key: Option<&Path>, out: &Path) -> Result<()> {
    match key {
        Some(key) if is_same_file(key, out) => {
            Err(at(out, "refusing to replace the key file being used"))
        }
        _ => Ok(()),
    }
}

fn overwrite(force: bool) -> Overwrite {
    if force {
        Overwrite::Replace
    } else {
        Overwrite::Never
    }
}

/// Adds the path to an error message.
fn at(path: &Path, e: impl std::fmt::Display) -> Box<dyn Error> {
    format!("{}: {e}", path.display()).into()
}

fn open(path: &Path) -> Result<File> {
    if path.is_dir() {
        return Err(at(path, "is a directory"));
    }
    File::open(path).map_err(|e| at(path, e))
}

fn read_text(path: &Path) -> Result<Zeroizing<String>> {
    read_text_file(path).map_err(|e| at(path, e))
}

fn read_secret(path: &Path) -> Result<Zeroizing<String>> {
    let text = read_text(path)?;
    if is_exposed(path)? {
        eprintln!(
            "fcrypt: warning: {} is accessible to other users; consider chmod 600",
            path.display()
        );
    }
    Ok(text)
}

/// Reads one line, without its line ending.
fn password_from_stdin() -> Result<Password> {
    let mut line = Zeroizing::new(Vec::with_capacity(Password::MAX_LEN + 2));
    for byte in io::stdin().lock().bytes() {
        match byte? {
            b'\n' => break,
            b if line.len() < Password::MAX_LEN + 2 => line.push(b),
            _ => return Err("password is too long".into()),
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Password::new(line.as_slice())?)
}
