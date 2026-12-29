//! FCR1 header encoding, parsing and key schedule. See `docs/file-format.md`.

use crate::{Credential, Error, Result};
use aead_stream::StreamBE32;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use ferrocrypt_core::{Argon2Params, SecretKey, hkdf_sha256, random_bytes};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::io::{self, Read};

const MAGIC: &[u8; 4] = b"FCR1";
const VERSION: u8 = 1;
const SUITE: u8 = 1;
const KDF_NONE: u8 = 0;
const KDF_ARGON2ID: u8 = 1;

/// Plaintext bytes per chunk, fixed by suite 1.
pub const CHUNK_LEN: usize = 1024 * 1024;
/// Maximum length of the visible, authenticated metadata.
pub const MAX_METADATA_LEN: usize = 4096;

pub(crate) const TAG_LEN: usize = 16;
pub(crate) const SEALED_CHUNK_LEN: usize = CHUNK_LEN + TAG_LEN;
const SALT_LEN: usize = 32;
const PREFIX_LEN: usize = 19;
const FIXED_LEN: usize = 73;
const MAC_LEN: usize = 32;

const PAYLOAD_LABEL: &[u8] = b"ferrocrypt/FCR1/v1/suite-1/payload-key";
const HEADER_LABEL: &[u8] = b"ferrocrypt/FCR1/v1/suite-1/header-key";

pub(crate) type Cipher = XChaCha20Poly1305;
pub(crate) type Stream = StreamBE32<Cipher>;

/// How the file's master key is obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    /// A random key supplied by the user.
    Key,
    /// A password, stretched with Argon2id.
    Password(Argon2Params),
}

/// A structurally valid FCR1 header.
///
/// Parsing proves nothing about authenticity: until decryption succeeds, all
/// fields, including the metadata, may have been chosen by an attacker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub(crate) key_source: KeySource,
    pub(crate) salt: [u8; SALT_LEN],
    pub(crate) nonce_prefix: [u8; PREFIX_LEN],
    pub(crate) metadata: Vec<u8>,
}

/// Publicly visible facts about an encrypted file, none of them verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileInfo {
    /// The parsed header.
    pub header: Header,
    /// Number of chunks implied by the file length.
    pub chunks: u64,
    /// Plaintext length implied by the file length.
    pub plaintext_len: u64,
}

/// Per-file state derived from the header and credential.
pub(crate) struct FileKeys {
    pub stream: Stream,
    /// Associated data of every chunk: SHA-256 of the full header with its MAC.
    pub aad: [u8; 32],
    pub mac: [u8; MAC_LEN],
}

impl Header {
    pub(crate) fn generate(key_source: KeySource, metadata: &[u8]) -> Result<Self> {
        if metadata.len() > MAX_METADATA_LEN {
            return Err(Error::MetadataTooLong);
        }
        Ok(Self {
            key_source,
            salt: random_bytes()?,
            nonce_prefix: random_bytes()?,
            metadata: metadata.to_vec(),
        })
    }

    /// Where the key comes from.
    pub fn key_source(&self) -> KeySource {
        self.key_source
    }

    /// The visible metadata. **Unverified** unless decryption succeeded.
    pub fn metadata(&self) -> &[u8] {
        &self.metadata
    }

    /// Encoded length including the header MAC.
    pub(crate) fn encoded_len(&self) -> usize {
        FIXED_LEN + self.metadata.len() + MAC_LEN
    }

    /// Encodes everything the header MAC covers.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let (kdf, m, t, p) = match self.key_source {
            KeySource::Key => (KDF_NONE, 0, 0, 0),
            KeySource::Password(a) => (
                KDF_ARGON2ID,
                a.memory_kib(),
                a.iterations(),
                a.parallelism(),
            ),
        };
        // Bounded by MAX_METADATA_LEN, which every constructor enforces.
        let metadata_len = self.metadata.len() as u16;

        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&[VERSION, SUITE, kdf, 0]);
        out.extend_from_slice(&m.to_be_bytes());
        out.extend_from_slice(&t.to_be_bytes());
        out.extend_from_slice(&p.to_be_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.nonce_prefix);
        out.extend_from_slice(&metadata_len.to_be_bytes());
        debug_assert_eq!(out.len(), FIXED_LEN);
        out.extend_from_slice(&self.metadata);
        out
    }

    /// Reads and validates a header, returning it with its (unchecked) MAC.
    pub(crate) fn read(reader: &mut impl Read) -> Result<(Self, [u8; MAC_LEN])> {
        let magic: [u8; 4] = read_array(reader).map_err(|e| match e {
            Error::MalformedHeader(_) => Error::NotFcr1,
            e => e,
        })?;
        if &magic != MAGIC {
            return Err(Error::NotFcr1);
        }
        let [version, suite, kdf, reserved] = read_array(reader)?;
        if version != VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        if suite != SUITE {
            return Err(Error::UnsupportedSuite(suite));
        }
        if reserved != 0 {
            return Err(Error::MalformedHeader("reserved byte is not zero"));
        }
        let mut cost = || read_array(reader).map(u32::from_be_bytes);
        let (m, t, p) = (cost()?, cost()?, cost()?);
        let key_source = match kdf {
            KDF_NONE if (m, t, p) == (0, 0, 0) => KeySource::Key,
            KDF_NONE => return Err(Error::MalformedHeader("unexpected KDF parameters")),
            KDF_ARGON2ID => KeySource::Password(Argon2Params::new(m, t, p)?),
            other => return Err(Error::UnsupportedKdf(other)),
        };
        let salt = read_array(reader)?;
        let nonce_prefix = read_array(reader)?;
        let metadata_len = usize::from(u16::from_be_bytes(read_array(reader)?));
        if metadata_len > MAX_METADATA_LEN {
            return Err(Error::MalformedHeader("metadata is too long"));
        }
        let mut metadata = vec![0u8; metadata_len];
        read_header_bytes(reader, &mut metadata)?;
        let mac = read_array(reader)?;
        let header = Self {
            key_source,
            salt,
            nonce_prefix,
            metadata,
        };
        Ok((header, mac))
    }

    /// Runs the key schedule. For decryption, pass the MAC that was read: it
    /// is checked before anything else derived from the header is used.
    pub(crate) fn derive_keys(
        &self,
        credential: Credential<'_>,
        expected_mac: Option<&[u8; MAC_LEN]>,
    ) -> Result<FileKeys> {
        let stretched;
        let master: &SecretKey = match (self.key_source, credential) {
            (KeySource::Key, Credential::Key(key)) => key,
            (KeySource::Password(params), Credential::Password(password)) => {
                stretched = params.derive(password, &self.salt)?;
                &stretched
            }
            (KeySource::Key, Credential::Password(_)) => return Err(Error::KeyRequired),
            (KeySource::Password(_), Credential::Key(_)) => return Err(Error::PasswordRequired),
        };
        let encoded = self.encode();
        let subkey = |label| hkdf_sha256::<32>(master.expose_secret(), &self.salt, label);

        let header_key = subkey(HEADER_LABEL)?;
        let mut mac = Hmac::<Sha256>::new_from_slice(header_key.as_slice())
            .map_err(|_| Error::MalformedHeader("MAC key"))?;
        mac.update(&encoded);
        if let Some(expected) = expected_mac {
            mac.clone()
                .verify_slice(expected)
                .map_err(|_| Error::WrongCredential)?;
        }
        let mac: [u8; MAC_LEN] = mac.finalize().into_bytes().into();

        let payload_key = subkey(PAYLOAD_LABEL)?;
        let cipher = Cipher::new_from_slice(payload_key.as_slice())
            .map_err(|_| Error::MalformedHeader("payload key"))?;
        let aad = Sha256::new()
            .chain_update(&encoded)
            .chain_update(mac)
            .finalize()
            .into();
        Ok(FileKeys {
            stream: aead_stream::NewStream::from_aead(cipher, &self.nonce_prefix.into()),
            aad,
            mac,
        })
    }
}

fn read_header_bytes(reader: &mut impl Read, out: &mut [u8]) -> Result<()> {
    reader.read_exact(out).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Error::MalformedHeader("file ends inside the header")
        } else {
            Error::Io(e)
        }
    })
}

fn read_array<const N: usize>(reader: &mut impl Read) -> Result<[u8; N]> {
    let mut out = [0u8; N];
    read_header_bytes(reader, &mut out)?;
    Ok(out)
}

/// Replaces `buf` with up to `len` bytes. Fewer means end of input. Never
/// reallocates if `buf` already has capacity `len`.
pub(crate) fn read_chunk(reader: &mut impl Read, buf: &mut Vec<u8>, len: usize) -> io::Result<()> {
    buf.resize(len, 0);
    let mut filled = 0;
    while filled < len {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    buf.truncate(filled);
    Ok(())
}
