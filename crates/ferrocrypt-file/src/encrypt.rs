use crate::{
    Credential, Error, Overwrite, Result,
    format::{CHUNK_LEN, Header, KeySource, SEALED_CHUNK_LEN, read_chunk},
    output::{Access, publish, refuse_same_file},
};
use aead_stream::EncryptorBE32;
use ferrocrypt_core::Argon2Params;
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

/// Settings for encryption. The defaults are appropriate for most uses.
#[derive(Debug, Clone, Default)]
pub struct EncryptOptions {
    /// Password-stretching cost. Ignored when encrypting with a key.
    pub kdf: Argon2Params,
    /// Metadata stored in the clear but authenticated. Visible to anyone.
    pub metadata: Vec<u8>,
}

/// Encrypts `input` to `output`, atomically. Returns the plaintext length.
pub fn encrypt_file(
    input: &Path,
    output: &Path,
    credential: Credential<'_>,
    options: &EncryptOptions,
    overwrite: Overwrite,
) -> Result<u64> {
    refuse_same_file(input, output)?;
    let reader = File::open(input)?;
    publish(output, overwrite, Access::Public, |out| {
        encrypt_stream(reader, out, credential, options)
    })
}

/// Encrypts everything `reader` yields. Returns the plaintext length.
pub fn encrypt_stream(
    reader: impl Read,
    writer: impl Write,
    credential: Credential<'_>,
    options: &EncryptOptions,
) -> Result<u64> {
    let key_source = match credential {
        Credential::Key(_) => KeySource::Key,
        Credential::Password(_) => KeySource::Password(options.kdf),
    };
    let header = Header::generate(key_source, &options.metadata)?;
    encrypt_with_header(reader, writer, credential, &header)
}

/// Callers must pass a header with a fresh salt and nonce prefix.
fn encrypt_with_header(
    mut reader: impl Read,
    mut writer: impl Write,
    credential: Credential<'_>,
    header: &Header,
) -> Result<u64> {
    let keys = header.derive_keys(credential, None)?;
    writer.write_all(&header.encode())?;
    writer.write_all(&keys.mac)?;

    let mut stream = EncryptorBE32::from_stream_primitive(keys.stream);
    // Full capacity up front, so plaintext is never left in a freed buffer.
    let mut current = Zeroizing::new(Vec::with_capacity(SEALED_CHUNK_LEN));
    let mut next = Zeroizing::new(Vec::with_capacity(SEALED_CHUNK_LEN));
    let mut total = 0u64;

    read_chunk(&mut reader, &mut current, CHUNK_LEN)?;
    loop {
        total += current.len() as u64;
        // Look ahead: the final chunk must be flagged as such when encrypted.
        next.clear();
        if current.len() == CHUNK_LEN {
            read_chunk(&mut reader, &mut next, CHUNK_LEN)?;
        }
        if next.is_empty() {
            stream
                .encrypt_last_in_place(&keys.aad, &mut *current)
                .map_err(|_| Error::TooLarge)?;
            writer.write_all(&current)?;
            writer.flush()?;
            return Ok(total);
        }
        stream
            .encrypt_next_in_place(&keys.aad, &mut *current)
            .map_err(|_| Error::TooLarge)?;
        writer.write_all(&current)?;
        std::mem::swap(&mut current, &mut next);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt_stream;
    use ferrocrypt_core::{Password, SecretKey};

    const GOLDEN_KEY: &[u8] = include_bytes!("../../../tests/vectors/fcr1-key.fcr");
    const GOLDEN_PASSWORD: &[u8] = include_bytes!("../../../tests/vectors/fcr1-password.fcr");

    fn golden(key_source: KeySource, credential: Credential<'_>) -> Vec<u8> {
        let header = Header {
            key_source,
            salt: core::array::from_fn(|i| i as u8),
            nonce_prefix: core::array::from_fn(|i| 0x40 + i as u8),
            metadata: b"golden vector".to_vec(),
        };
        let mut out = Vec::new();
        encrypt_with_header(&b"hello, ferrocrypt"[..], &mut out, credential, &header).unwrap();
        out
    }

    /// The vector files are checked by an independent Python implementation in
    /// `tests/interoperability`. If this test fails the format has changed:
    /// that needs a new version number, not new vectors.
    #[test]
    fn golden_vectors() {
        let key = SecretKey::from_bytes(Zeroizing::new([0x42; 32]));
        let password = Password::new("correct horse battery staple").unwrap();
        let params = Argon2Params::new(Argon2Params::MIN_MEMORY_KIB, 2, 1).unwrap();
        let cases = [
            (KeySource::Key, Credential::Key(&key), GOLDEN_KEY),
            (
                KeySource::Password(params),
                Credential::Password(&password),
                GOLDEN_PASSWORD,
            ),
        ];
        for (source, credential, expected) in cases {
            assert_eq!(golden(source, credential), expected);
            let mut plain = Vec::new();
            decrypt_stream(expected, &mut plain, credential).unwrap();
            assert_eq!(plain, b"hello, ferrocrypt");
        }
    }
}
