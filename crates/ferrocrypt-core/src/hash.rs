use crate::Result;
use sha2::Digest as _;
use std::{fmt, io::Read};
use subtle::ConstantTimeEq;

/// Supported general-purpose hash functions, both with 256-bit output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HashAlgorithm {
    /// SHA-256 (FIPS 180-4).
    Sha256,
    /// BLAKE3 in its default (unkeyed) mode.
    Blake3,
}

/// A 256-bit digest. `Display` prints lowercase hex; equality is constant-time.
#[derive(Debug, Clone, Copy)]
pub struct Digest([u8; 32]);

impl Digest {
    /// The raw digest.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for Digest {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}
impl Eq for Digest {}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

enum State {
    Sha256(sha2::Sha256),
    Blake3(Box<blake3::Hasher>),
}

/// Incremental hasher.
pub struct Hasher(State);

impl Hasher {
    /// Starts a new hash.
    pub fn new(algorithm: HashAlgorithm) -> Self {
        Self(match algorithm {
            HashAlgorithm::Sha256 => State::Sha256(sha2::Sha256::new()),
            HashAlgorithm::Blake3 => State::Blake3(Box::default()),
        })
    }

    /// Absorbs more input.
    pub fn update(&mut self, data: &[u8]) {
        match &mut self.0 {
            State::Sha256(h) => h.update(data),
            State::Blake3(h) => {
                h.update(data);
            }
        }
    }

    /// Finishes and returns the digest.
    pub fn finalize(self) -> Digest {
        Digest(match self.0 {
            State::Sha256(h) => h.finalize().into(),
            State::Blake3(h) => h.finalize().into(),
        })
    }
}

impl HashAlgorithm {
    /// Hashes a byte slice.
    pub fn hash(self, data: &[u8]) -> Digest {
        let mut h = Hasher::new(self);
        h.update(data);
        h.finalize()
    }

    /// Hashes everything a reader yields, in constant memory.
    pub fn hash_reader(self, reader: impl Read) -> Result<Digest> {
        let mut h = Hasher::new(self);
        for_each_block(reader, |b| h.update(b))?;
        Ok(h.finalize())
    }
}

/// Feeds a reader to `f` in blocks of up to 64 KiB.
pub(crate) fn for_each_block(mut reader: impl Read, mut f: impl FnMut(&[u8])) -> Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => f(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answers() {
        // FIPS 180-4 examples and the published BLAKE3 empty-input digest.
        for (alg, input, expected) in [
            (
                HashAlgorithm::Sha256,
                &b""[..],
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                HashAlgorithm::Sha256,
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                HashAlgorithm::Blake3,
                b"",
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            ),
        ] {
            assert_eq!(alg.hash(input).to_string(), expected);
        }
    }

    #[test]
    fn reader_matches_one_shot() {
        let data = vec![7u8; 200_001];
        for alg in [HashAlgorithm::Sha256, HashAlgorithm::Blake3] {
            assert_eq!(alg.hash_reader(&data[..]).unwrap(), alg.hash(&data));
        }
    }
}
