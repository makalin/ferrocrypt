use crate::{Error, Result, SecretKey, hkdf_sha256, random_bytes};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"FCB1";
const SUITE: u8 = 1;
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = MAGIC.len() + 1 + NONCE_LEN;
const TAG_LEN: usize = 16;
const KEY_LABEL: &[u8] = b"ferrocrypt/FCB1/suite-1/message-key";

/// An encrypted, authenticated, self-contained message.
///
/// Layout: `"FCB1" || suite (1) || nonce (24) || ciphertext || tag (16)`.
/// Suite 1 is XChaCha20-Poly1305 with a fresh random nonce, under a subkey
/// derived with HKDF-SHA256 so the same [`SecretKey`] stays independent across
/// FerroCrypt formats. The envelope header and the caller's associated data
/// are both authenticated.
///
/// Suited to messages that fit in memory; use `ferrocrypt-file` for files.
/// XChaCha20-Poly1305 is not key-committing, so do not use this in protocols
/// where an adversary may choose keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBox(Vec<u8>);

impl SealedBox {
    /// Encrypts `message`, binding it to `aad`. The associated data is not
    /// stored: the same bytes must be supplied to [`open`](Self::open).
    pub fn seal(key: &SecretKey, message: &[u8], aad: &[u8]) -> Result<Self> {
        Self::seal_with_nonce(key, message, aad, &random_bytes()?)
    }

    fn seal_with_nonce(
        key: &SecretKey,
        message: &[u8],
        aad: &[u8],
        nonce: &[u8; NONCE_LEN],
    ) -> Result<Self> {
        let mut out = Vec::with_capacity(HEADER_LEN + message.len() + TAG_LEN);
        out.extend_from_slice(MAGIC);
        out.push(SUITE);
        out.extend_from_slice(nonce);
        let aad = full_aad(&out, aad);
        let ciphertext = cipher(key)?
            .encrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: message,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::MessageTooLong)?;
        out.extend_from_slice(&ciphertext);
        Ok(Self(out))
    }

    /// Authenticates and decrypts. Nothing is returned unless the whole
    /// message is authentic.
    pub fn open(key: &SecretKey, sealed: &Self, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (header, ciphertext) = sealed.0.split_at(HEADER_LEN);
        let nonce: [u8; NONCE_LEN] = header[HEADER_LEN - NONCE_LEN..]
            .try_into()
            .map_err(|_| Error::Malformed("sealed box header"))?;
        cipher(key)?
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &full_aad(header, aad),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| Error::Authentication)
    }

    /// The serialised envelope.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Checks the envelope's structure. Authenticity is only established by
    /// [`open`](Self::open).
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Result<Self> {
        let bytes = bytes.into();
        if bytes.len() < HEADER_LEN + TAG_LEN {
            return Err(Error::Malformed("sealed box is too short"));
        }
        if &bytes[..MAGIC.len()] != MAGIC {
            return Err(Error::Malformed("not a FerroCrypt sealed box"));
        }
        if bytes[MAGIC.len()] != SUITE {
            return Err(Error::UnsupportedSuite(bytes[MAGIC.len()]));
        }
        Ok(Self(bytes))
    }
}

fn cipher(key: &SecretKey) -> Result<XChaCha20Poly1305> {
    let subkey = hkdf_sha256::<32>(key.expose_secret(), &[], KEY_LABEL)?;
    XChaCha20Poly1305::new_from_slice(subkey.as_slice())
        .map_err(|_| Error::InvalidParameter("key length"))
}

/// The header has a fixed length, so plain concatenation is unambiguous.
fn full_aad(header: &[u8], aad: &[u8]) -> Vec<u8> {
    [header, aad].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn key(b: u8) -> SecretKey {
        SecretKey::from_bytes(Zeroizing::new([b; 32]))
    }

    // draft-irtf-cfrg-xchacha-03, appendix A.3.1: checks the upstream primitive.
    #[test]
    fn xchacha20poly1305_draft_vector() {
        let hex = |s: &str| base16ct::lower::decode_vec(s).unwrap();
        let k: Vec<u8> = (0x80..=0x9f).collect();
        let nonce: [u8; 24] = core::array::from_fn(|i| 0x40 + i as u8);
        let msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let ct = XChaCha20Poly1305::new_from_slice(&k)
            .unwrap()
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg,
                    aad: &hex("50515253c0c1c2c3c4c5c6c7"),
                },
            )
            .unwrap();
        assert_eq!(ct[..16], hex("bd6d179d3e83d43b9576579493c0e939")[..]);
        assert_eq!(
            ct[ct.len() - 16..],
            hex("c0875924c1c7987947deafd8780acf49")[..]
        );
    }

    #[test]
    fn sealing_twice_differs() {
        let k = key(1);
        assert_ne!(
            SealedBox::seal(&k, b"m", b"").unwrap(),
            SealedBox::seal(&k, b"m", b"").unwrap()
        );
    }

    #[test]
    fn rejects_wrong_key_and_aad() {
        let sealed = SealedBox::seal(&key(1), b"message", b"aad").unwrap();
        for (k, aad) in [(1, &b"aae"[..]), (1, b""), (2, b"aad")] {
            assert!(matches!(
                SealedBox::open(&key(k), &sealed, aad),
                Err(Error::Authentication)
            ));
        }
    }

    #[test]
    fn rejects_every_single_bit_flip_and_truncation() {
        let k = key(3);
        let sealed = SealedBox::seal(&k, b"message", b"").unwrap();
        let opens = |b: Vec<u8>| {
            SealedBox::from_bytes(b)
                .and_then(|s| SealedBox::open(&k, &s, b""))
                .is_ok()
        };
        assert!(opens(sealed.0.clone()));
        for i in 0..sealed.0.len() * 8 {
            let mut bad = sealed.0.clone();
            bad[i / 8] ^= 1 << (i % 8);
            assert!(!opens(bad), "bit {i}");
        }
        for n in 0..sealed.0.len() {
            assert!(!opens(sealed.0[..n].to_vec()), "length {n}");
        }
    }

    proptest! {
        #[test]
        fn round_trip(msg: Vec<u8>, aad: Vec<u8>, k: [u8; 32]) {
            let k = SecretKey::from_bytes(Zeroizing::new(k));
            let sealed = SealedBox::seal(&k, &msg, &aad).unwrap();
            let sealed = SealedBox::from_bytes(sealed.as_bytes()).unwrap();
            let opened = SealedBox::open(&k, &sealed, &aad).unwrap();
            prop_assert_eq!(opened.as_slice(), msg.as_slice());
        }

        #[test]
        fn parsing_never_panics(bytes: Vec<u8>) {
            if let Ok(s) = SealedBox::from_bytes(bytes) {
                prop_assert!(SealedBox::open(&key(0), &s, b"").is_err());
            }
        }
    }
}
