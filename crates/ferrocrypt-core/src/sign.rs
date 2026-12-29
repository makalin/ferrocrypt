use crate::{Error, Result, encoding, hash::for_each_block, random_bytes};
use ed25519_dalek::Signer;
use sha2::{Digest, Sha512};
use std::io::Read;
use zeroize::Zeroizing;

/// Prefix of the bytes given to Ed25519. Prevents a FerroCrypt signature from
/// being valid in, or replayed from, any other protocol using the same key.
const CONTEXT: &[u8] = b"ferrocrypt/ed25519-sha512/v1\0";

/// An Ed25519 private signing key. Not printable, not cloneable, wiped on drop.
///
/// What is signed is `CONTEXT || SHA-512(message)`, so arbitrarily large input
/// can be processed in constant memory. Signatures are therefore not
/// interchangeable with plain Ed25519 signatures over the message itself.
pub struct SigningKey(ed25519_dalek::SigningKey);

/// An Ed25519 public verification key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyingKey(ed25519_dalek::VerifyingKey);

/// A detached signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature(ed25519_dalek::Signature);

impl SigningKey {
    /// Generates a key from the operating system CSPRNG.
    pub fn generate() -> Result<Self> {
        let seed = Zeroizing::new(random_bytes::<32>()?);
        Ok(Self(ed25519_dalek::SigningKey::from_bytes(&seed)))
    }

    /// The matching public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.verifying_key())
    }

    /// Signs everything the reader yields.
    pub fn sign(&self, message: impl Read) -> Result<Signature> {
        let input = signing_input(message)?;
        self.0
            .try_sign(&input)
            .map(Signature)
            .map_err(|_| Error::InvalidParameter("signing failed"))
    }

    /// Encodes the private key for a key file. The result is **not** encrypted.
    pub fn to_key_file(&self) -> Zeroizing<String> {
        encoding::encode(encoding::ED25519_SECRET, self.0.as_bytes())
    }

    /// Parses a private key file.
    pub fn from_key_file(text: &str) -> Result<Self> {
        let seed = encoding::decode::<32>(encoding::ED25519_SECRET, text)?;
        Ok(Self(ed25519_dalek::SigningKey::from_bytes(&seed)))
    }
}

impl VerifyingKey {
    /// Verifies a signature over everything the reader yields. Uses strict
    /// verification, which rejects malleable and low-order encodings.
    pub fn verify(&self, message: impl Read, signature: &Signature) -> Result<()> {
        let input = signing_input(message)?;
        self.0
            .verify_strict(&input, &signature.0)
            .map_err(|_| Error::InvalidSignature)
    }

    /// Encodes the public key for a key file.
    pub fn to_key_file(&self) -> String {
        encoding::encode(encoding::ED25519_PUBLIC, self.0.as_bytes()).to_string()
    }

    /// Parses a public key file, rejecting invalid and low-order points.
    pub fn from_key_file(text: &str) -> Result<Self> {
        let bytes = encoding::decode::<32>(encoding::ED25519_PUBLIC, text)?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .map_err(|_| Error::Malformed("not a valid Ed25519 public key"))?;
        if key.is_weak() {
            return Err(Error::WeakPublicKey);
        }
        Ok(Self(key))
    }
}

impl Signature {
    /// Encodes the signature for a detached signature file.
    pub fn to_signature_file(&self) -> String {
        encoding::encode(encoding::ED25519_SIGNATURE, &self.0.to_bytes()).to_string()
    }

    /// Parses a detached signature file.
    pub fn from_signature_file(text: &str) -> Result<Self> {
        let bytes = encoding::decode::<64>(encoding::ED25519_SIGNATURE, text)?;
        Ok(Self(ed25519_dalek::Signature::from_bytes(&bytes)))
    }
}

fn signing_input(message: impl Read) -> Result<Vec<u8>> {
    let mut hasher = Sha512::new();
    for_each_block(message, |b| hasher.update(b))?;
    Ok([CONTEXT, hasher.finalize().as_slice()].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8032, section 7.1, test 2: checks the upstream primitive.
    #[test]
    fn ed25519_rfc8032_vector() {
        let mut seed = [0u8; 32];
        base16ct::lower::decode(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            &mut seed,
        )
        .unwrap();
        let sig = ed25519_dalek::SigningKey::from_bytes(&seed).sign(&[0x72]);
        assert_eq!(
            base16ct::lower::encode_string(&sig.to_bytes()),
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        );
    }

    #[test]
    fn sign_and_verify() {
        let key = SigningKey::generate().unwrap();
        let key = SigningKey::from_key_file(&key.to_key_file()).unwrap();
        let public = VerifyingKey::from_key_file(&key.verifying_key().to_key_file()).unwrap();
        let sig = key.sign(&b"message"[..]).unwrap();
        let sig = Signature::from_signature_file(&sig.to_signature_file()).unwrap();
        public.verify(&b"message"[..], &sig).unwrap();

        assert!(matches!(
            public.verify(&b"massage"[..], &sig),
            Err(Error::InvalidSignature)
        ));
        let other = SigningKey::generate().unwrap().verifying_key();
        assert!(other.verify(&b"message"[..], &sig).is_err());
    }

    #[test]
    fn signature_bit_flips_are_rejected() {
        let key = SigningKey::generate().unwrap();
        let sig = key.sign(&b"m"[..]).unwrap().0.to_bytes();
        for i in 0..512 {
            let mut bad = sig;
            bad[i / 8] ^= 1 << (i % 8);
            let bad = Signature(ed25519_dalek::Signature::from_bytes(&bad));
            assert!(key.verifying_key().verify(&b"m"[..], &bad).is_err());
        }
    }

    #[test]
    fn context_separates_from_plain_ed25519() {
        let key = SigningKey::generate().unwrap();
        let plain = Signature(key.0.sign(b"message"));
        assert!(key.verifying_key().verify(&b"message"[..], &plain).is_err());
    }

    #[test]
    fn low_order_public_key_is_rejected() {
        // The identity point: y = 1.
        let text = format!("ferrocrypt-ed25519-public-v1:01{}", "00".repeat(31));
        assert!(matches!(
            VerifyingKey::from_key_file(&text),
            Err(Error::WeakPublicKey)
        ));
    }
}
