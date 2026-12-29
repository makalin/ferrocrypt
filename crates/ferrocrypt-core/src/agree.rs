use crate::{Error, Result, SecretKey, hkdf_sha256, random_bytes};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const LABEL: &[u8] = b"ferrocrypt/x25519-hkdf-sha256/v1\0";

/// An X25519 private key. Not printable, not cloneable, wiped on drop.
pub struct AgreementSecretKey(StaticSecret);

/// An X25519 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgreementPublicKey(PublicKey);

/// Which side of the exchange the caller is. The two sides must differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The side that starts the exchange.
    Initiator,
    /// The side that answers.
    Responder,
}

impl AgreementSecretKey {
    /// Generates a key from the operating system CSPRNG.
    pub fn generate() -> Result<Self> {
        let bytes = Zeroizing::new(random_bytes::<32>()?);
        Ok(Self(StaticSecret::from(*bytes)))
    }

    /// The matching public key.
    pub fn public_key(&self) -> AgreementPublicKey {
        AgreementPublicKey(PublicKey::from(&self.0))
    }

    /// Derives a shared key bound to both public keys, their roles and
    /// `context`.
    ///
    /// **This does not authenticate the peer.** An active attacker can
    /// substitute their own public key, so `peer` must be pinned or verified
    /// by other means first.
    pub fn agree(
        &self,
        peer: &AgreementPublicKey,
        role: Role,
        context: &[u8],
    ) -> Result<SecretKey> {
        let shared = self.0.diffie_hellman(&peer.0);
        if !shared.was_contributory() {
            return Err(Error::WeakPublicKey);
        }
        let own = self.public_key();
        let (initiator, responder) = match role {
            Role::Initiator => (&own, peer),
            Role::Responder => (peer, &own),
        };
        let salt = [initiator.to_bytes(), responder.to_bytes()].concat();
        let info = [LABEL, context].concat();
        hkdf_sha256(shared.as_bytes(), &salt, &info).map(SecretKey::from_bytes)
    }
}

impl AgreementPublicKey {
    /// The encoded public key.
    pub fn to_bytes(self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Decodes a public key. Low-order points are rejected during agreement.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(PublicKey::from(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7748, section 6.1: checks the upstream primitive.
    #[test]
    fn x25519_rfc7748_vector() {
        let secret = |s: &str| {
            let mut b = [0u8; 32];
            base16ct::lower::decode(s, &mut b).unwrap();
            StaticSecret::from(b)
        };
        let a = secret("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let b = secret("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        assert_eq!(
            base16ct::lower::encode_string(a.diffie_hellman(&PublicKey::from(&b)).as_bytes()),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
    }

    #[test]
    fn both_sides_agree_and_context_matters() {
        let (a, b) = (
            AgreementSecretKey::generate().unwrap(),
            AgreementSecretKey::generate().unwrap(),
        );
        let run = |me: &AgreementSecretKey, peer: &AgreementSecretKey, role, ctx| {
            *me.agree(&peer.public_key(), role, ctx)
                .unwrap()
                .expose_secret()
        };
        let k = run(&a, &b, Role::Initiator, b"ctx");
        assert_eq!(k, run(&b, &a, Role::Responder, b"ctx"));
        assert_ne!(k, run(&b, &a, Role::Responder, b"other"));
        assert_ne!(k, run(&b, &a, Role::Initiator, b"ctx"));
    }

    #[test]
    fn low_order_peer_is_rejected() {
        let a = AgreementSecretKey::generate().unwrap();
        for first in [0, 1] {
            let mut p = [0u8; 32];
            p[0] = first;
            assert!(matches!(
                a.agree(&AgreementPublicKey::from_bytes(p), Role::Initiator, b""),
                Err(Error::WeakPublicKey)
            ));
        }
    }
}
