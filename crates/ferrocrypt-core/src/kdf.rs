use crate::{Error, Password, Result, SecretKey};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::{Zeroize, Zeroizing};

/// Validated Argon2id (version 0x13) cost parameters.
///
/// The bounds hold for parameters read from untrusted files too: the floor
/// prevents weakly protected files, the ceilings prevent a hostile header from
/// demanding unbounded memory or time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

impl Argon2Params {
    /// Smallest permitted memory cost: 19 MiB.
    pub const MIN_MEMORY_KIB: u32 = 19 * 1024;
    /// Largest permitted memory cost: 1 GiB.
    pub const MAX_MEMORY_KIB: u32 = 1024 * 1024;
    /// Smallest permitted iteration count.
    pub const MIN_ITERATIONS: u32 = 2;
    /// Largest permitted iteration count.
    pub const MAX_ITERATIONS: u32 = 16;
    /// Largest permitted lane count.
    pub const MAX_PARALLELISM: u32 = 16;
    /// Largest permitted `memory_kib * iterations`: 4 GiB of memory writes.
    pub const MAX_WORK_KIB: u64 = 4 * 1024 * 1024;

    /// 64 MiB, 2 iterations. For constrained devices.
    pub const LOW: Self = Self::preset(64 * 1024, 2);
    /// 256 MiB, 3 iterations. The default.
    pub const STANDARD: Self = Self::preset(256 * 1024, 3);
    /// 1 GiB, 4 iterations. For long-term archives.
    pub const STRONG: Self = Self::preset(1024 * 1024, 4);

    // One lane: lanes are computed sequentially here, so more of them would
    // only help an attacker with parallel hardware.
    const fn preset(memory_kib: u32, iterations: u32) -> Self {
        Self {
            memory_kib,
            iterations,
            parallelism: 1,
        }
    }

    /// Validates custom parameters.
    pub fn new(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Self> {
        if !(Self::MIN_MEMORY_KIB..=Self::MAX_MEMORY_KIB).contains(&memory_kib) {
            return Err(Error::InvalidParameter("Argon2 memory cost out of range"));
        }
        if !(Self::MIN_ITERATIONS..=Self::MAX_ITERATIONS).contains(&iterations) {
            return Err(Error::InvalidParameter(
                "Argon2 iteration count out of range",
            ));
        }
        if !(1..=Self::MAX_PARALLELISM).contains(&parallelism) {
            return Err(Error::InvalidParameter("Argon2 parallelism out of range"));
        }
        if u64::from(memory_kib) * u64::from(iterations) > Self::MAX_WORK_KIB {
            return Err(Error::InvalidParameter("Argon2 total work out of range"));
        }
        Ok(Self {
            memory_kib,
            iterations,
            parallelism,
        })
    }

    /// Memory cost in KiB.
    pub fn memory_kib(&self) -> u32 {
        self.memory_kib
    }

    /// Number of passes over memory.
    pub fn iterations(&self) -> u32 {
        self.iterations
    }

    /// Number of lanes.
    pub fn parallelism(&self) -> u32 {
        self.parallelism
    }

    /// Derives a key from a password. The salt must be random and unique.
    pub fn derive(&self, password: &Password, salt: &[u8; 32]) -> Result<SecretKey> {
        let params = Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
            .map_err(|_| Error::InvalidParameter("Argon2 parameters rejected"))?;
        let blocks = params.block_count();

        // Allocate here rather than in the argon2 crate so that exhaustion is
        // an error instead of an abort, and the working memory can be wiped.
        let mut memory: Vec<Block> = Vec::new();
        memory
            .try_reserve_exact(blocks)
            .map_err(|_| Error::OutOfMemory)?;
        memory.resize(blocks, Block::default());

        let mut out = Zeroizing::new([0u8; 32]);
        let result = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(
                password.as_bytes(),
                salt,
                out.as_mut_slice(),
                &mut memory,
            );
        memory.iter_mut().for_each(Zeroize::zeroize);
        result.map_err(|_| Error::InvalidParameter("Argon2 rejected its input"))?;
        Ok(SecretKey::from_bytes(out))
    }
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::STANDARD
    }
}

/// HKDF-SHA256 (RFC 5869): extracts from `ikm` and expands to `N` bytes.
///
/// `ikm` must already be high-entropy; this is not a password hash. Always use
/// a distinct `info` label per purpose.
pub fn hkdf_sha256<const N: usize>(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; N]>> {
    let mut out = Zeroizing::new([0u8; N]);
    hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), ikm)
        .expand(info, out.as_mut_slice())
        .map_err(|_| Error::InvalidParameter("HKDF output too long"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 5869, test case 1.
    #[test]
    fn hkdf_rfc5869_case_1() {
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let okm = hkdf_sha256::<42>(&[0x0b; 22], &salt, &info).unwrap();
        assert_eq!(
            base16ct::lower::encode_string(okm.as_slice()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn hkdf_output_limit_is_an_error() {
        assert!(hkdf_sha256::<8161>(b"ikm", b"", b"").is_err());
    }

    #[test]
    fn argon2_bounds() {
        let ok = Argon2Params::new;
        assert!(ok(Argon2Params::MIN_MEMORY_KIB, 2, 1).is_ok());
        assert!(ok(Argon2Params::MAX_MEMORY_KIB, 4, 1).is_ok());
        for (m, t, p) in [
            (0, 2, 1),
            (Argon2Params::MIN_MEMORY_KIB - 1, 2, 1),
            (Argon2Params::MAX_MEMORY_KIB + 1, 2, 1),
            (u32::MAX, u32::MAX, u32::MAX),
            (Argon2Params::MIN_MEMORY_KIB, 1, 1),
            (Argon2Params::MIN_MEMORY_KIB, 17, 1),
            (Argon2Params::MIN_MEMORY_KIB, 2, 0),
            (Argon2Params::MIN_MEMORY_KIB, 2, 17),
            (Argon2Params::MAX_MEMORY_KIB, 5, 1),
        ] {
            assert!(ok(m, t, p).is_err(), "accepted {m},{t},{p}");
        }
        for p in [
            Argon2Params::LOW,
            Argon2Params::STANDARD,
            Argon2Params::STRONG,
        ] {
            assert_eq!(ok(p.memory_kib, p.iterations, p.parallelism).unwrap(), p);
        }
    }

    #[test]
    fn argon2_depends_on_every_input() {
        let p = Argon2Params::new(Argon2Params::MIN_MEMORY_KIB, 2, 1).unwrap();
        let derive = |p: Argon2Params, pw: &str, salt| {
            *p.derive(&Password::new(pw).unwrap(), &salt)
                .unwrap()
                .expose_secret()
        };
        let base = derive(p, "pw", [1; 32]);
        assert_eq!(base, derive(p, "pw", [1; 32]));
        assert_ne!(base, derive(p, "pW", [1; 32]));
        assert_ne!(base, derive(p, "pw", [2; 32]));
        let p2 = Argon2Params::new(Argon2Params::MIN_MEMORY_KIB, 3, 1).unwrap();
        assert_ne!(base, derive(p2, "pw", [1; 32]));
    }
}
