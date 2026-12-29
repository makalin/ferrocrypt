//! Header parser and chunk decoder on arbitrary bytes. Using a key rather than
//! a password keeps Argon2 out of the loop.
#![no_main]
use ferrocrypt_core::SecretKey;
use ferrocrypt_file::{Credential, decrypt_stream};
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

fuzz_target!(|data: &[u8]| {
    let key = SecretKey::from_bytes(Zeroizing::new([0; 32]));
    let _ = decrypt_stream(data, std::io::sink(), Credential::Key(&key));
});
