//! Key and signature parsers, and the verifier behind them. Whatever parses
//! must re-encode to the same text, up to the optional line ending.
#![no_main]
use ferrocrypt_core::{SecretKey, Signature, SigningKey, VerifyingKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (&str, &str)| {
    let (a, b) = input;
    if let Ok(k) = SecretKey::from_key_file(a) {
        assert_eq!(k.to_key_file().trim_end(), a.trim_end());
    }
    if let Ok(k) = SigningKey::from_key_file(a) {
        assert_eq!(k.to_key_file().trim_end(), a.trim_end());
    }
    if let (Ok(k), Ok(s)) = (
        VerifyingKey::from_key_file(a),
        Signature::from_signature_file(b),
    ) {
        let _ = k.verify(&b"message"[..], &s);
    }
});
