//! Any change to a valid file must be rejected; an unchanged one must decrypt.
#![no_main]
use ferrocrypt_core::SecretKey;
use ferrocrypt_file::{Credential, EncryptOptions, decrypt_stream, encrypt_stream};
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

fuzz_target!(|input: (Vec<u8>, u16, u8)| {
    let (plain, position, flip) = input;
    let key = SecretKey::from_bytes(Zeroizing::new([7; 32]));
    let credential = Credential::Key(&key);
    let mut sealed = Vec::new();
    encrypt_stream(
        &plain[..],
        &mut sealed,
        credential,
        &EncryptOptions::default(),
    )
    .unwrap();
    let position = usize::from(position) % sealed.len();
    sealed[position] ^= flip;

    let mut out = Vec::new();
    let result = decrypt_stream(&sealed[..], &mut out, credential);
    assert_eq!(result.is_ok(), flip == 0);
    if flip == 0 {
        assert_eq!(out, plain);
    }
});
