#![no_main]
use ferrocrypt_core::{SealedBox, SecretKey};
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

fuzz_target!(|data: &[u8]| {
    if let Ok(sealed) = SealedBox::from_bytes(data) {
        assert_eq!(sealed.as_bytes(), data);
        let key = SecretKey::from_bytes(Zeroizing::new([0; 32]));
        let _ = SealedBox::open(&key, &sealed, b"");
    }
});
