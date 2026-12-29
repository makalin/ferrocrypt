//! Behaviour of the FCR1 format under corruption, and of atomic output.

use ferrocrypt_core::{Argon2Params, Password, SecretKey};
use ferrocrypt_file::{
    CHUNK_LEN, Credential, EncryptOptions, Error, KeySource, MAX_METADATA_LEN, Overwrite,
    decrypt_file, decrypt_stream, encrypt_file, encrypt_stream, inspect_file, read_text_file,
    write_secret_file,
};
use std::{fs, path::Path};
use tempfile::tempdir;
use zeroize::Zeroizing;

const SEALED: usize = CHUNK_LEN + 16;
const HEADER: usize = 73 + 32;

fn key(b: u8) -> SecretKey {
    SecretKey::from_bytes(Zeroizing::new([b; 32]))
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn encrypt(plain: &[u8], k: &SecretKey) -> Vec<u8> {
    let mut out = Vec::new();
    let options = EncryptOptions::default();
    let n = encrypt_stream(plain, &mut out, Credential::Key(k), &options).unwrap();
    assert_eq!(n, plain.len() as u64);
    out
}

fn decrypt(sealed: &[u8], k: &SecretKey) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    decrypt_stream(sealed, &mut out, Credential::Key(k)).map(|_| out)
}

fn fast_kdf() -> EncryptOptions {
    EncryptOptions {
        kdf: Argon2Params::new(Argon2Params::MIN_MEMORY_KIB, 2, 1).unwrap(),
        metadata: vec![],
    }
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn round_trips_around_chunk_boundaries() {
    let k = key(1);
    for len in [
        0,
        1,
        15,
        16,
        17,
        CHUNK_LEN - 1,
        CHUNK_LEN,
        CHUNK_LEN + 1,
        2 * CHUNK_LEN,
        3 * CHUNK_LEN + 7,
    ] {
        let plain = pattern(len);
        let sealed = encrypt(&plain, &k);
        let chunks = len.div_ceil(CHUNK_LEN).max(1);
        assert_eq!(sealed.len(), HEADER + len + 16 * chunks);
        assert!(decrypt(&sealed, &k).unwrap() == plain, "length {len}");
    }
}

#[test]
fn encryption_is_randomised() {
    assert_ne!(encrypt(b"same", &key(1)), encrypt(b"same", &key(1)));
}

#[test]
fn every_bit_of_a_small_file_is_authenticated() {
    let k = key(2);
    let sealed = encrypt(b"attack at dawn", &k);
    for bit in 0..sealed.len() * 8 {
        let mut bad = sealed.clone();
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(decrypt(&bad, &k).is_err(), "bit {bit}");
    }
}

#[test]
fn every_truncation_and_any_extension_is_rejected() {
    let k = key(2);
    let sealed = encrypt(b"attack at dawn", &k);
    for len in 0..sealed.len() {
        assert!(decrypt(&sealed[..len], &k).is_err(), "length {len}");
    }
    for extra in [&[0u8][..], &[0; 16], &[0; 1000]] {
        assert!(decrypt(&[&sealed[..], extra].concat(), &k).is_err());
    }
}

#[test]
fn chunk_level_tampering_is_rejected() {
    let k = key(3);
    let sealed = encrypt(&pattern(3 * CHUNK_LEN + 100), &k);
    let (header, body) = sealed.split_at(HEADER);
    let c: Vec<&[u8]> = body.chunks(SEALED).collect();
    let other = encrypt(&pattern(3 * CHUNK_LEN + 100), &k);
    let foreign = &other[HEADER..HEADER + SEALED];

    let cases: [(&str, Vec<&[u8]>, u32); 9] = [
        ("swapped", vec![c[1], c[0], c[2], c[3]], 0),
        ("later swap", vec![c[0], c[2], c[1], c[3]], 1),
        ("duplicated", vec![c[0], c[0], c[1], c[2], c[3]], 1),
        ("omitted", vec![c[0], c[2], c[3]], 1),
        ("final chunk dropped", vec![c[0], c[1], c[2]], 2),
        ("cut to one chunk", vec![c[0]], 0),
        ("no chunks", vec![], 0),
        (
            "data after final chunk",
            vec![c[0], c[1], c[2], c[3], c[3]],
            3,
        ),
        (
            "chunk from another file",
            vec![foreign, c[1], c[2], c[3]],
            0,
        ),
    ];
    for (name, chunks, bad) in cases {
        let file = [header, &chunks.concat()].concat();
        match decrypt(&file, &k) {
            Err(Error::Corrupt { chunk }) => assert_eq!(chunk, bad, "{name}"),
            other => panic!("{name}: {:?}", other.map(|p| p.len())),
        }
    }
}

#[test]
fn header_and_body_of_different_files_do_not_mix() {
    let k = key(3);
    let (a, b) = (encrypt(b"aaaa", &k), encrypt(b"bbbb", &k));
    let mixed = [&a[..HEADER], &b[HEADER..]].concat();
    assert!(matches!(
        decrypt(&mixed, &k),
        Err(Error::Corrupt { chunk: 0 })
    ));
}

#[test]
fn credentials_must_match() {
    let (good, bad) = (
        Password::new("good").unwrap(),
        Password::new("bad").unwrap(),
    );
    let k = key(4);
    let mut by_password = Vec::new();
    encrypt_stream(
        &b"secret"[..],
        &mut by_password,
        Credential::Password(&good),
        &fast_kdf(),
    )
    .unwrap();
    let by_key = encrypt(b"secret", &k);
    let open = |data: &[u8], c: Credential<'_>| {
        let mut out = Vec::new();
        decrypt_stream(data, &mut out, c).map(|_| out)
    };

    assert_eq!(
        open(&by_password, Credential::Password(&good)).unwrap(),
        b"secret"
    );
    assert!(matches!(
        open(&by_password, Credential::Password(&bad)),
        Err(Error::WrongCredential)
    ));
    assert!(matches!(
        open(&by_password, Credential::Key(&k)),
        Err(Error::PasswordRequired)
    ));
    assert!(matches!(
        open(&by_key, Credential::Password(&good)),
        Err(Error::KeyRequired)
    ));
    assert!(matches!(
        open(&by_key, Credential::Key(&key(5))),
        Err(Error::WrongCredential)
    ));
}

#[test]
fn hostile_headers_are_rejected_by_the_parser() {
    let k = key(6);
    let sealed = encrypt(b"x", &k);
    let patch = |offset: usize, bytes: &[u8]| {
        let mut f = sealed.clone();
        f[offset..offset + bytes.len()].copy_from_slice(bytes);
        decrypt(&f, &k).err().unwrap()
    };
    assert!(matches!(patch(0, b"FCR2"), Error::NotFcr1));
    assert!(matches!(patch(4, &[2]), Error::UnsupportedVersion(2)));
    assert!(matches!(patch(5, &[9]), Error::UnsupportedSuite(9)));
    assert!(matches!(patch(6, &[7]), Error::UnsupportedKdf(7)));
    assert!(matches!(patch(7, &[1]), Error::MalformedHeader(_)));
    assert!(matches!(patch(8, &[1]), Error::MalformedHeader(_)));
    assert!(matches!(
        patch(71, &(MAX_METADATA_LEN as u16 + 1).to_be_bytes()),
        Error::MalformedHeader(_)
    ));
    // Argon2id asking for 4 TiB must fail in the parser, before allocation.
    let mut bomb = sealed.clone();
    bomb[6] = 1;
    bomb[8..20].fill(0xff);
    assert!(matches!(
        decrypt(&bomb, &k),
        Err(Error::Crypto(ferrocrypt_core::Error::InvalidParameter(_)))
    ));
    assert!(matches!(decrypt(b"", &k), Err(Error::NotFcr1)));
    assert!(matches!(decrypt(b"FC", &k), Err(Error::NotFcr1)));
}

#[test]
fn metadata_is_visible_and_authenticated() {
    let dir = tempdir().unwrap();
    let (plain, sealed, out) = (
        dir.path().join("p"),
        dir.path().join("s"),
        dir.path().join("o"),
    );
    let data = pattern(CHUNK_LEN + 5);
    fs::write(&plain, &data).unwrap();
    let k = key(7);
    let options = EncryptOptions {
        metadata: b"label".to_vec(),
        ..Default::default()
    };
    encrypt_file(
        &plain,
        &sealed,
        Credential::Key(&k),
        &options,
        Overwrite::Never,
    )
    .unwrap();

    let info = inspect_file(&sealed).unwrap();
    assert_eq!(info.header.metadata(), b"label");
    assert_eq!(info.header.key_source(), KeySource::Key);
    assert_eq!(info.chunks, 2);
    assert_eq!(info.plaintext_len, data.len() as u64);

    let header = decrypt_file(&sealed, &out, Credential::Key(&k), Overwrite::Never).unwrap();
    assert_eq!(header.metadata(), b"label");
    assert!(fs::read(&out).unwrap() == data);

    let too_long = EncryptOptions {
        metadata: vec![0; MAX_METADATA_LEN + 1],
        ..Default::default()
    };
    assert!(matches!(
        encrypt_stream(&b""[..], Vec::new(), Credential::Key(&k), &too_long),
        Err(Error::MetadataTooLong)
    ));
}

#[test]
fn failed_decryption_leaves_nothing_behind() {
    let dir = tempdir().unwrap();
    let (sealed, out) = (dir.path().join("sealed"), dir.path().join("out"));
    let k = key(8);
    // Only the last chunk is bad, so earlier plaintext reached the temp file.
    let mut data = encrypt(&pattern(2 * CHUNK_LEN + 9), &k);
    *data.last_mut().unwrap() ^= 1;
    fs::write(&sealed, &data).unwrap();

    let run = |o| decrypt_file(&sealed, &out, Credential::Key(&k), o);
    assert!(matches!(
        run(Overwrite::Never),
        Err(Error::Corrupt { chunk: 2 })
    ));
    assert_eq!(entries(dir.path()), ["sealed"]);

    // An existing destination survives a failed --force decryption.
    fs::write(&out, b"precious").unwrap();
    assert!(run(Overwrite::Replace).is_err());
    assert_eq!(fs::read(&out).unwrap(), b"precious");
    assert_eq!(entries(dir.path()), ["out", "sealed"]);
}

#[test]
fn overwriting_is_explicit() {
    let dir = tempdir().unwrap();
    let (plain, sealed) = (dir.path().join("p"), dir.path().join("s"));
    fs::write(&plain, b"data").unwrap();
    fs::write(&sealed, b"existing").unwrap();
    let k = key(9);
    let run = |to: &Path, o| {
        encrypt_file(
            &plain,
            to,
            Credential::Key(&k),
            &EncryptOptions::default(),
            o,
        )
    };
    assert!(matches!(
        run(&sealed, Overwrite::Never),
        Err(Error::OutputExists(_))
    ));
    assert_eq!(fs::read(&sealed).unwrap(), b"existing");
    assert!(matches!(
        run(&plain, Overwrite::Replace),
        Err(Error::SameFile)
    ));
    assert_eq!(fs::read(&plain).unwrap(), b"data");
    run(&sealed, Overwrite::Replace).unwrap();
    assert_eq!(decrypt(&fs::read(&sealed).unwrap(), &k).unwrap(), b"data");
}

#[test]
fn secret_files_are_private() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("k");
    write_secret_file(&path, "secret", Overwrite::Never).unwrap();
    assert_eq!(read_text_file(&path).unwrap().as_str(), "secret");
    assert!(matches!(
        write_secret_file(&path, "other", Overwrite::Never),
        Err(Error::OutputExists(_))
    ));
    write_secret_file(&path, "other", Overwrite::Replace).unwrap();
    assert_eq!(read_text_file(&path).unwrap().as_str(), "other");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!ferrocrypt_file::is_exposed(&path).unwrap());
    }
    #[cfg(windows)]
    {
        // Exactly one access entry, and none inherited ("(I)").
        let acl = std::process::Command::new("icacls")
            .arg(&path)
            .output()
            .unwrap();
        let acl = String::from_utf8_lossy(&acl.stdout).into_owned();
        assert_eq!(acl.matches(":(").count(), 1, "{acl}");
        assert!(acl.contains(":(F)"), "{acl}");
    }
}

#[test]
fn oversized_key_files_are_not_read() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("k");
    fs::write(&path, vec![b'a'; 2000]).unwrap();
    assert!(read_text_file(&path).is_err());
}

mod properties {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn round_trip(plain in proptest::collection::vec(any::<u8>(), 0..5000), k: [u8; 32]) {
            let k = SecretKey::from_bytes(Zeroizing::new(k));
            prop_assert_eq!(decrypt(&encrypt(&plain, &k), &k).unwrap(), plain);
        }

        #[test]
        fn arbitrary_input_never_panics_or_decrypts(
            tail in proptest::collection::vec(any::<u8>(), 0..400),
            valid_start: bool,
        ) {
            // Half the time, start validly so the deeper parser is reached.
            let start: &[u8] = if valid_start { b"FCR1\x01\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0" } else { b"" };
            prop_assert!(decrypt(&[start, &tail].concat(), &key(0)).is_err());
        }
    }
}
