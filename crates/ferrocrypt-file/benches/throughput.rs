//! End-to-end throughput and password-stretching latency.
//! Run with `cargo bench -p ferrocrypt-file`.
#![allow(missing_docs)]

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use ferrocrypt_core::{Argon2Params, Password, SealedBox, SecretKey};
use ferrocrypt_file::{
    Credential, EncryptOptions, Overwrite, decrypt_file, decrypt_stream, encrypt_file,
    encrypt_stream,
};
use std::{hint::black_box, io::sink, time::Duration};

const LEN: usize = 64 * 1024 * 1024;

fn aead(c: &mut Criterion) {
    let key = SecretKey::generate().unwrap();
    let data = vec![0x5a; 1024 * 1024];
    let mut g = c.benchmark_group("sealed-box-1MiB");
    g.throughput(Throughput::Bytes(data.len() as u64));
    g.bench_function("seal", |b| {
        b.iter(|| SealedBox::seal(&key, black_box(&data), b"").unwrap())
    });
    g.finish();
}

fn files(c: &mut Criterion) {
    let key = SecretKey::generate().unwrap();
    let cred = Credential::Key(&key);
    let options = EncryptOptions::default();
    let data = vec![0x5a; LEN];
    let mut sealed = Vec::new();
    encrypt_stream(&data[..], &mut sealed, cred, &options).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = |n: &str| dir.path().join(n);
    std::fs::write(path("plain"), &data).unwrap();
    std::fs::write(path("sealed"), &sealed).unwrap();

    let mut g = c.benchmark_group("fcr1-64MiB");
    g.throughput(Throughput::Bytes(LEN as u64)).sample_size(10);
    g.bench_function("encrypt-memory", |b| {
        b.iter(|| encrypt_stream(&data[..], sink(), cred, &options).unwrap())
    });
    g.bench_function("decrypt-memory", |b| {
        b.iter(|| decrypt_stream(&sealed[..], sink(), cred).unwrap())
    });
    g.bench_function("encrypt-file", |b| {
        b.iter(|| {
            encrypt_file(
                &path("plain"),
                &path("out"),
                cred,
                &options,
                Overwrite::Replace,
            )
            .unwrap()
        })
    });
    g.bench_function("decrypt-file", |b| {
        b.iter(|| decrypt_file(&path("sealed"), &path("out"), cred, Overwrite::Replace).unwrap())
    });
    g.finish();
}

fn kdf(c: &mut Criterion) {
    let password = Password::new("benchmark").unwrap();
    let mut g = c.benchmark_group("argon2id");
    g.sample_size(10).warm_up_time(Duration::from_millis(500));
    for (name, params) in [
        ("low", Argon2Params::LOW),
        ("standard", Argon2Params::STANDARD),
        ("strong", Argon2Params::STRONG),
    ] {
        g.bench_function(name, |b| {
            b.iter(|| params.derive(&password, &[0; 32]).unwrap())
        });
    }
    g.finish();
}

criterion_group!(benches, aead, files, kdf);
criterion_main!(benches);
