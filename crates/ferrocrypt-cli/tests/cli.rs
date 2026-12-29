//! End-to-end tests of the `fcrypt` binary.

use assert_cmd::Command;
use std::fs;
use tempfile::{TempDir, tempdir};

struct Env(TempDir);

impl Env {
    fn new() -> Self {
        let env = Self(tempdir().unwrap());
        env.write("plain", b"some plaintext");
        env
    }
    fn write(&self, name: &str, data: &[u8]) {
        fs::write(self.0.path().join(name), data).unwrap();
    }
    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.path().join(name)).unwrap()
    }
    fn exists(&self, name: &str) -> bool {
        self.0.path().join(name).exists()
    }
    /// Runs `fcrypt` with space-separated arguments; returns (code, stdout, stderr).
    fn run(&self, args: &str, stdin: &str) -> (i32, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_fcrypt"))
            .current_dir(self.0.path())
            .args(args.split(' '))
            .write_stdin(stdin)
            .output()
            .unwrap();
        (
            out.status.code().unwrap(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    }
    fn ok(&self, args: &str, stdin: &str) -> String {
        let (code, stdout, stderr) = self.run(args, stdin);
        assert_eq!(code, 0, "fcrypt {args}: {stderr}");
        stdout
    }
    fn fails(&self, args: &str, stdin: &str, message: &str) {
        let (code, _, stderr) = self.run(args, stdin);
        assert_eq!(code, 1, "fcrypt {args}: {stderr}");
        assert!(stderr.contains(message), "fcrypt {args}: {stderr}");
    }
}

#[test]
fn key_file_workflow() {
    let e = Env::new();
    e.ok("keygen symmetric --out k", "");
    e.ok("keygen symmetric --out k2", "");
    assert_ne!(e.read("k"), e.read("k2"));
    e.ok("encrypt plain --out sealed --key-file k", "");
    e.ok("decrypt sealed --out opened --key-file k", "");
    assert_eq!(e.read("opened"), b"some plaintext");

    e.fails("decrypt sealed --out bad --key-file k2", "", "wrong key");
    e.fails("decrypt sealed --out bad", "", "key file");
    e.fails("decrypt plain --out bad --key-file k", "", "not an FCR1");
    e.fails("decrypt missing --out bad --key-file k", "", "missing");
    assert!(!e.exists("bad"));
}

#[test]
fn password_workflow() {
    let e = Env::new();
    e.ok(
        "encrypt plain --out sealed --password-stdin --kdf low",
        "hunter2\n",
    );
    // Line endings are not part of the password.
    e.ok(
        "decrypt sealed --out opened --password-stdin",
        "hunter2\r\n",
    );
    assert_eq!(e.read("opened"), b"some plaintext");
    e.fails(
        "decrypt sealed --out bad --password-stdin",
        "hunter3",
        "wrong key or password",
    );
    e.fails("decrypt sealed --out bad --password-stdin", "", "empty");
    assert!(!e.exists("bad"));
}

#[test]
fn nothing_is_overwritten_without_force() {
    let e = Env::new();
    e.ok("keygen symmetric --out k", "");
    let key = e.read("k");
    e.fails("keygen symmetric --out k", "", "already exists");
    e.fails("encrypt plain --out k --key-file k", "", "already exists");
    e.fails(
        "keygen ed25519 --private new --public k",
        "",
        "already exists",
    );
    assert_eq!(e.read("k"), key);
    assert!(!e.exists("new"));
    e.fails(
        "keygen ed25519 --private same --public same",
        "",
        "different files",
    );
    e.fails(
        "encrypt plain --out plain --key-file k --force",
        "",
        "same file",
    );
    e.ok("keygen symmetric --out k --force", "");
    assert_ne!(e.read("k"), key);
}

#[test]
fn a_key_in_use_is_never_replaced() {
    let e = Env::new();
    e.ok("keygen symmetric --out k", "");
    e.ok("keygen ed25519 --private sk --public pk", "");
    e.ok("encrypt plain --out sealed --key-file k", "");
    let (k, sk) = (e.read("k"), e.read("sk"));
    let refusal = "refusing to replace the key";
    for args in [
        "encrypt plain --out k --key-file k --force",
        "encrypt plain --out ./k --key-file k --force",
        "decrypt sealed --out k --key-file k --force",
        "sign plain --out sk --key-file sk --force",
    ] {
        e.fails(args, "", refusal);
    }
    assert_eq!((e.read("k"), e.read("sk")), (k, sk));
}

#[test]
fn key_pair_paths_differing_only_by_case() {
    let e = Env::new();
    // Succeeds on case-sensitive file systems. On others the private key must
    // not be silently replaced by the public one.
    let _ = e.run("keygen ed25519 --private a.key --public A.KEY --force", "");
    assert!(e.read("a.key").starts_with(b"ferrocrypt-ed25519-secret"));
}

#[test]
fn errors_name_the_path() {
    let e = Env::new();
    e.ok("keygen symmetric --out k", "");
    e.fails("encrypt nope --out x --key-file k", "", "nope");
    e.fails("encrypt . --out x --key-file k", "", "is a directory");
    e.fails(
        "encrypt plain --out nodir/x --key-file k",
        "",
        "nodir: output directory does not exist",
    );
}

#[test]
fn signing_workflow() {
    let e = Env::new();
    e.ok("keygen ed25519 --private sk --public pk", "");
    e.ok("keygen ed25519 --private sk2 --public pk2", "");
    e.ok("sign plain --key-file sk --out sig", "");
    let out = e.ok("verify plain --signature sig --public-key pk", "");
    assert_eq!(out.trim(), "signature OK");

    let verify = "verify plain --signature sig --public-key";
    e.fails(&format!("{verify} pk2"), "", "verification failed");
    e.fails(&format!("{verify} sk"), "", "wrong key type");
    e.fails("sign plain --key-file pk --out s2", "", "wrong key type");
    e.fails("encrypt plain --out x --key-file sk", "", "wrong key type");
    e.write("plain", b"changed");
    e.fails(&format!("{verify} pk"), "", "verification failed");
}

#[test]
fn hash_output() {
    let e = Env::new();
    e.write("abc", b"abc");
    assert_eq!(
        e.ok("hash sha256 abc", "").trim(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  abc"
    );
    assert_eq!(
        e.ok("hash blake3 abc", "").trim(),
        "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85  abc"
    );
}

#[test]
fn inspect_escapes_untrusted_metadata() {
    let e = Env::new();
    e.ok("keygen symmetric --out k", "");
    e.ok(
        "encrypt plain --out sealed --key-file k --metadata \u{1b}[2Jred",
        "",
    );
    let out = e.ok("inspect sealed", "");
    assert!(!out.contains('\u{1b}'), "{out}");
    assert!(out.contains("[2Jred"), "{out}");
    assert!(out.contains("14 bytes"), "{out}");
}

#[test]
fn usage_errors_exit_with_2() {
    let e = Env::new();
    for args in [
        "encrypt plain",
        "encrypt plain --out x --password hunter2",
        "encrypt plain --out x --key-file k --password-stdin",
        "hash md5 plain",
    ] {
        assert_eq!(e.run(args, "").0, 2, "fcrypt {args}");
    }
}

/// Interrupts a decryption after it has written some plaintext.
#[cfg(unix)]
#[test]
fn interrupted_decryption_leaves_nothing_behind() {
    use std::{
        process::Command,
        time::{Duration, Instant},
    };

    let e = Env::new();
    e.ok("keygen symmetric --out k", "");
    // Large enough to still be decrypting when the signal arrives.
    let big = fs::File::create(e.0.path().join("big")).unwrap();
    big.set_len(512 << 20).unwrap();
    e.ok("encrypt big --out sealed --key-file k", "");
    fs::remove_file(e.0.path().join("big")).unwrap();
    let names = || -> Vec<_> {
        let mut v: Vec<_> = fs::read_dir(e.0.path())
            .unwrap()
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    };
    let before = names();

    for signal in ["-INT", "-TERM", "-HUP"] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_fcrypt"))
            .current_dir(e.0.path())
            .args(["decrypt", "sealed", "--out", "opened", "--key-file", "k"])
            .spawn()
            .unwrap();
        let start = Instant::now();
        let partial = || {
            fs::read_dir(e.0.path()).unwrap().flatten().any(|f| {
                f.file_name().to_string_lossy().ends_with(".tmp")
                    && f.metadata().is_ok_and(|m| m.len() > 0)
            })
        };
        while !partial() {
            assert!(start.elapsed() < Duration::from_secs(60), "no output");
            std::thread::sleep(Duration::from_millis(1));
        }
        let pid = child.id().to_string();
        let kill = Command::new("kill").args([signal, &pid]).status();
        assert!(kill.unwrap().success());
        assert_eq!(child.wait().unwrap().code(), Some(130), "{signal}");
        assert_eq!(names(), before, "{signal}");
    }
}
