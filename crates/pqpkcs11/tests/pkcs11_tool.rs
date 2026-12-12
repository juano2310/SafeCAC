//! OpenSC's pkcs11-tool against the module, for the classical slots: list
//! slots and objects, read a certificate, sign. The cards live in this
//! process; pkcs11-tool reaches them through the module's test readers.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use common::*;
use pqpiv_core::Slot;
use sha2::Digest;

struct Cards {
    readers: String,
    dual: Expected,
    classical: Expected,
    _servers: Vec<Served>,
}

fn cards() -> &'static Cards {
    static CARDS: OnceLock<Cards> = OnceLock::new();
    CARDS.get_or_init(|| {
        let pki = Pki::new();
        let (dual, dual_served) = put_in_reader(enroll(&pki, &jane(), &DUAL_STACK));
        let (classical, classical_served) = put_in_reader(enroll(&pki, &richard(), &CLASSICAL_ONLY));
        Cards {
            readers: format!("SafeCAC={};Legacy={}", dual_served.addr, classical_served.addr),
            dual,
            classical,
            _servers: vec![dual_served, classical_served],
        }
    })
}

fn work_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqpkcs11-tool-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Run pkcs11-tool with the module; `None` when it is not installed.
fn pkcs11_tool(args: &[&str]) -> Option<String> {
    let module = library_path();
    let output = match Command::new("pkcs11-tool")
        .arg("--module")
        .arg(&module)
        .args(args)
        .env("PQPKCS11_TEST_READERS", &cards().readers)
        .output()
    {
        Ok(output) => output,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("pkcs11-tool is not installed; skipping");
            return None;
        }
        Err(e) => panic!("running pkcs11-tool: {e}"),
    };
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "pkcs11-tool {args:?} failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    Some(stdout)
}

/// The tests share the card servers, which take one reader connection at
/// a time; run the tool calls one after another.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn write(dir: &Path, name: &str, data: &[u8]) -> String {
    let path = dir.join(name);
    std::fs::write(&path, data).unwrap();
    path.to_str().unwrap().to_owned()
}

#[test]
fn lists_slots_tokens_and_objects() {
    let _turn = serial();
    let Some(slots) = pkcs11_tool(&["-L"]) else { return };
    assert!(slots.contains("DOE.JANE.Q.1234567890"), "{slots}");
    assert!(slots.contains("ROE.RICHARD.2345678901"), "{slots}");
    assert!(
        slots
            .lines()
            .any(|l| l.to_lowercase().contains("pin min/max") && l.ends_with("6/8")),
        "{slots}"
    );

    let token = ["--token-label", "DOE.JANE.Q.1234567890"];
    let public = pkcs11_tool(&[&token[..], &["-O"]].concat()).unwrap();
    assert!(public.contains("Certificate for PIV Authentication"), "{public}");
    assert!(public.contains("Public Key Object; EC"), "{public}");
    // Before login, only the card authentication keys are visible.
    assert!(public.contains("Private key for Card Authentication"), "{public}");
    assert!(!public.contains("Private key for PIV Authentication"), "{public}");

    let all = pkcs11_tool(&[&token[..], &["--login", "--pin", PIN, "-O"]].concat()).unwrap();
    assert!(all.contains("Private key for PIV Authentication"), "{all}");
    assert!(all.contains("Private key for Digital Signature"), "{all}");
    assert!(all.contains("always authenticate"), "{all}");

    let mechanisms = pkcs11_tool(&[&token[..], &["-M"]].concat()).unwrap();
    assert!(mechanisms.contains("ECDSA-SHA384"), "{mechanisms}");
    assert!(mechanisms.contains("ECDH1-DERIVE"), "{mechanisms}");
}

#[test]
fn reads_a_certificate() {
    let _turn = serial();
    let dir = work_dir();
    let out = dir.join("9a.der");
    let args = [
        "--token-label",
        "DOE.JANE.Q.1234567890",
        "--read-object",
        "--type",
        "cert",
        "--id",
        "9a",
        "--output-file",
        out.to_str().unwrap(),
    ];
    let Some(_) = pkcs11_tool(&args) else { return };
    assert_eq!(std::fs::read(&out).unwrap(), cards().dual.certificates[&0x9A]);
}

#[test]
fn signs_with_ecdsa() {
    use p384::ecdsa::signature::hazmat::PrehashVerifier;
    use p384::ecdsa::signature::Verifier;
    let _turn = serial();
    let dir = work_dir();
    let message = write(&dir, "message.txt", b"commit 1234");
    let signature = dir.join("ecdsa.sig");
    let token = ["--token-label", "DOE.JANE.Q.1234567890", "--login", "--pin", PIN];
    let key =
        p384::ecdsa::VerifyingKey::from_sec1_bytes(cards().dual.key(Slot::Authentication).encoded().unwrap()).unwrap();

    // ECDSA with SHA-384 in the module; raw r || s comes back.
    let sign = [
        "--sign",
        "--id",
        "9a",
        "-m",
        "ECDSA-SHA384",
        "--input-file",
        &message,
        "--output-file",
        signature.to_str().unwrap(),
    ];
    let Some(_) = pkcs11_tool(&[&token[..], &sign].concat()) else {
        return;
    };
    let raw = std::fs::read(&signature).unwrap();
    assert_eq!(raw.len(), 96);
    key.verify(b"commit 1234", &p384::ecdsa::Signature::from_slice(&raw).unwrap())
        .unwrap();

    // Plain ECDSA over a digest the caller made, DER as OpenSSL wants it.
    let digest = sha2::Sha384::digest(b"commit 1234");
    let hashed = write(&dir, "digest.bin", &digest);
    let sign = [
        "--sign",
        "--id",
        "9a",
        "-m",
        "ECDSA",
        "--signature-format",
        "openssl",
        "--input-file",
        &hashed,
        "--output-file",
        signature.to_str().unwrap(),
    ];
    pkcs11_tool(&[&token[..], &sign].concat()).unwrap();
    let der = std::fs::read(&signature).unwrap();
    key.verify_prehash(&digest, &p384::ecdsa::Signature::from_der(&der).unwrap())
        .unwrap();

    // 9C: pkcs11-tool sees CKA_ALWAYS_AUTHENTICATE and logs in again for
    // the key (CKU_CONTEXT_SPECIFIC).
    let sign = [
        "--sign",
        "--id",
        "9c",
        "-m",
        "ECDSA-SHA384",
        "--input-file",
        &message,
        "--output-file",
        signature.to_str().unwrap(),
    ];
    pkcs11_tool(&[&token[..], &sign].concat()).unwrap();
    let raw = std::fs::read(&signature).unwrap();
    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(cards().dual.key(Slot::Signature).encoded().unwrap()).unwrap();
    key.verify(b"commit 1234", &p384::ecdsa::Signature::from_slice(&raw).unwrap())
        .unwrap();
}

#[test]
fn signs_with_rsa_on_the_other_card() {
    let _turn = serial();
    let dir = work_dir();
    let message = write(&dir, "rsa-message.txt", b"logon challenge");
    let signature = dir.join("rsa.sig");
    let args = [
        "--token-label",
        "ROE.RICHARD.2345678901",
        "--login",
        "--pin",
        PIN,
        "--sign",
        "--id",
        "9a",
        "-m",
        "SHA256-RSA-PKCS",
        "--input-file",
        &message,
        "--output-file",
        signature.to_str().unwrap(),
    ];
    let Some(_) = pkcs11_tool(&args) else { return };
    let pqpiv_core::PublicKey::Rsa { modulus, exponent } = cards().classical.key(Slot::Authentication) else {
        panic!("RSA key expected")
    };
    let public = rsa::PublicKey::new(
        rsa::BoxedUint::from_be_slice_vartime(modulus),
        rsa::BoxedUint::from_be_slice_vartime(exponent),
    )
    .unwrap();
    public
        .verify(
            rsa::Pkcs1v15Sign::new::<sha2::Sha256>(),
            &sha2::Sha256::digest(b"logon challenge"),
            &std::fs::read(&signature).unwrap(),
        )
        .unwrap();
}
