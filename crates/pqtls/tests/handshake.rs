//! TLS 1.3 over TCP: ML-DSA-87 server certificate, ML-DSA-87 client
//! certificate whose key lives on the (simulated) card.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use pqpiv_core::consts::DEFAULT_MANAGEMENT_KEY;
use pqpiv_core::{Algorithm, PivApp, Slot, Storage, StorageError};
use pqpiv_host::PivClient;
use pqpiv_soft::SoftCrypto;
use pqpki::issue::{self, CardHolder};
use pqtls::rustls::pki_types::{CertificateDer, ServerName};
use pqtls::rustls::{ClientConnection, ServerConnection, StreamOwned};
use pqtls::{MlDsa87Signer, ServerVerifier, SoftwareSigner};

#[derive(Default)]
struct Mem(BTreeMap<u32, Vec<u8>>);
impl Storage for Mem {
    fn get(&self, k: u32) -> Option<Vec<u8>> {
        self.0.get(&k).cloned()
    }
    fn put(&mut self, k: u32, v: &[u8]) -> Result<(), StorageError> {
        self.0.insert(k, v.to_vec());
        Ok(())
    }
    fn remove(&mut self, k: u32) -> Result<(), StorageError> {
        self.0.remove(&k);
        Ok(())
    }
}

type Card = PivClient<PivApp<SoftCrypto, Mem>>;

struct CardSigner(Arc<Mutex<Card>>);
impl std::fmt::Debug for CardSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CardSigner")
    }
}

impl MlDsa87Signer for CardSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, pqtls::rustls::Error> {
        let mut card = self.0.lock().unwrap();
        card.sign(Slot::PqAuthentication, message)
            .map_err(|e| pqtls::rustls::Error::General(format!("card: {e}")))
    }
}

struct Pki {
    root: pqpki::Certificate,
    server: Arc<pqtls::rustls::sign::CertifiedKey>,
    card: Arc<Mutex<Card>>,
    card_chain: Vec<CertificateDer<'static>>,
}

fn der(cert: &pqpki::Certificate) -> CertificateDer<'static> {
    CertificateDer::from(pqpki::store::cert_to_der(cert).unwrap())
}

fn setup() -> Pki {
    let (root_key, root) = issue::new_root("Test Root", 30).unwrap();
    let (sw_key, sw) = issue::new_intermediate((&root_key, &root), "Test SW CA", 30).unwrap();
    let (id_key, id) = issue::new_intermediate((&root_key, &root), "Test ID CA", 30).unwrap();
    let (server_key, server_cert) =
        issue::issue_server_cert((&sw_key, &sw), &["idp.safecac.test".into()], &[], 30).unwrap();
    let server = pqtls::certified_key(
        vec![der(&server_cert), der(&sw)],
        Arc::new(SoftwareSigner::new(server_key.to_seed().into())),
    );

    let mut card = PivClient::select(PivApp::new(SoftCrypto, Mem::default())).unwrap();
    card.authenticate_admin(&DEFAULT_MANAGEMENT_KEY).unwrap();
    let public = card.generate_key(Slot::PqAuthentication, Algorithm::MlDsa87).unwrap();
    let public = public.encoded().unwrap().to_vec();
    let holder = CardHolder {
        surname: "DOE".into(),
        given_name: "JOHN".into(),
        middle_name: None,
        edipi: "1234567890".into(),
        email: None,
    };
    let leaf = issue::issue_authentication_cert((&id_key, &id), &holder, &public, 30).unwrap();
    card.put_certificate(Slot::PqAuthentication, &pqpki::store::cert_to_der(&leaf).unwrap())
        .unwrap();
    card.verify_pin("123456").unwrap();
    Pki {
        root,
        server,
        card: Arc::new(Mutex::new(card)),
        card_chain: vec![der(&leaf), der(&id)],
    }
}

/// Serve one connection: report the client's certificate subject and the
/// negotiated parameters, or the handshake error.
fn serve_once(pki: &Pki) -> (u16, thread::JoinHandle<Result<String, String>>) {
    let config = Arc::new(pqtls::server_config(pki.server.clone(), std::slice::from_ref(&pki.root)).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), sock);
        let mut line = String::new();
        BufReader::new(&mut tls)
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        let peer = tls.conn.peer_certificates().map(|c| c.len()).unwrap_or(0);
        let summary = format!("{} peer-certs={peer}", pqtls::describe(&tls.conn));
        tls.write_all(format!("{summary}\n").as_bytes())
            .map_err(|e| e.to_string())?;
        tls.conn.send_close_notify();
        let _ = tls.flush();
        Ok(summary)
    });
    (port, handle)
}

fn connect(pki: &Pki, port: u16, name: &str, chain: Vec<CertificateDer<'static>>) -> Result<String, String> {
    let verifier = ServerVerifier::new(vec![pki.root.clone()], vec![]);
    let key = pqtls::certified_key(chain, Arc::new(CardSigner(pki.card.clone())));
    let config = Arc::new(pqtls::client_config(verifier, key).unwrap());
    let conn = ClientConnection::new(config, ServerName::try_from(name.to_owned()).unwrap()).unwrap();
    let mut tls = StreamOwned::new(conn, TcpStream::connect(("127.0.0.1", port)).unwrap());
    tls.write_all(b"hello\n").map_err(|e| e.to_string())?;
    let mut line = String::new();
    BufReader::new(&mut tls)
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line.trim().to_owned())
}

#[test]
fn card_authenticates_over_post_quantum_tls() {
    let pki = setup();
    let (port, server) = serve_once(&pki);
    let reply = connect(&pki, port, "idp.safecac.test", pki.card_chain.clone()).unwrap();
    assert_eq!(reply, "TLSv1_3 MLKEM1024 TLS13_AES_256_GCM_SHA384 peer-certs=2");
    assert_eq!(server.join().unwrap().unwrap(), reply);
}

#[test]
fn a_certificate_for_another_key_fails_the_handshake() {
    let pki = setup();
    // A certificate that names a different ML-DSA-87 key than the card's.
    let (root_key, root) = issue::new_root("Other", 30).unwrap();
    let holder = CardHolder {
        surname: "X".into(),
        given_name: "Y".into(),
        middle_name: None,
        edipi: "0000000001".into(),
        email: None,
    };
    let other_public = pqpiv_soft::mldsa87_public(&[9u8; 32]);
    let wrong = issue::issue_authentication_cert((&root_key, &root), &holder, &other_public, 30).unwrap();
    let (port, server) = serve_once(&pki);
    assert!(connect(&pki, port, "idp.safecac.test", vec![der(&wrong)]).is_err());
    let err = server.join().unwrap().unwrap_err();
    assert!(err.contains("BadSignature"), "{err}");
}

#[test]
fn the_client_refuses_a_server_name_the_certificate_does_not_carry() {
    let pki = setup();
    let (port, _server) = serve_once(&pki);
    let err = connect(&pki, port, "evil.test", pki.card_chain.clone()).unwrap_err();
    assert!(err.contains("NotValidForName"), "{err}");
}

#[test]
fn no_signature_without_the_pin() {
    let pki = setup();
    pki.card.lock().unwrap().reset_pin_status().unwrap();
    let (port, server) = serve_once(&pki);
    let err = connect(&pki, port, "idp.safecac.test", pki.card_chain.clone()).unwrap_err();
    assert!(err.contains("card returned status 6982"), "{err}");
    assert!(server.join().unwrap().is_err());
}

/// The card's classical key in 9A, through GENERAL AUTHENTICATE: ECDSA
/// over the digest pqtls computed, or the raw RSA operation over the PSS
/// block it built.
struct ClassicalCard {
    card: Arc<Mutex<Card>>,
    algorithm: Algorithm,
}

impl std::fmt::Debug for ClassicalCard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ClassicalCard({})", self.algorithm.name())
    }
}

impl pqtls::ClassicalCardKey for ClassicalCard {
    fn private_operation(&self, input: &[u8]) -> Result<Vec<u8>, pqtls::rustls::Error> {
        let mut card = self.card.lock().unwrap();
        let result = if self.algorithm.is_rsa() {
            card.rsa_private(Slot::Authentication, self.algorithm, input)
        } else {
            card.sign_prehash(Slot::Authentication, self.algorithm, input)
        };
        result.map_err(|e| pqtls::rustls::Error::General(format!("card: {e}")))
    }
}

/// A 9A key of `algorithm` on the test card, certified by a classical CA.
fn classical_key(pki: &Pki, algorithm: Algorithm) -> (Vec<CertificateDer<'static>>, Arc<ClassicalCard>) {
    let (ca_key, ca) = issue::new_classical_root("Test Classical Root", 30).unwrap();
    let holder = CardHolder {
        surname: "DOE".into(),
        given_name: "JANE".into(),
        middle_name: None,
        edipi: "1234567891".into(),
        email: None,
    };
    let public = {
        let mut card = pki.card.lock().unwrap();
        card.authenticate_admin(&DEFAULT_MANAGEMENT_KEY).unwrap();
        card.generate_key(Slot::Authentication, algorithm).unwrap()
    };
    let leaf = issue::issue_card_cert(
        issue::Issuer::Classical(&ca_key, &ca),
        &holder,
        Slot::Authentication,
        algorithm,
        &public,
        30,
    )
    .unwrap();
    let signer = Arc::new(ClassicalCard {
        card: pki.card.clone(),
        algorithm,
    });
    (vec![der(&leaf)], signer)
}

fn connect_classical(pki: &Pki, port: u16, key: Arc<pqtls::rustls::sign::CertifiedKey>) -> Result<String, String> {
    let verifier = ServerVerifier::new(vec![pki.root.clone()], vec![]);
    let config = Arc::new(pqtls::client_config(verifier, key).unwrap());
    let conn = ClientConnection::new(config, ServerName::try_from("idp.safecac.test").unwrap()).unwrap();
    let mut tls = StreamOwned::new(conn, TcpStream::connect(("127.0.0.1", port)).unwrap());
    tls.write_all(b"hello\n").map_err(|e| e.to_string())?;
    let mut line = String::new();
    BufReader::new(&mut tls)
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line.trim().to_owned())
}

#[test]
fn a_classical_card_key_signs_the_post_quantum_handshake() {
    let pki = setup();
    for algorithm in [Algorithm::EccP384, Algorithm::EccP256, Algorithm::Rsa2048] {
        let (chain, signer) = classical_key(&pki, algorithm);
        let key = pqtls::classical_certified_key(chain, signer).unwrap();
        pki.card.lock().unwrap().verify_pin("123456").unwrap();
        let (port, server) = serve_once(&pki);
        let reply = connect_classical(&pki, port, key).unwrap_or_else(|e| panic!("{}: {e}", algorithm.name()));
        // The key exchange is still ML-KEM-1024.
        assert_eq!(reply, "TLSv1_3 MLKEM1024 TLS13_AES_256_GCM_SHA384 peer-certs=1");
        assert_eq!(server.join().unwrap().unwrap(), reply);
    }
}

#[test]
fn a_classical_certificate_for_another_key_fails_the_handshake() {
    let pki = setup();
    let (chain, _) = classical_key(&pki, Algorithm::EccP384);
    // The card's 9A key is replaced, so the certificate names a key the card
    // no longer has.
    let (_, signer) = classical_key(&pki, Algorithm::EccP384);
    let key = pqtls::classical_certified_key(chain, signer).unwrap();
    pki.card.lock().unwrap().verify_pin("123456").unwrap();
    let (port, server) = serve_once(&pki);
    assert!(connect_classical(&pki, port, key).is_err());
    let err = server.join().unwrap().unwrap_err();
    assert!(err.contains("BadSignature"), "{err}");
}

#[test]
fn pss_blocks_verify_as_rsa_pss_signatures() {
    let pki = setup();
    let mut card = pki.card.lock().unwrap();
    card.authenticate_admin(&DEFAULT_MANAGEMENT_KEY).unwrap();
    let pqpiv_core::PublicKey::Rsa { modulus, exponent } =
        card.generate_key(Slot::Authentication, Algorithm::Rsa2048).unwrap()
    else {
        panic!("RSA key")
    };
    let public = rsa::PublicKey::new(
        rsa::BoxedUint::from_be_slice_vartime(&modulus),
        rsa::BoxedUint::from_be_slice_vartime(&exponent),
    )
    .unwrap();
    card.verify_pin("123456").unwrap();
    for message in [&b""[..], b"TLS 1.3, client CertificateVerify"] {
        let block = pqtls::pss_block::<sha2::Sha384>(message, 2048).unwrap();
        assert_eq!(block.len(), 256);
        let signature = card
            .rsa_private(Slot::Authentication, Algorithm::Rsa2048, &block)
            .unwrap();
        // Salt as long as the hash, as TLS 1.3 asks.
        public.pss_verify::<sha2::Sha384>(message, &signature).unwrap();
    }
    // A modulus of 2047 bits encodes into 255 bytes and is padded to 256.
    let em = pqtls::emsa_pss_encode::<sha2::Sha256>(b"m", 2046, &[7; 32]).unwrap();
    assert_eq!((em.len(), em[0] & 0xC0, *em.last().unwrap()), (256, 0, 0xBC));
    assert!(pqtls::emsa_pss_encode::<sha2::Sha512>(b"m", 1000, &[7; 64]).is_err());
}

#[test]
fn a_2047_bit_modulus_is_an_rsa_2048_key() {
    // A card that made a 2048-bit key whose modulus has its top bit clear,
    // as a Taglio PIVKey C915 did: 256 bytes, 2047 bits.
    let (ca_key, ca) = issue::new_classical_root("Test Classical Root", 30).unwrap();
    let holder = CardHolder {
        surname: "DOE".into(),
        given_name: "JANE".into(),
        middle_name: None,
        edipi: "1234567891".into(),
        email: None,
    };
    let public = pqpiv_core::PublicKey::Rsa {
        modulus: vec![0x7F; 256],
        exponent: vec![0x01, 0x00, 0x01],
    };
    let leaf = issue::issue_card_cert(
        issue::Issuer::Classical(&ca_key, &ca),
        &holder,
        Slot::Authentication,
        Algorithm::Rsa2048,
        &public,
        30,
    )
    .unwrap();
    let kind = pqtls::ClassicalKeyType::of_certificate(&der(&leaf)).unwrap();
    assert_eq!(kind, pqtls::ClassicalKeyType::Rsa { modulus_bits: 2047 });
    assert_eq!(kind.name(), "RSA 2048");
}
