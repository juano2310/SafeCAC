//! Issuance, chain validation and identity extraction.

use std::time::Duration;

use pqpiv_core::{Algorithm, Crypto};
use pqpiv_soft::SoftCrypto;
use pqpki::issue::{self, CardHolder};
use pqpki::{extract_identity, oids, validate, validate_chain};

const YEAR: Duration = Duration::from_secs(365 * 86_400);

fn holder() -> CardHolder {
    CardHolder {
        surname: "DOE".into(),
        given_name: "JOHN".into(),
        middle_name: Some("Q".into()),
        edipi: "1234567890".into(),
        email: Some("john.doe@safecac.test".into()),
    }
}

/// A key pair as the card would hold it, and the raw public key it reports.
fn card_key() -> Vec<u8> {
    SoftCrypto
        .generate(Algorithm::MlDsa87)
        .unwrap()
        .public
        .encoded()
        .unwrap()
        .to_vec()
}

#[test]
fn card_certificate_validates_to_the_root_and_names_the_holder() {
    let (root_key, root) = issue::new_root("SafeCAC Demo Root CA", 3650).unwrap();
    let (ca_key, ca) = issue::new_intermediate((&root_key, &root), "SafeCAC Demo ID CA-1", 1825).unwrap();
    let leaf = issue::issue_authentication_cert((&ca_key, &ca), &holder(), &card_key(), 365).unwrap();

    let path = validate_chain(
        &leaf,
        std::slice::from_ref(&ca),
        std::slice::from_ref(&root),
        validate::now(),
        &[oids::EKU_CLIENT_AUTH],
    )
    .unwrap();
    assert_eq!(path.len(), 3);

    let id = extract_identity(&leaf).unwrap();
    assert_eq!(id.edipi, "1234567890");
    assert_eq!(id.cn, "DOE.JOHN.Q.1234567890");
    assert_eq!(
        (
            id.surname.as_deref(),
            id.given_name.as_deref(),
            id.middle_name.as_deref()
        ),
        (Some("DOE"), Some("JOHN"), Some("Q"))
    );
    assert_eq!(id.upn.as_deref(), Some("1234567890@mil"));
    assert_eq!(id.email.as_deref(), Some("john.doe@safecac.test"));
    assert!(
        id.subject_dn.starts_with("CN=DOE.JOHN.Q.1234567890,"),
        "{}",
        id.subject_dn
    );
    assert!(id.issuer_dn.starts_with("CN=SafeCAC Demo ID CA-1,"), "{}", id.issuer_dn);

    // Sizes the hardware plan budgets for.
    let der = pqpki::store::cert_to_der(&leaf).unwrap();
    assert!(
        (7_000..8_500).contains(&der.len()),
        "leaf certificate is {} bytes",
        der.len()
    );
}

#[test]
fn refusals_carry_stable_reasons() {
    let (root_key, root) = issue::new_root("SafeCAC Demo Root CA", 3650).unwrap();
    let (ca_key, ca) = issue::new_intermediate((&root_key, &root), "SafeCAC Demo ID CA-1", 1825).unwrap();
    let leaf = issue::issue_authentication_cert((&ca_key, &ca), &holder(), &card_key(), 365).unwrap();
    let now = validate::now();
    let reason = |r: Result<Vec<pqpki::Certificate>, pqpki::ValidationError>| r.unwrap_err().reason;

    assert_eq!(
        reason(validate_chain(&leaf, std::slice::from_ref(&ca), &[], now, &[])),
        "no_trust_anchors"
    );
    let (_, other_root) = issue::new_root("Someone Else Root CA", 3650).unwrap();
    assert_eq!(
        reason(validate_chain(
            &leaf,
            std::slice::from_ref(&ca),
            &[other_root],
            now,
            &[]
        )),
        "untrusted_chain"
    );
    assert_eq!(
        reason(validate_chain(&leaf, &[], std::slice::from_ref(&root), now, &[])),
        "untrusted_chain"
    );
    assert_eq!(
        reason(validate_chain(
            &leaf,
            std::slice::from_ref(&ca),
            std::slice::from_ref(&root),
            now + 2 * YEAR,
            &[]
        )),
        "certificate_expired"
    );
    assert_eq!(
        reason(validate_chain(
            &leaf,
            std::slice::from_ref(&ca),
            std::slice::from_ref(&root),
            now - YEAR,
            &[]
        )),
        "certificate_not_yet_valid"
    );
    assert_eq!(
        reason(validate_chain(&ca, &[], std::slice::from_ref(&root), now, &[])),
        "leaf_is_ca"
    );

    // The key management certificate holds an ML-KEM key and no clientAuth.
    let kem = SoftCrypto.generate(Algorithm::MlKem1024).unwrap().public;
    let km = issue::issue_key_management_cert((&ca_key, &ca), &holder(), kem.encoded().unwrap(), 365).unwrap();
    assert_eq!(
        reason(validate_chain(
            &km,
            std::slice::from_ref(&ca),
            std::slice::from_ref(&root),
            now,
            &[oids::EKU_CLIENT_AUTH]
        )),
        "missing_eku"
    );
    assert_eq!(
        reason(validate_chain(
            &km,
            std::slice::from_ref(&ca),
            std::slice::from_ref(&root),
            now,
            &[]
        )),
        "unsupported_algorithm"
    );

    // One flipped bit in the issuer's signature breaks the chain.
    let mut der = pqpki::store::cert_to_der(&leaf).unwrap();
    let at = der.len() - 100;
    der[at] ^= 0x01;
    let tampered = pqpki::store::cert_from_der(&der).unwrap();
    assert_eq!(
        reason(validate_chain(
            &tampered,
            std::slice::from_ref(&ca),
            std::slice::from_ref(&root),
            now,
            &[]
        )),
        "untrusted_chain"
    );

    // An issuing CA with pathLen 0 cannot sit above another CA.
    let (sub_key, sub) = issue::new_intermediate((&ca_key, &ca), "Rogue Sub CA", 365).unwrap();
    let rogue = issue::issue_authentication_cert((&sub_key, &sub), &holder(), &card_key(), 365).unwrap();
    assert_eq!(
        reason(validate_chain(
            &rogue,
            &[sub, ca.clone()],
            std::slice::from_ref(&root),
            now,
            &[]
        )),
        "untrusted_chain"
    );
}

#[test]
fn holder_names_are_checked_and_edipi_must_agree() {
    let (root_key, root) = issue::new_root("SafeCAC Demo Root CA", 3650).unwrap();
    let mut bad = holder();
    bad.edipi = "12345".into();
    assert!(issue::issue_authentication_cert((&root_key, &root), &bad, &card_key(), 1).is_err());
    let mut bad = holder();
    bad.surname = "DOE,O=Evil".into();
    assert!(issue::issue_authentication_cert((&root_key, &root), &bad, &card_key(), 1).is_err());
}

#[test]
fn server_certificate_names_its_hosts_and_keys_round_trip_through_pem() {
    let (root_key, root) = issue::new_root("SafeCAC Demo Root CA", 3650).unwrap();
    let (key, cert) = issue::issue_server_cert(
        (&root_key, &root),
        &["idp.safecac.test".into(), "localhost".into()],
        &["127.0.0.1".parse().unwrap()],
        30,
    )
    .unwrap();
    assert!(validate::matches_host(&cert, "idp.safecac.test"));
    assert!(validate::matches_host(&cert, "LOCALHOST"));
    assert!(validate::matches_host(&cert, "127.0.0.1"));
    assert!(!validate::matches_host(&cert, "evil.test"));
    validate_chain(
        &cert,
        &[],
        std::slice::from_ref(&root),
        validate::now(),
        &[oids::EKU_SERVER_AUTH],
    )
    .unwrap();

    let dir = std::env::temp_dir().join(format!("pqpki-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    pqpki::store::write_mldsa_key(&dir.join("k.pem"), &key).unwrap();
    pqpki::store::write_certs(&dir.join("c.pem"), &[&cert, &root]).unwrap();
    let back = pqpki::store::read_mldsa_key(&dir.join("k.pem")).unwrap();
    assert_eq!(back.to_seed(), key.to_seed());
    assert_eq!(pqpki::store::read_certs(&dir.join("c.pem")).unwrap().len(), 2);

    let (rsa_key, rsa_cert) = issue::new_saml_signing_pair("SafeCAC Demo SAML Signing", 2048, 30).unwrap();
    pqpki::store::write_rsa_key(&dir.join("r.pem"), &rsa_key).unwrap();
    assert_eq!(pqpki::store::read_rsa_key(&dir.join("r.pem")).unwrap(), rsa_key);
    assert_eq!(rsa_cert.signature_algorithm().oid.to_string(), "1.2.840.113549.1.1.11");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The classical stack: an ECDSA P-384 hierarchy over classical card keys,
/// validated without any post-quantum algorithm, and never mixed with the
/// post-quantum stack in either direction.
#[test]
fn classical_chain_validates_alone_and_stacks_never_mix() {
    use pqpiv_core::Slot;
    use pqpki::issue::Issuer;
    use pqpki::validate_classical_chain;

    let reason = |r: Result<Vec<pqpki::Certificate>, pqpki::ValidationError>| r.unwrap_err().reason;
    let (root_key, root) = issue::new_classical_root("SafeCAC Demo Classical Root CA", 3650).unwrap();
    let (ca_key, ca) =
        issue::new_classical_intermediate((&root_key, &root), "SafeCAC Demo Classical ID CA-1", 1825).unwrap();
    let now = validate::now();
    for alg in [Algorithm::EccP384, Algorithm::EccP256, Algorithm::Rsa2048] {
        let public = SoftCrypto.generate(alg).unwrap().public;
        let leaf = issue::issue_card_cert(
            Issuer::Classical(&ca_key, &ca),
            &holder(),
            Slot::Authentication,
            alg,
            &public,
            365,
        )
        .unwrap();
        let path = validate_classical_chain(
            &leaf,
            std::slice::from_ref(&ca),
            std::slice::from_ref(&root),
            now,
            &[oids::EKU_CLIENT_AUTH, oids::EKU_SMARTCARD_LOGON],
        )
        .unwrap();
        assert_eq!(path.len(), 3, "{alg:?}");
        assert_eq!(extract_identity(&leaf).unwrap().edipi, "1234567890");
        // The post-quantum validator refuses a classical chain outright.
        assert_eq!(
            reason(validate_chain(
                &leaf,
                std::slice::from_ref(&ca),
                std::slice::from_ref(&root),
                now,
                &[]
            )),
            "unsupported_algorithm"
        );
    }

    // And the classical validator refuses an ML-DSA chain.
    let (pq_root_key, pq_root) = issue::new_root("SafeCAC Demo Root CA", 3650).unwrap();
    let (pq_ca_key, pq_ca) = issue::new_intermediate((&pq_root_key, &pq_root), "SafeCAC Demo ID CA-1", 1825).unwrap();
    let pq_leaf = issue::issue_authentication_cert((&pq_ca_key, &pq_ca), &holder(), &card_key(), 365).unwrap();
    assert_eq!(
        reason(validate_classical_chain(
            &pq_leaf,
            std::slice::from_ref(&pq_ca),
            std::slice::from_ref(&pq_root),
            now,
            &[]
        )),
        "unsupported_algorithm"
    );
    // A classical CA cannot certify a post-quantum slot, nor the reverse.
    let ecc = SoftCrypto.generate(Algorithm::EccP384).unwrap().public;
    assert!(issue::issue_card_cert(
        Issuer::PostQuantum(&pq_ca_key, &pq_ca),
        &holder(),
        Slot::Authentication,
        Algorithm::EccP384,
        &ecc,
        365
    )
    .is_err());
    // The signature certificate is for mail and documents, not for signing in.
    let sig = issue::issue_card_cert(
        Issuer::Classical(&ca_key, &ca),
        &holder(),
        Slot::Signature,
        Algorithm::EccP384,
        &ecc,
        365,
    )
    .unwrap();
    assert_eq!(
        reason(validate_classical_chain(
            &sig,
            std::slice::from_ref(&ca),
            std::slice::from_ref(&root),
            now,
            &[oids::EKU_CLIENT_AUTH]
        )),
        "missing_eku"
    );
}
