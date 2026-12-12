//! The provider talking to pqpiv-sim over TCP, the way the Windows build
//! does with the `simulator` feature and SAFECAC_KSP_SIMULATOR set.

mod common;

use std::net::TcpListener;

use common::{holder, Prompt};
use pqksp::card::{Readers, SimulatorReaders};
use pqksp::provider::{property, SignPadding};
use pqksp::Ksp;
use pqpiv_core::consts::DEFAULT_MANAGEMENT_KEY;
use pqpiv_core::{Algorithm, Slot};
use pqpiv_host::PivClient;
use pqpki::issue::{self, Issuer};

#[test]
fn signs_with_a_simulated_card_over_tcp() {
    // Personalise a simulator card: one ML-DSA-87 key in BA with a certificate.
    let root = issue::new_root("Sim Root", 1).unwrap();
    let ca = issue::new_intermediate((&root.0, &root.1), "Sim ID CA", 1).unwrap();
    let mut client = PivClient::select(pqpiv_sim::open_card(None).unwrap()).unwrap();
    client.authenticate_admin(&DEFAULT_MANAGEMENT_KEY).unwrap();
    let public = client.generate_key(Slot::PqAuthentication, Algorithm::MlDsa87).unwrap();
    let cert = issue::issue_card_cert(
        Issuer::PostQuantum(&ca.0, &ca.1),
        &holder("SIM"),
        Slot::PqAuthentication,
        Algorithm::MlDsa87,
        &public,
        1,
    )
    .unwrap();
    client
        .put_certificate(Slot::PqAuthentication, &pqpki::store::cert_to_der(&cert).unwrap())
        .unwrap();
    let card = client.into_transport();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || pqpiv_sim::listen(card, listener, false));

    let readers = SimulatorReaders::new(addr.clone());
    assert!(!readers.keep_open(), "the simulator serves one connection at a time");
    let prompt = Prompt::default();
    prompt.answer(Some("123456"));
    let ksp = Ksp::new(Box::new(readers), Box::new(prompt.clone()));

    let keys = ksp.enum_keys(None).unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].0, format!("SafeCAC simulator {addr}"));
    let key = ksp.open_key(None, &keys[0].1.name(), 0).unwrap();
    let card_key = key.card().unwrap();
    // Each operation opens its own connection, so two in a row must both work.
    for message in [&b"first"[..], b"second"] {
        let signature = ksp.sign(None, card_key, &SignPadding::None, message, 0).unwrap();
        assert!(pqpiv_soft::mldsa87_verify(
            public.encoded().unwrap(),
            message,
            &signature
        ));
    }
    assert_eq!(prompt.asked(), 1);
    let group = ksp.key_property(&key, property::ALGORITHM_GROUP).unwrap();
    assert_eq!(common::wide_string(&group), "MLDSA");
}
