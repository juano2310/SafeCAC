//! The simulator over real sockets, in both vpcd roles, with state on disk.

use std::net::{TcpListener, TcpStream};
use std::thread;

use pqpiv_core::consts::DEFAULT_MANAGEMENT_KEY;
use pqpiv_core::{Algorithm, Slot};
use pqpiv_host::vpcd::{read_frame, write_frame, VpcdReader, CTRL_ATR, CTRL_POWER_ON};
use pqpiv_host::PivClient;
use pqpiv_soft::mldsa87_verify;

fn temp_state(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("pqpiv-sim-{name}-{}.bin", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

#[test]
fn listening_card_keeps_keys_across_restarts_but_not_the_pin_status() {
    let state = temp_state("listen");
    let start = |state: &std::path::Path| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let card = pqpiv_sim::open_card(Some(state)).unwrap();
        thread::spawn(move || pqpiv_sim::listen(card, listener, false));
        addr
    };

    let addr = start(&state);
    let mut reader = VpcdReader::connect(addr).unwrap();
    assert_eq!(reader.atr().unwrap(), pqpiv_sim::atr());
    let mut card = PivClient::select(reader).unwrap();
    card.authenticate_admin(&DEFAULT_MANAGEMENT_KEY).unwrap();
    let public = card.generate_key(Slot::PqAuthentication, Algorithm::MlDsa87).unwrap();
    let public = public.encoded().unwrap().to_vec();
    card.verify_pin("123456").unwrap();
    drop(card);

    // A second simulator process on the same file: same key, PIN needed again.
    let addr = start(&state);
    let mut card = PivClient::select(VpcdReader::connect(addr).unwrap()).unwrap();
    assert!(card.sign(Slot::PqAuthentication, b"m").is_err());
    card.verify_pin("123456").unwrap();
    let signature = card.sign(Slot::PqAuthentication, b"m").unwrap();
    assert!(mldsa87_verify(&public, b"m", &signature));
    let _ = std::fs::remove_file(&state);
}

#[test]
fn card_connects_out_to_a_vpcd_style_reader() {
    // Play vpcd: listen, let the card connect, then drive it.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let card = pqpiv_sim::open_card(None).unwrap();
    thread::spawn(move || pqpiv_sim::connect_vpcd(card, &addr, false));
    let (mut stream, _): (TcpStream, _) = listener.accept().unwrap();
    write_frame(&mut stream, &[CTRL_POWER_ON]).unwrap();
    write_frame(&mut stream, &[CTRL_ATR]).unwrap();
    assert_eq!(read_frame(&mut stream).unwrap().unwrap(), pqpiv_sim::atr());
    let mut select = vec![0x00, 0xA4, 0x04, 0x00, 0x0B];
    select.extend(pqpiv_core::consts::PIV_AID);
    write_frame(&mut stream, &select).unwrap();
    let response = read_frame(&mut stream).unwrap().unwrap();
    assert_eq!(&response[response.len() - 2..], [0x90, 0x00]);
}
