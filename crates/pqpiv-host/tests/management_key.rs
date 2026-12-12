//! Card management key authentication against scripted cards: one that
//! hands out challenges (external authentication), one that only does
//! mutual authentication, and one that answers the client's challenge
//! wrongly. Each counts the tries that used a key, since real cards do and
//! some lock for good.

use std::io;

use pqpiv_core::tlv;
use pqpiv_host::{ApduMode, CardError, ManagementKey, PivClient, Transport};

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    External,
    MutualOnly,
    /// Mutual, but its answer to the client's challenge is wrong.
    Liar,
}

struct ScriptedCard {
    key: ManagementKey,
    mode: Mode,
    challenge: Vec<u8>,
    witness: Vec<u8>,
    /// Commands that carried something derived from the key.
    tries: u32,
    authenticated: bool,
}

impl ScriptedCard {
    fn new(key: ManagementKey, mode: Mode) -> Self {
        let len = key.block_len();
        Self {
            key,
            mode,
            challenge: (1..=len as u8).collect(),
            witness: (0x40..0x40 + len as u8).collect(),
            tries: 0,
            authenticated: false,
        }
    }

    fn cipher(&self, block: &[u8], encrypt: bool) -> Vec<u8> {
        let mut out = block.to_vec();
        match &self.key {
            ManagementKey::Tdes(k) => pqpiv_soft::tdes_block(k, (&mut out[..]).try_into().unwrap(), encrypt),
            ManagementKey::Aes128(k) => pqpiv_soft::aes_block(k, (&mut out[..]).try_into().unwrap(), encrypt).unwrap(),
            ManagementKey::Aes192(k) => pqpiv_soft::aes_block(k, (&mut out[..]).try_into().unwrap(), encrypt).unwrap(),
            ManagementKey::Aes256(k) => pqpiv_soft::aes_block(k, (&mut out[..]).try_into().unwrap(), encrypt).unwrap(),
        }
        out
    }

    fn answer(&mut self, apdu: &[u8]) -> Vec<u8> {
        let (ins, p1, p2) = (apdu[1], apdu[2], apdu[3]);
        if ins == 0xA4 {
            return vec![0x90, 0x00];
        }
        if ins != 0x87 || p2 != 0x9B {
            return vec![0x6D, 0x00];
        }
        if p1 != self.key.algorithm() {
            return vec![0x6A, 0x86];
        }
        let data = &apdu[5..5 + apdu[4] as usize];
        let template = tlv::read(data).unwrap().value;
        let witness = tlv::find(template, 0x80);
        let challenge = tlv::find(template, 0x81);
        let response = tlv::find(template, 0x82);
        let reply = |tag: u32, value: &[u8]| {
            let mut out = tlv::encode(0x7C, &tlv::encode(tag, value));
            out.extend_from_slice(&[0x90, 0x00]);
            out
        };
        match (witness, challenge, response) {
            // Asked for a challenge.
            (None, Some([]), None) if self.mode == Mode::External => reply(0x81, &self.challenge.clone()),
            (None, Some([]), None) => vec![0x6A, 0x80],
            // The client's answer to our challenge.
            (None, None, Some(answer)) if self.mode == Mode::External => {
                self.tries += 1;
                if answer == self.cipher(&self.challenge, true) {
                    self.authenticated = true;
                    vec![0x90, 0x00]
                } else {
                    vec![0x69, 0x82]
                }
            }
            // Asked for a witness.
            (Some([]), None, None) if self.mode != Mode::External => reply(0x80, &self.cipher(&self.witness, true)),
            // The decrypted witness and the client's challenge.
            (Some(witness), Some(theirs), None) if self.mode != Mode::External => {
                self.tries += 1;
                if witness != self.witness.as_slice() {
                    return vec![0x69, 0x82];
                }
                self.authenticated = true;
                let mut answer = self.cipher(theirs, true);
                if self.mode == Mode::Liar {
                    answer[0] ^= 1;
                }
                reply(0x82, &answer)
            }
            _ => vec![0x6A, 0x80],
        }
    }
}

impl Transport for &mut ScriptedCard {
    fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        Ok(self.answer(command))
    }
}

fn tdes(byte: u8) -> ManagementKey {
    ManagementKey::Tdes([byte; 24])
}

fn authenticate(card: &mut ScriptedCard, key: &ManagementKey) -> Result<(), CardError> {
    PivClient::select_with(card, ApduMode::Short)?.authenticate_management(key)
}

#[test]
fn external_authentication_with_triple_des_and_aes() {
    for key in [
        tdes(0x00),
        ManagementKey::Aes128([7; 16]),
        ManagementKey::Aes192([8; 24]),
        ManagementKey::Aes256([9; 32]),
    ] {
        let mut card = ScriptedCard::new(key.clone(), Mode::External);
        authenticate(&mut card, &key).unwrap();
        assert!(card.authenticated);
        assert_eq!(card.tries, 1, "{key:?}");
    }
}

#[test]
fn a_wrong_key_is_tried_once() {
    // Not 0x01: DES ignores each key byte's low (parity) bit, so that is
    // the same key.
    let mut card = ScriptedCard::new(tdes(0x00), Mode::External);
    let refused = authenticate(&mut card, &tdes(0x10)).unwrap_err();
    assert!(matches!(refused, CardError::Status(0x6982)), "{refused}");
    assert_eq!(card.tries, 1);
    assert!(!card.authenticated);

    let mut card = ScriptedCard::new(tdes(0x00), Mode::MutualOnly);
    let refused = authenticate(&mut card, &tdes(0x10)).unwrap_err();
    assert!(matches!(refused, CardError::Status(0x6982)), "{refused}");
    assert_eq!(card.tries, 1);
}

#[test]
fn a_card_without_challenges_gets_mutual_authentication() {
    let key = tdes(0x00);
    let mut card = ScriptedCard::new(key.clone(), Mode::MutualOnly);
    authenticate(&mut card, &key).unwrap();
    assert!(card.authenticated);
    assert_eq!(card.tries, 1);

    let key = ManagementKey::Aes192([3; 24]);
    let mut card = ScriptedCard::new(key.clone(), Mode::MutualOnly);
    authenticate(&mut card, &key).unwrap();
    assert_eq!(card.tries, 1);
}

#[test]
fn a_card_must_answer_the_clients_challenge() {
    let key = tdes(0x00);
    let mut card = ScriptedCard::new(key.clone(), Mode::Liar);
    assert!(matches!(
        authenticate(&mut card, &key),
        Err(CardError::CardNotAuthenticated)
    ));
}

#[test]
fn the_wrong_algorithm_spends_no_try() {
    let mut card = ScriptedCard::new(tdes(0x00), Mode::External);
    let refused = authenticate(&mut card, &ManagementKey::Aes192([0; 24])).unwrap_err();
    assert!(matches!(refused, CardError::Status(0x6A86)), "{refused}");
    assert_eq!(card.tries, 0);
}

#[test]
fn keys_are_built_from_their_length_and_never_printed() {
    assert_eq!(ManagementKey::new(0x03, &[0; 24]), Some(tdes(0)));
    assert_eq!(ManagementKey::new(0x0A, &[0; 24]), Some(ManagementKey::Aes192([0; 24])));
    assert_eq!(ManagementKey::new(0x03, &[0; 16]), None);
    assert_eq!(ManagementKey::new(0x07, &[0; 24]), None);
    assert_eq!(format!("{:?}", tdes(0x42)), "ManagementKey(3DES)");
}

/// A scripted card that knows Triple DES only by SP 800-78's earlier
/// identifier, 00, as some older cards do: it refuses 03 with 6A86.
struct LegacyCard(ScriptedCard);

impl Transport for &mut LegacyCard {
    fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        let mut command = command.to_vec();
        if command[1] == 0x87 {
            match command[2] {
                0x00 => command[2] = self.0.key.algorithm(),
                _ => return Ok(vec![0x6A, 0x86]),
            }
        }
        Ok(self.0.answer(&command))
    }
}

#[test]
fn triple_des_under_the_older_identifier() {
    for mode in [Mode::External, Mode::MutualOnly] {
        let mut card = LegacyCard(ScriptedCard::new(tdes(0x00), mode));
        PivClient::select_with(&mut card, ApduMode::Short)
            .unwrap()
            .authenticate_management(&tdes(0x00))
            .unwrap();
        assert!(card.0.authenticated);
        assert_eq!(card.0.tries, 1, "only the attempt under 00 used the key");
    }
    // AES keys are not retried under 00, and nothing is counted.
    let aes = ManagementKey::new(0x08, &[0u8; 16]).unwrap();
    let mut card = LegacyCard(ScriptedCard::new(
        ManagementKey::new(0x08, &[0u8; 16]).unwrap(),
        Mode::External,
    ));
    let result = PivClient::select_with(&mut card, ApduMode::Short)
        .unwrap()
        .authenticate_management(&aes);
    assert!(matches!(result, Err(CardError::Status(0x6A86))));
    assert_eq!(card.0.tries, 0);
}

#[test]
fn the_algorithms_a_card_starts_are_found_without_a_try() {
    let mut card = ScriptedCard::new(ManagementKey::new(0x0A, &[0u8; 24]).unwrap(), Mode::External);
    let offered = PivClient::select_with(&mut card, ApduMode::Short)
        .unwrap()
        .management_key_algorithms()
        .unwrap();
    assert_eq!(offered, [0x0A]);
    assert_eq!(card.tries, 0);

    let mut card = LegacyCard(ScriptedCard::new(tdes(0x00), Mode::MutualOnly));
    let offered = PivClient::select_with(&mut card, ApduMode::Short)
        .unwrap()
        .management_key_algorithms()
        .unwrap();
    assert_eq!(offered, [0x00]);
    assert_eq!(card.0.tries, 0);
}
