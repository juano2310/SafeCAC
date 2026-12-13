//! A card's safety summary: what each key on it holds up against, today
//! and once a large quantum computer exists, a score out of 100, and two
//! cards to compare it with.
//!
//! The dates are NIST IR 8547's, as published in October 2026: every
//! quantum-vulnerable public-key algorithm (RSA, ECDSA, ECDH), at any key
//! size, is deprecated after 2030 and disallowed after 2035. The
//! post-quantum ones are FIPS 203's ML-KEM and FIPS 204's ML-DSA; CNSA 2.0
//! takes ML-KEM-1024 and ML-DSA-87 only.

use crate::enrollment::LinkedSlot;
use crate::Certificate;

/// NIST deprecates every quantum-vulnerable algorithm after this year.
pub const DEPRECATED_AFTER: u16 = 2030;
/// And disallows them after this one.
pub const DISALLOWED_AFTER: u16 = 2035;

/// What a key is for, from its key reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// 9A and BA: signing in.
    Authentication,
    /// 9C and BC: signing documents and email.
    Signature,
    /// 9D and BD: encryption, such as email.
    KeyManagement,
    /// 9E and BE: the card proving itself, as at a door.
    CardAuthentication,
    Other,
}

impl Role {
    pub fn of(key_reference: u8) -> Self {
        match key_reference {
            0x9A | 0xBA => Self::Authentication,
            0x9C | 0xBC => Self::Signature,
            0x9D | 0xBD => Self::KeyManagement,
            0x9E | 0xBE => Self::CardAuthentication,
            _ => Self::Other,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Authentication => "Sign-in",
            Self::Signature => "Signing",
            Self::KeyManagement => "Encryption",
            Self::CardAuthentication => "Card authentication",
            Self::Other => "Other",
        }
    }
}

/// A slot's name, as a PIV card calls it.
pub fn slot_name(key_reference: u8) -> &'static str {
    match key_reference {
        0x9A => "PIV authentication",
        0x9C => "Digital signature",
        0x9D => "Key management",
        0x9E => "Card authentication",
        0xBA => "Post-quantum authentication",
        0xBC => "Post-quantum signature",
        0xBD => "Post-quantum key management",
        0xBE => "Post-quantum card authentication",
        _ => "Other key",
    }
}

/// How a key holds up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// ML-DSA or ML-KEM: holds against a quantum computer.
    QuantumSafe,
    /// RSA or ECC at 112 bits or more: sound today, broken by a large
    /// quantum computer, deprecated after 2030 and disallowed after 2035.
    Retiring,
    /// Weak today: RSA under 2048 bits.
    Weak,
    /// An algorithm this summary does not know.
    Unknown,
}

impl Verdict {
    /// The status word a page shows with it.
    pub fn word(self) -> &'static str {
        match self {
            Self::QuantumSafe => "Quantum-safe",
            Self::Retiring => "Not quantum-safe",
            Self::Weak => "Weak today",
            Self::Unknown => "Unknown",
        }
    }

    /// One line on what it means.
    pub fn detail(self) -> String {
        match self {
            Self::QuantumSafe => "Holds against a quantum computer.".to_owned(),
            Self::Retiring => format!(
                "A large quantum computer breaks it. NIST deprecates it after {DEPRECATED_AFTER} and disallows it after {DISALLOWED_AFTER}."
            ),
            Self::Weak => "Below the 112-bit strength NIST allows today.".to_owned(),
            Self::Unknown => "Not an algorithm this check knows.".to_owned(),
        }
    }
}

/// A key's verdict and, for a classical key, its strength in bits against
/// today's attacks (NIST SP 800-57's equivalences).
pub fn rate(algorithm: &str) -> (Verdict, Option<u16>) {
    let name = algorithm.trim();
    if name.starts_with("ML-DSA") || name.starts_with("ML-KEM") {
        return (Verdict::QuantumSafe, None);
    }
    if let Some(bits) = name.strip_prefix("RSA ").and_then(|b| b.trim().parse::<u32>().ok()) {
        // By whole bytes, as cards size keys: a 2047-bit modulus is RSA 2048.
        let strength = match bits.div_ceil(8) * 8 {
            0..2048 => 80,
            2048..3072 => 112,
            3072..7680 => 128,
            7680..15360 => 192,
            _ => 256,
        };
        let verdict = if strength < 112 {
            Verdict::Weak
        } else {
            Verdict::Retiring
        };
        return (verdict, Some(strength));
    }
    let curve = ["P-224", "P-256", "P-384", "P-521"]
        .into_iter()
        .zip([112, 128, 192, 256])
        .find(|(curve, _)| name.ends_with(curve));
    match curve {
        Some((_, strength)) if name.starts_with("EC") => (Verdict::Retiring, Some(strength)),
        _ => (Verdict::Unknown, None),
    }
}

/// Whether a certificate's own signature is weak today: SHA-1 or MD5.
pub fn weak_signature(signed_with: &str) -> bool {
    let name = signed_with.to_ascii_uppercase();
    name.contains("SHA-1") || name.contains("SHA1") || name.contains("MD5")
}

/// How the issuer signed a certificate, by name: "RSA with SHA-256",
/// "ECDSA with SHA-384", "ML-DSA-87", or the OID for anything else.
pub fn signed_with(cert: &Certificate) -> String {
    signature_name(&cert.signature_algorithm().oid.to_string())
}

/// A signature algorithm's name from its OID, or the OID for one this does
/// not know.
pub fn signature_name(oid: &str) -> String {
    let name = match oid {
        "1.2.840.113549.1.1.4" => "RSA with MD5",
        "1.2.840.113549.1.1.5" => "RSA with SHA-1",
        "1.2.840.113549.1.1.10" => "RSA-PSS",
        "1.2.840.113549.1.1.11" => "RSA with SHA-256",
        "1.2.840.113549.1.1.12" => "RSA with SHA-384",
        "1.2.840.113549.1.1.13" => "RSA with SHA-512",
        "1.2.840.10045.4.1" => "ECDSA with SHA-1",
        "1.2.840.10045.4.3.2" => "ECDSA with SHA-256",
        "1.2.840.10045.4.3.3" => "ECDSA with SHA-384",
        "1.2.840.10045.4.3.4" => "ECDSA with SHA-512",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        "1.3.101.112" => "Ed25519",
        _ => return oid.to_owned(),
    };
    name.to_owned()
}

/// What a card's certificate says about its key, for [`score`]: `algorithm`
/// is the key's name, such as "RSA 2048" or "ML-DSA-87".
pub fn slot_of(key_reference: u8, algorithm: &str, post_quantum: bool, cert: &Certificate) -> LinkedSlot {
    let tbs = cert.tbs_certificate();
    let not_after = tbs.validity().not_after.to_date_time();
    LinkedSlot {
        key_reference,
        algorithm: algorithm.to_owned(),
        post_quantum,
        holder: common_name(&tbs.subject().to_string()),
        issuer: common_name(&tbs.issuer().to_string()),
        expires: format!(
            "{:04}-{:02}-{:02}",
            not_after.year(),
            not_after.month(),
            not_after.day()
        ),
        signed_with: signed_with(cert),
    }
}

/// The CN of a distinguished name as text, or the whole name.
fn common_name(name: &str) -> String {
    name.split(',')
        .find_map(|part| part.trim().strip_prefix("CN="))
        .unwrap_or(name)
        .to_owned()
}

/// One part of the score.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub name: &'static str,
    pub earned: u8,
    pub out_of: u8,
    /// Why, in a sentence.
    pub why: String,
    /// What would earn the points it is missing, in a sentence; none at
    /// full marks.
    pub fix: Option<String>,
    /// Whether the part is about holding up against a quantum computer
    /// (sign-in and encryption), rather than against today's attacks.
    pub quantum: bool,
}

/// A card's score out of 100, in four parts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Score {
    pub points: u8,
    pub parts: Vec<Part>,
}

impl Score {
    /// A to F.
    pub fn grade(&self) -> char {
        match self.points {
            90.. => 'A',
            75..90 => 'B',
            60..75 => 'C',
            40..60 => 'D',
            _ => 'F',
        }
    }
}

/// How the score is made, for the page that shows it.
pub const SCORING: &str = "Out of 100: 40 for a quantum-safe sign-in key, 30 for a quantum-safe encryption key, 20 for strength against today's attacks, and 10 for certificates in good order.";

/// The card's score, from its keys; `today` is `YYYY-MM-DD`. None for a
/// card with no keys to judge.
pub fn score(slots: &[LinkedSlot], today: &str) -> Option<Score> {
    if slots.is_empty() {
        return None;
    }
    let in_role = |role: Role| slots.iter().filter(move |s| Role::of(s.key_reference) == role);

    let pq_sign_in = in_role(Role::Authentication).find(|s| s.post_quantum && s.algorithm.starts_with("ML-DSA"));
    let sign_in = match pq_sign_in {
        Some(key) if key.signed_with.is_empty() || key.signed_with.starts_with("ML-DSA") => Part {
            name: "Quantum-safe sign-in",
            earned: 40,
            out_of: 40,
            why: format!("Signs in with {}.", key.algorithm),
            fix: None,
            quantum: true,
        },
        Some(key) => Part {
            name: "Quantum-safe sign-in",
            earned: 30,
            out_of: 40,
            why: format!(
                "Signs in with {}, but its certificate is signed with {}, which a quantum computer could forge.",
                key.algorithm, key.signed_with
            ),
            fix: Some(format!(
                "A sign-in certificate signed with ML-DSA. The {} key is quantum-safe, but a certificate signed with {} could be forged to stand in for it.",
                key.algorithm, key.signed_with
            )),
            quantum: true,
        },
        None => Part {
            name: "Quantum-safe sign-in",
            earned: 0,
            out_of: 40,
            why: match in_role(Role::Authentication).next() {
                Some(key) => format!("Signs in with {}, which a quantum computer could forge.", key.algorithm),
                None => "No sign-in key.".to_owned(),
            },
            fix: Some(
                "An ML-DSA-87 sign-in key, with its certificate signed with ML-DSA. No quantum computer can forge a sign-in made with it."
                    .to_owned(),
            ),
            quantum: true,
        },
    };

    let pq_encryption = in_role(Role::KeyManagement).find(|s| s.post_quantum && s.algorithm.starts_with("ML-KEM"));
    let encryption = match pq_encryption {
        Some(key) => Part {
            name: "Quantum-safe encryption",
            earned: 30,
            out_of: 30,
            why: format!("Encrypts with {}: a recording made today stays secret.", key.algorithm),
            fix: None,
            quantum: true,
        },
        None => Part {
            name: "Quantum-safe encryption",
            earned: 0,
            out_of: 30,
            why: match in_role(Role::KeyManagement).next() {
                Some(key) => format!(
                    "Encrypts with {}: what is recorded today can be decrypted once a quantum computer exists.",
                    key.algorithm
                ),
                None => "No encryption key.".to_owned(),
            },
            fix: Some(
                "An ML-KEM-1024 encryption key, so mail and files encrypted to the card today stay secret once a quantum computer exists."
                    .to_owned(),
            ),
            quantum: true,
        },
    };

    let weakest = slots
        .iter()
        .filter_map(|s| match rate(&s.algorithm) {
            (Verdict::QuantumSafe, _) => None,
            (_, bits) => Some((bits.unwrap_or(0), s)),
        })
        .min_by_key(|(bits, _)| *bits);
    let today_part = match weakest {
        None => Part {
            name: "Strength today",
            earned: 20,
            out_of: 20,
            why: "No classical keys to attack.".to_owned(),
            fix: None,
            quantum: false,
        },
        Some((bits, key)) => Part {
            name: "Strength today",
            // SP 800-57: 112 bits only through 2030, 128 and up after.
            earned: match bits {
                128.. => 20,
                112..128 => 10,
                _ => 0,
            },
            out_of: 20,
            why: if bits == 0 {
                format!("{} is not an algorithm this check knows.", key.algorithm)
            } else if bits < 112 {
                format!(
                    "Weakest key: {}, {bits}-bit strength, below what NIST allows today.",
                    key.algorithm
                )
            } else if bits < 128 {
                format!(
                    "Weakest key: {}, {bits}-bit strength, which NIST accepts only through 2030.",
                    key.algorithm
                )
            } else {
                format!("Weakest key: {}, {bits}-bit strength.", key.algorithm)
            },
            fix: match bits {
                128.. => None,
                0 => Some(format!(
                    "A key this check knows in place of {}: RSA 3072, or ECC P-256 or stronger.",
                    key.algorithm
                )),
                _ => Some(format!(
                    "RSA 3072, or ECC P-256 or stronger, in place of {}, for as long as the card needs classical keys. NIST disallows them all after {DISALLOWED_AFTER}.",
                    key.algorithm
                )),
            },
            quantum: false,
        },
    };

    let expired = slots
        .iter()
        .filter(|s| !s.expires.is_empty() && s.expires.as_str() < today)
        .count();
    let weak = slots.iter().filter(|s| weak_signature(&s.signed_with)).count();
    let certificates = Part {
        name: "Certificates",
        earned: if expired == 0 { 5 } else { 0 } + if weak == 0 { 5 } else { 0 },
        out_of: 10,
        why: match (expired, weak) {
            (0, 0) => "None expired, none signed with SHA-1 or MD5.".to_owned(),
            (0, n) => format!("{n} signed with SHA-1 or MD5."),
            (n, 0) => format!("{n} expired."),
            (n, m) => format!("{n} expired, {m} signed with SHA-1 or MD5."),
        },
        fix: match (expired, weak) {
            (0, 0) => None,
            (0, _) => Some("Certificates reissued with SHA-256 or stronger, in place of SHA-1 or MD5.".to_owned()),
            (_, 0) => Some("Its expired certificates renewed.".to_owned()),
            _ => Some(
                "Its expired certificates renewed, and those signed with SHA-1 or MD5 reissued with SHA-256 or stronger."
                    .to_owned(),
            ),
        },
        quantum: false,
    };

    let parts = vec![sign_in, encryption, today_part, certificates];
    Some(Score {
        points: parts.iter().map(|p| p.earned).sum(),
        parts,
    })
}

/// Whether the card follows CNSA 2.0: it signs in with ML-DSA-87 and
/// encrypts with ML-KEM-1024.
pub fn cnsa2(slots: &[LinkedSlot]) -> bool {
    let has = |role: Role, algorithm: &str| {
        slots
            .iter()
            .any(|s| Role::of(s.key_reference) == role && s.algorithm == algorithm)
    };
    has(Role::Authentication, "ML-DSA-87") && has(Role::KeyManagement, "ML-KEM-1024")
}

/// The card's verdict in a sentence.
pub fn summary(slots: &[LinkedSlot]) -> String {
    let verdicts: Vec<Verdict> = slots.iter().map(|s| rate(&s.algorithm).0).collect();
    if verdicts.is_empty() {
        return "This card holds no certificates a PIV reader can see.".to_owned();
    }
    let safe = verdicts.iter().filter(|v| **v == Verdict::QuantumSafe).count();
    if safe == 0 {
        format!(
            "Every key on this card falls to a large quantum computer. NIST deprecates these algorithms after {DEPRECATED_AFTER} and disallows them after {DISALLOWED_AFTER}."
        )
    } else if cnsa2(slots) {
        "This card signs in with ML-DSA-87 and encrypts with ML-KEM-1024, the algorithms CNSA 2.0 requires.".to_owned()
    } else {
        format!("{safe} of the {} keys on this card are quantum-safe.", verdicts.len())
    }
}

fn slot(key_reference: u8, algorithm: &str, holder: &str, issuer: &str, signed_with: &str) -> LinkedSlot {
    LinkedSlot {
        key_reference,
        algorithm: algorithm.to_owned(),
        post_quantum: rate(algorithm).0 == Verdict::QuantumSafe,
        holder: holder.to_owned(),
        issuer: issuer.to_owned(),
        expires: String::new(),
        signed_with: signed_with.to_owned(),
    }
}

/// A SafeCAC card as `pqpki enroll` makes one: classical keys where systems
/// need them today, and post-quantum keys beside them.
pub fn safecac_card() -> Vec<LinkedSlot> {
    let classical = |r, a| slot(r, a, "SafeCAC card", "Classical ID CA", "ECDSA with SHA-384");
    let pq = |r, a| slot(r, a, "SafeCAC card", "Post-quantum ID CA", "ML-DSA-87");
    vec![
        classical(0x9A, "ECDSA P-384"),
        classical(0x9C, "ECDSA P-384"),
        classical(0x9D, "ECDSA P-384"),
        classical(0x9E, "ECDSA P-256"),
        pq(0xBA, "ML-DSA-87"),
        pq(0xBC, "ML-DSA-87"),
        pq(0xBD, "ML-KEM-1024"),
        pq(0xBE, "ML-KEM-1024"),
    ]
}

/// Today's DoD CAC: RSA 2048 certificates signed with SHA-256 for PIV
/// authentication, email signing and email encryption, as DMDC lists them.
pub fn dod_cac() -> Vec<LinkedSlot> {
    let rsa = |r| slot(r, "RSA 2048", "DoD CAC", "DoD ID CA", "RSA with SHA-256");
    vec![rsa(0x9A), rsa(0x9C), rsa(0x9D)]
}

#[cfg(test)]
mod tests {
    use super::*;

    const TODAY: &str = "2026-12-12";

    #[test]
    fn keys_are_rated_by_algorithm() {
        assert_eq!(rate("ML-DSA-87"), (Verdict::QuantumSafe, None));
        assert_eq!(rate("ML-KEM-1024"), (Verdict::QuantumSafe, None));
        assert_eq!(rate("RSA 2048"), (Verdict::Retiring, Some(112)));
        assert_eq!(rate("RSA 2047"), (Verdict::Retiring, Some(112)));
        assert_eq!(rate("RSA 3072"), (Verdict::Retiring, Some(128)));
        assert_eq!(rate("RSA 1024"), (Verdict::Weak, Some(80)));
        assert_eq!(rate("ECDSA P-256"), (Verdict::Retiring, Some(128)));
        assert_eq!(rate("ECC P-384"), (Verdict::Retiring, Some(192)));
        assert_eq!(rate("Ed25519"), (Verdict::Unknown, None));
        assert!(weak_signature("RSA with SHA-1"));
        assert!(!weak_signature("RSA with SHA-256"));
    }

    #[test]
    fn the_reference_cards_score_as_expected() {
        let safecac = score(&safecac_card(), TODAY).unwrap();
        assert_eq!((safecac.points, safecac.grade()), (100, 'A'));
        assert!(cnsa2(&safecac_card()));

        let cac = score(&dod_cac(), TODAY).unwrap();
        assert_eq!((cac.points, cac.grade()), (20, 'F'));
        assert_eq!(cac.parts.iter().map(|p| p.earned).collect::<Vec<_>>(), [0, 0, 10, 10]);
        assert!(!cnsa2(&dod_cac()));
        assert!(summary(&dod_cac()).starts_with("Every key"));
        // What each would need: nothing for the SafeCAC card; for the CAC,
        // both quantum-safe keys, then stronger classical ones.
        assert!(safecac.parts.iter().all(|p| p.fix.is_none()));
        let missing: Vec<(&str, bool)> = cac
            .parts
            .iter()
            .filter(|p| p.fix.is_some())
            .map(|p| (p.name, p.quantum))
            .collect();
        assert_eq!(
            missing,
            [
                ("Quantum-safe sign-in", true),
                ("Quantum-safe encryption", true),
                ("Strength today", false)
            ]
        );
    }

    #[test]
    fn a_single_classical_key_and_old_certificates() {
        let mut yubikey = vec![slot(0x9A, "ECDSA P-384", "RISSO.JUAN", "Test CA", "ECDSA with SHA-384")];
        yubikey[0].expires = "2027-12-12".into();
        let score_now = score(&yubikey, TODAY).unwrap();
        assert_eq!(score_now.points, 30);
        assert_eq!(score_now.parts[1].why, "No encryption key.");

        yubikey[0].expires = "2026-01-01".into();
        yubikey[0].signed_with = "RSA with SHA-1".into();
        let old = score(&yubikey, TODAY).unwrap();
        assert_eq!(old.points, 20);
        assert_eq!(old.parts[3].why, "1 expired, 1 signed with SHA-1 or MD5.");

        assert!(score(&[], TODAY).is_none());
    }

    #[test]
    fn a_post_quantum_key_under_a_classical_issuer_scores_less() {
        let card = vec![
            slot(0xBA, "ML-DSA-87", "X", "CA", "ECDSA with SHA-384"),
            slot(0xBD, "ML-KEM-1024", "X", "CA", "ML-DSA-87"),
        ];
        let result = score(&card, TODAY).unwrap();
        assert_eq!(result.parts[0].earned, 30);
        assert_eq!(result.points, 30 + 30 + 20 + 10);
        assert_eq!(result.grade(), 'A');
    }
}
