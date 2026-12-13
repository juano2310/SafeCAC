//! `pqpki`: create the demo PKI and personalise the simulated card.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use pqpiv_core::consts::DEFAULT_MANAGEMENT_KEY;
use pqpiv_core::{Algorithm, Slot};
use pqpiv_host::vpcd::VpcdReader;
use pqpiv_host::{CardError, ManagementKey, PivClient, Transport};
use pqpki::certify::{self, CertifyError};
use pqpki::issue::{self, CardHolder, Issuer};
use pqpki::validate::Stack;
use pqpki::{oids, store, validate, Certificate};

#[derive(Parser)]
#[command(
    version,
    about = "Test PKI for the SafeCAC demo: an ML-DSA-87 hierarchy and a classical ECDSA one"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the post-quantum root CA with its ID and SW issuing CAs, the
    /// classical root CA with its ID CA, the identity provider's TLS
    /// certificate and its SAML signing key. With --if-missing, only what is
    /// missing is created, so an older PKI directory gains the classical CAs.
    Init {
        #[arg(long, default_value = "demo/pki")]
        dir: PathBuf,
        /// Host names for the identity provider's TLS certificate (repeatable).
        /// localhost and 127.0.0.1 are always included.
        #[arg(long = "idp-host", default_value = "idp.safecac.test")]
        idp_hosts: Vec<String>,
        /// Replace an existing PKI in the directory.
        #[arg(long)]
        force: bool,
        /// Create only what the directory does not hold yet.
        #[arg(long, conflicts_with = "force")]
        if_missing: bool,
    },
    /// Generate keys on the card for both stacks and install certificates for
    /// them: classical keys in 9A, 9C, 9D and 9E, as on a CAC today, and
    /// ML-DSA-87 / ML-KEM-1024 keys in BA, BC, BD and BE. Uses the default
    /// management key.
    Enroll {
        #[arg(long, default_value = "demo/pki")]
        dir: PathBuf,
        /// The simulator's reader address.
        #[arg(long, default_value = "127.0.0.1:35963")]
        card: String,
        /// The simulator's state file. When no simulator answers at --card,
        /// the card is personalised in this file directly. Never point it at
        /// the file of a simulator that is running on another address.
        #[arg(long)]
        state: Option<PathBuf>,
        /// Do nothing if the card already holds valid classical and
        /// post-quantum authentication certificates from this PKI.
        #[arg(long)]
        if_needed: bool,
        /// The classical algorithm for 9A, 9C and 9D (9E uses P-256 with
        /// the ECC choices).
        #[arg(long, value_enum, default_value_t = Classical::P384)]
        classical: Classical,
        #[arg(long, default_value = "DOE")]
        surname: String,
        #[arg(long, default_value = "JOHN")]
        given_name: String,
        #[arg(long, default_value = "Q")]
        middle_name: Option<String>,
        /// Ten digits.
        #[arg(long, default_value = "1234567890")]
        edipi: String,
        #[arg(long, default_value = "john.doe@safecac.test")]
        email: Option<String>,
        #[arg(long, default_value_t = 365)]
        days: u64,
    },
    /// Give another maker's card in a PC/SC reader a PIV authentication
    /// certificate from this PKI, so the identity provider's default
    /// classical trust anchors accept it for sign-in. The card generates a
    /// key in 9A and the classical ID CA certifies it. Nothing else on the
    /// card changes, and a card whose 9A already holds a certificate is left
    /// alone unless --replace is given.
    Certify {
        #[arg(long, default_value = "demo/pki")]
        dir: PathBuf,
        /// The PC/SC reader: its name, a part of its name that only it has,
        /// its index, or auto for the first reader with a card in it.
        #[arg(long, default_value = "auto")]
        reader: String,
        /// The card management key (9B) in hex: 48 digits for 3DES and
        /// AES-192, 32 for AES-128, 64 for AES-256. It is tried once. Cards
        /// count wrong management keys and some lock for good, so never guess.
        #[arg(long, env = "PQPKI_MANAGEMENT_KEY", hide_env_values = true)]
        management_key: String,
        /// The management key's algorithm.
        #[arg(long, value_enum, default_value_t = KeyAlgorithm::Tdes)]
        management_key_algorithm: KeyAlgorithm,
        /// The key to generate in 9A. The PIVKey C915 does RSA 2048 only.
        #[arg(long, value_enum, default_value_t = Classical::Rsa2048)]
        algorithm: Classical,
        /// Generate a new key in 9A even though it holds a certificate. The
        /// old key is destroyed and cannot be recovered.
        #[arg(long)]
        replace: bool,
        #[arg(long, default_value = "DOE")]
        surname: String,
        #[arg(long, default_value = "JOHN")]
        given_name: String,
        #[arg(long, default_value = "Q")]
        middle_name: Option<String>,
        /// Ten digits.
        #[arg(long, default_value = "1234567890")]
        edipi: String,
        #[arg(long, default_value = "john.doe@safecac.test")]
        email: Option<String>,
        #[arg(long, default_value_t = 365)]
        days: u64,
    },
    /// Issue the PIV authentication certificate for a key another program
    /// made on a card, from its certificate request. For cards such as the
    /// PIVKey C915, which only their maker's software can put keys and
    /// certificates on: make the request with `certreq -new`, sign it here,
    /// load the certificate with `certreq -accept` or the maker's tool. The
    /// request's own signature is checked; the holder comes from the options
    /// below, never from the request. Needs no card.
    SignRequest {
        #[arg(long, default_value = "demo/pki")]
        dir: PathBuf,
        /// The request: PEM, as certreq -new writes it, or DER.
        #[arg(long)]
        request: PathBuf,
        /// Where to write the certificate, in PEM. The request's name with
        /// .cer by default.
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value = "DOE")]
        surname: String,
        #[arg(long, default_value = "JOHN")]
        given_name: String,
        #[arg(long, default_value = "Q")]
        middle_name: Option<String>,
        /// Ten digits.
        #[arg(long, default_value = "1234567890")]
        edipi: String,
        #[arg(long, default_value = "john.doe@safecac.test")]
        email: Option<String>,
        #[arg(long, default_value_t = 365)]
        days: u64,
    },
    /// List what a card in a PC/SC reader holds, every key with a
    /// certificate and what the bridge would offer to sign in with, and grade
    /// it the way the card check does. Reads only; needs no key or PIN.
    Inspect {
        /// The PC/SC reader: its name, a part of its name that only it has,
        /// its index, or auto for the first reader with a card in it.
        #[arg(long, default_value = "auto")]
        reader: String,
    },
    /// Read the card's certificates and validate each to its stack's root.
    Show {
        #[arg(long, default_value = "demo/pki")]
        dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:35963")]
        card: String,
        /// The simulator's state file, read directly when no simulator
        /// answers at --card.
        #[arg(long)]
        state: Option<PathBuf>,
    },
}

/// The classical algorithm of an enrollment.
#[derive(Clone, Copy, ValueEnum)]
enum Classical {
    /// ECC P-384 (CNSA 1.0), with P-256 for card authentication.
    P384,
    /// ECC P-256.
    P256,
    /// RSA 2048, what most CACs carry today; not allowed after 2030.
    Rsa2048,
    /// RSA 3072.
    Rsa3072,
}

/// A card management key's algorithm (SP 800-78-5, table 5).
#[derive(Clone, Copy, ValueEnum)]
enum KeyAlgorithm {
    /// Three-key Triple DES, what most PIV cards ship with: the PIVKey,
    /// OpenFIPS201's defaults, older YubiKeys.
    #[value(name = "3des")]
    Tdes,
    Aes128,
    /// AES-192, the default on YubiKey 5.7 and later.
    Aes192,
    /// AES-256, the SafeCAC simulator's.
    Aes256,
}

impl KeyAlgorithm {
    fn id(self) -> u8 {
        use pqpiv_core::consts::{ALG_3DES, ALG_AES_128, ALG_AES_192, ALG_AES_256};
        match self {
            KeyAlgorithm::Tdes => ALG_3DES,
            KeyAlgorithm::Aes128 => ALG_AES_128,
            KeyAlgorithm::Aes192 => ALG_AES_192,
            KeyAlgorithm::Aes256 => ALG_AES_256,
        }
    }

    fn key_len(self) -> usize {
        match self {
            KeyAlgorithm::Aes128 => 16,
            KeyAlgorithm::Tdes | KeyAlgorithm::Aes192 => 24,
            KeyAlgorithm::Aes256 => 32,
        }
    }
}

/// The management key from its hex digits, checked before the card sees it.
fn management_key(hex_digits: &str, algorithm: KeyAlgorithm) -> Result<ManagementKey> {
    let digits: String = hex_digits.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    let bytes = hex::decode(&digits).map_err(|_| anyhow!("the management key is not hex"))?;
    ManagementKey::new(algorithm.id(), &bytes).ok_or_else(|| {
        anyhow!(
            "the management key is {} bytes ({} hex digits); this algorithm takes {} bytes ({} digits)",
            bytes.len(),
            digits.len(),
            algorithm.key_len(),
            algorithm.key_len() * 2
        )
    })
}

impl Classical {
    /// The algorithm for 9A, 9C and 9D, and the one for 9E.
    fn algorithms(self) -> (Algorithm, Algorithm) {
        match self {
            Classical::P384 => (Algorithm::EccP384, Algorithm::EccP256),
            Classical::P256 => (Algorithm::EccP256, Algorithm::EccP256),
            Classical::Rsa2048 => (Algorithm::Rsa2048, Algorithm::Rsa2048),
            Classical::Rsa3072 => (Algorithm::Rsa3072, Algorithm::Rsa3072),
        }
    }
}

const PQ_ROOT: &str = "root-ca.pem";
const PQ_ID_CA: &str = "id-ca.pem";
const CLASSICAL_ROOT: &str = "classical-root-ca.pem";
const CLASSICAL_ID_CA: &str = "classical-id-ca.pem";

fn boxed(e: issue::Error) -> anyhow::Error {
    anyhow!(e)
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Init {
            dir,
            idp_hosts,
            force,
            if_missing,
        } => init(&dir, idp_hosts, force, if_missing),
        Command::Enroll {
            dir,
            card,
            state,
            if_needed,
            classical,
            surname,
            given_name,
            middle_name,
            edipi,
            email,
            days,
        } => {
            let holder = CardHolder {
                surname,
                given_name,
                middle_name,
                edipi,
                email,
            };
            let (mut client, place) = open_card(&card, state.as_deref())?;
            if if_needed {
                if let Ok(identity) = check_card(&dir, &mut client) {
                    println!("Card already enrolled for {} ({place})", identity.cn);
                    return Ok(());
                }
            }
            enroll(&dir, client, &place, &holder, classical, days)
        }
        Command::Certify {
            dir,
            reader,
            management_key: key,
            management_key_algorithm,
            algorithm,
            replace,
            surname,
            given_name,
            middle_name,
            edipi,
            email,
            days,
        } => {
            let holder = CardHolder {
                surname,
                given_name,
                middle_name,
                edipi,
                email,
            };
            let key = management_key(&key, management_key_algorithm)?;
            certify(&dir, &reader, &key, &holder, algorithm.algorithms().0, days, replace)
        }
        Command::Show { dir, card, state } => show(&dir, &card, state.as_deref()),
        Command::Inspect { reader } => inspect(&reader),
        Command::SignRequest {
            dir,
            request,
            out,
            surname,
            given_name,
            middle_name,
            edipi,
            email,
            days,
        } => {
            let holder = CardHolder {
                surname,
                given_name,
                middle_name,
                edipi,
                email,
            };
            sign_request(&dir, &request, out.as_deref(), &holder, days)
        }
    }
}

fn sign_request(dir: &Path, request_path: &Path, out: Option<&Path>, holder: &CardHolder, days: u64) -> Result<()> {
    use der::EncodePem;
    pki_folder(dir)?;
    let ca = store::read_certs(&dir.join(CLASSICAL_ID_CA))
        .map_err(boxed)
        .context("run `pqpki init --if-missing` to add the classical CAs")?;
    let ca_key = store::read_ecc_key(&dir.join("classical-id-ca.key")).map_err(boxed)?;
    let (anchors, intermediates) = read_anchors(dir, CLASSICAL_ROOT, CLASSICAL_ID_CA)?;
    let bytes = std::fs::read(request_path).with_context(|| format!("reading {}", request_path.display()))?;
    let request = pqpki::request::read(&bytes)
        .map_err(boxed)
        .with_context(|| format!("{} is not a certificate request", request_path.display()))?;
    let algorithm = pqpki::request::check(&request).map_err(boxed)?;
    let certificate =
        pqpki::request::issue(Issuer::Classical(&ca_key, &ca[0]), holder, &request, days).map_err(boxed)?;
    pqpki::validate_classical_chain(
        &certificate,
        &intermediates,
        &anchors,
        validate::now(),
        &[oids::EKU_CLIENT_AUTH],
    )
    .context("the new certificate does not validate")?;
    let out = out
        .map(Path::to_path_buf)
        .unwrap_or_else(|| request_path.with_extension("cer"));
    std::fs::write(&out, certificate.to_pem(der::pem::LineEnding::CRLF)?)
        .with_context(|| format!("writing {}", out.display()))?;

    println!("Request for an {} key, signed with that key", algorithm.name());
    println!("Certified for {} as 9A, PIV authentication", holder.common_name());
    println!("Wrote {}", out.display());
    print_grade(
        &[pqpki::scorecard::slot_of(0x9A, algorithm.name(), false, &certificate)],
        "This key",
    );
    println!("Load it onto the card with certreq -accept or the card maker's tool,");
    println!("then run pqpki inspect to grade the whole card.");
    Ok(())
}

/// The grade the card check gives these keys, with how it is made.
fn print_grade(slots: &[pqpki::enrollment::LinkedSlot], what: &str) {
    use pqpki::scorecard;
    let now = der::DateTime::from_unix_duration(validate::now()).ok();
    let today = now
        .map(|t| format!("{:04}-{:02}-{:02}", t.year(), t.month(), t.day()))
        .unwrap_or_default();
    match scorecard::score(slots, &today) {
        None => println!("Grade     nothing to score: no certificates a PIV reader can see"),
        Some(score) => {
            println!("Grade     {}, {} of 100. {what}:", score.grade(), score.points);
            for part in &score.parts {
                println!("  {:>2}/{:<2} {:<24} {}", part.earned, part.out_of, part.name, part.why);
            }
            println!("  {}", scorecard::summary(slots));
            let missing = |quantum: bool| {
                score
                    .parts
                    .iter()
                    .filter(move |p| p.quantum == quantum)
                    .filter_map(|p| p.fix.as_ref().map(|fix| (p.out_of - p.earned, fix)))
                    .collect::<Vec<_>>()
            };
            let (quantum, today) = (missing(true), missing(false));
            for (heading, needs) in [
                ("To be quantum-safe, this card needs:", &quantum),
                (
                    if quantum.is_empty() {
                        "For full marks, it needs:"
                    } else {
                        "For full marks, also:"
                    },
                    &today,
                ),
            ] {
                if !needs.is_empty() {
                    println!("{heading}");
                    for (points, fix) in needs {
                        println!("  +{points:<2} {fix}");
                    }
                }
            }
        }
    }
}

/// The PKI folder, or an error that names where it was looked for.
fn pki_folder(dir: &Path) -> Result<()> {
    if !dir.is_dir() {
        bail!(
            "no PKI folder at {} (from the folder you ran this in, {}); give --dir the PKI's full path",
            dir.display(),
            std::env::current_dir()
                .map(|d| d.display().to_string())
                .unwrap_or_default()
        );
    }
    Ok(())
}

fn inspect(reader: &str) -> Result<()> {
    let (mut card, place) = open_reader(reader)?;
    println!("Card in {place}");
    let classical = [
        Slot::Authentication,
        Slot::Signature,
        Slot::KeyManagement,
        Slot::CardAuthentication,
    ];
    for slot in classical {
        let found = match card.certificate(slot) {
            Ok(Some(der)) => match store::cert_from_der(&der) {
                Ok(cert) => {
                    let tbs = cert.tbs_certificate();
                    format!("{}, {}, issued by {}", key_name(&cert), tbs.subject(), tbs.issuer())
                }
                Err(_) => format!("{} bytes that are not a certificate this tool reads", der.len()),
            },
            Ok(None) => "empty".to_owned(),
            Err(CardError::Status(status)) => format!("no certificate (the card answered {status:04X})"),
            Err(CardError::Malformed) => "a data object this tool cannot read".to_owned(),
            Err(e) => return Err(e.into()),
        };
        println!("  {:02X} {:<32} {found}", slot.id(), slot.name());
    }
    let found = pqpiv_host::discover(&mut card)?;
    for key in found.keys.iter().filter(|key| key.profile.is_some()) {
        println!(
            "  {:02X} {:<32} {}",
            key.key_reference,
            pqpki::scorecard::slot_name(key.key_reference),
            key.key_name
        );
    }
    let keys = found.sign_in_keys();
    if keys.is_empty() {
        println!("Sign-in   none: the bridge offers nothing from this card, and needs a certificate in 9A");
    } else {
        println!("Sign-in   {} certificate(s) the bridge offers", keys.len());
    }
    let slots: Vec<_> = found
        .keys
        .iter()
        .filter_map(|key| {
            let cert = store::cert_from_der(&key.certificate).ok()?;
            let name = if key.is_post_quantum() {
                key.key_name.clone()
            } else {
                key_name(&cert)
            };
            Some(pqpki::scorecard::slot_of(
                key.key_reference,
                &name,
                key.is_post_quantum(),
                &cert,
            ))
        })
        .collect();
    print_grade(&slots, "Every key on the card");
    Ok(())
}

/// The card in a PC/SC reader, and the reader's name.
#[cfg(feature = "pcsc")]
fn open_reader(choice: &str) -> Result<(Card, String)> {
    use pqpiv_host::pcsc::{first_reader_with_card, list_readers, PcscTransport};
    let name = if choice.eq_ignore_ascii_case("auto") {
        first_reader_with_card().context("no reader has a card in it")?
    } else {
        let readers = list_readers().context("listing the PC/SC readers")?;
        pqpiv_host::choose_reader(choice, &readers).map_err(|e| anyhow!(e))?
    };
    let transport = PcscTransport::connect(&name).with_context(|| format!("connecting to {name}"))?;
    let transport: Box<dyn Transport> = Box::new(transport);
    let client = PivClient::select(transport).context("selecting the PIV application")?;
    Ok((client, name))
}

#[cfg(not(feature = "pcsc"))]
fn open_reader(_: &str) -> Result<(Card, String)> {
    bail!("this pqpki was built without PC/SC support (cargo feature pcsc)")
}

/// Why a card refused the management key, and what to do. Never "try
/// another": every wrong key counts.
fn management_key_refusal(error: &CardError) -> String {
    let what = match error {
        CardError::Status(0x6982) => "the card did not accept the management key".to_owned(),
        CardError::Status(s) if s & 0xFFF0 == 0x63C0 => {
            format!("the card did not accept the management key; {} tries left", s & 0x0F)
        }
        CardError::Status(0x6983) => "the card's management key is blocked".to_owned(),
        CardError::CardNotAuthenticated => "the card did not prove it holds the same management key".to_owned(),
        other => format!("the card refused the management key ({other})"),
    };
    format!("{what}. Do not try other keys: cards count wrong management keys, and some lock for good. The card maker's documentation gives the default.")
}

/// What a card that would not start authentication under the key's
/// algorithm does start one under, and what to do about it.
fn key_algorithm_refusal(status: u16, offered: &[u8], key: &ManagementKey) -> String {
    use pqpiv_core::consts::{ALG_3DES, ALG_AES_128, ALG_AES_192, ALG_AES_256};
    use pqpiv_host::client::ALG_3DES_LEGACY;
    let flag = |id| match id {
        ALG_3DES | ALG_3DES_LEGACY => Some("3des"),
        ALG_AES_128 => Some("aes128"),
        ALG_AES_192 => Some("aes192"),
        ALG_AES_256 => Some("aes256"),
        _ => None,
    };
    let mut flags: Vec<&str> = offered.iter().filter_map(|&id| flag(id)).collect();
    flags.dedup();
    let asked = format!(
        "the card has no {} management key (it answered {status:04X})",
        key.name()
    );
    if flags.is_empty() {
        format!(
            "{asked}, and it starts management key authentication under none of 03, 00, 08, 0A or 0C. \
             Its management key cannot be used through standard PIV commands, so this card is set up \
             with its maker's own tools. No try was spent."
        )
    } else {
        format!(
            "{asked}. It does start authentication under {}: pass --management-key-algorithm {} \
             with the card maker's key for it. No try was spent. Do not guess keys: cards count \
             wrong management keys, and some lock for good.",
            flags.join(" and "),
            flags[0]
        )
    }
}

fn certify(
    dir: &Path,
    reader: &str,
    key: &ManagementKey,
    holder: &CardHolder,
    algorithm: Algorithm,
    days: u64,
    replace: bool,
) -> Result<()> {
    pki_folder(dir)?;
    let ca = store::read_certs(&dir.join(CLASSICAL_ID_CA))
        .map_err(boxed)
        .context("run `pqpki init --if-missing` to add the classical CAs")?;
    let ca_key = store::read_ecc_key(&dir.join("classical-id-ca.key")).map_err(boxed)?;
    let (anchors, intermediates) = read_anchors(dir, CLASSICAL_ROOT, CLASSICAL_ID_CA)?;
    let (mut card, name) = open_reader(reader)?;
    println!("Card in {name}");

    let certified = match certify::certify_authentication(
        &mut card,
        key,
        Issuer::Classical(&ca_key, &ca[0]),
        holder,
        algorithm,
        days,
        replace,
    ) {
        Ok(certified) => certified,
        Err(CertifyError::Occupied(existing)) => bail!(
            "slot 9A already holds a certificate for {existing}. Nothing was changed. \
             Pass --replace to generate a new key there; the old key is destroyed and cannot be recovered."
        ),
        Err(CertifyError::ManagementKey(refused)) => bail!("{}", management_key_refusal(&refused)),
        Err(CertifyError::KeyAlgorithm { status, offered }) => {
            bail!("{}", key_algorithm_refusal(status, &offered, key))
        }
        Err(e) => return Err(e.into()),
    };

    // Read it back, and check it the way the identity provider will.
    let stored = card.get_certificate(Slot::Authentication).context("reading 9A back")?;
    anyhow::ensure!(stored == certified.der, "9A reads back a different certificate");
    pqpki::validate_classical_chain(
        &certified.certificate,
        &intermediates,
        &anchors,
        validate::now(),
        &[oids::EKU_CLIENT_AUTH],
    )
    .context("the new certificate does not validate")?;

    if let Some(old) = &certified.replaced {
        println!("  replaced the key and certificate for {old}");
    }
    println!(
        "  9A {:<20} {:<11} key generated on the card, certificate {} bytes",
        Slot::Authentication.name(),
        algorithm.name(),
        certified.der.len()
    );
    println!("Certified for {}", holder.common_name());
    println!("It chains to {CLASSICAL_ROOT}, which config/idp.toml trusts as a classical anchor.");
    println!("Sign in through the bridge with --reader, and the card's own PIN.");
    Ok(())
}

fn init(dir: &Path, mut hosts: Vec<String>, force: bool, if_missing: bool) -> Result<()> {
    if !hosts.iter().any(|h| h == "localhost") {
        hosts.push("localhost".into());
    }
    let have_pq = dir.join(PQ_ROOT).exists();
    let have_classical = dir.join(CLASSICAL_ROOT).exists();
    if have_pq && have_classical && if_missing {
        // An identity provider certificate for other names is missing too:
        // reissue it from the same SW CA, so cards and roots stay valid.
        if !reissue_idp_tls_if_needed(dir, &hosts)? {
            println!("PKI already in {}", dir.display());
        }
        return Ok(());
    }
    if have_pq && !force && !if_missing {
        bail!("{} already holds a PKI; pass --force to replace it", dir.display());
    }
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let write = |name: &str, certs: &[&Certificate]| store::write_certs(&dir.join(name), certs).map_err(boxed);
    println!("PKI written to {}", dir.display());

    if force || !have_pq {
        let (root_key, root) = issue::new_root("SafeCAC Demo Root CA", 3650).map_err(boxed)?;
        let (id_key, id_ca) =
            issue::new_intermediate((&root_key, &root), "SafeCAC Demo ID CA-1", 1825).map_err(boxed)?;
        let (sw_key, sw_ca) =
            issue::new_intermediate((&root_key, &root), "SafeCAC Demo SW CA-1", 1825).map_err(boxed)?;
        let (tls_key, tls) =
            issue::issue_server_cert((&sw_key, &sw_ca), &hosts, &["127.0.0.1".parse()?], 397).map_err(boxed)?;
        let (saml_key, saml) =
            issue::new_saml_signing_pair("SafeCAC Demo IdP SAML Signing", 3072, 1095).map_err(boxed)?;
        write(PQ_ROOT, &[&root])?;
        write(PQ_ID_CA, &[&id_ca])?;
        write("sw-ca.pem", &[&sw_ca])?;
        write("idp-tls.pem", &[&tls, &sw_ca])?;
        write("saml-signing.pem", &[&saml])?;
        store::write_mldsa_key(&dir.join("root-ca.key"), &root_key).map_err(boxed)?;
        store::write_mldsa_key(&dir.join("id-ca.key"), &id_key).map_err(boxed)?;
        store::write_mldsa_key(&dir.join("sw-ca.key"), &sw_key).map_err(boxed)?;
        store::write_mldsa_key(&dir.join("idp-tls.key"), &tls_key).map_err(boxed)?;
        store::write_rsa_key(&dir.join("saml-signing.key"), &saml_key).map_err(boxed)?;
        println!("  root-ca.pem            SafeCAC Demo Root CA (ML-DSA-87, post-quantum trust anchor)");
        println!("  id-ca.pem              SafeCAC Demo ID CA-1 (issues post-quantum card certificates)");
        println!("  sw-ca.pem              SafeCAC Demo SW CA-1 (issues server certificates)");
        println!(
            "  idp-tls.pem            identity provider TLS certificate for {}, 127.0.0.1",
            hosts.join(", ")
        );
        println!("  saml-signing.pem       RSA-3072 SAML signing certificate (what Keycloak pins)");
    }
    if force || !have_classical {
        let (root_key, root) = issue::new_classical_root("SafeCAC Demo Classical Root CA", 3650).map_err(boxed)?;
        let (id_key, id_ca) =
            issue::new_classical_intermediate((&root_key, &root), "SafeCAC Demo Classical ID CA-1", 1825)
                .map_err(boxed)?;
        write(CLASSICAL_ROOT, &[&root])?;
        write(CLASSICAL_ID_CA, &[&id_ca])?;
        store::write_ecc_key(&dir.join("classical-root-ca.key"), &root_key).map_err(boxed)?;
        store::write_ecc_key(&dir.join("classical-id-ca.key"), &id_key).map_err(boxed)?;
        println!("  classical-root-ca.pem  SafeCAC Demo Classical Root CA (ECDSA P-384, classical trust anchor)");
        println!("  classical-id-ca.pem    SafeCAC Demo Classical ID CA-1 (issues classical card certificates)");
    }
    println!("Private keys are the *.key files next to them, readable by you only.");
    Ok(())
}

type Card = PivClient<Box<dyn Transport>>;

/// The card at the reader address, or, when nothing answers there and a
/// state file is given, the simulated card in that file.
fn open_card(card: &str, state: Option<&Path>) -> Result<(Card, String)> {
    let reader_error = match VpcdReader::connect(card) {
        Ok(reader) => {
            let transport: Box<dyn Transport> = Box::new(reader);
            let client = PivClient::select(transport).context("selecting the PIV application")?;
            return Ok((client, format!("card at {card}")));
        }
        Err(e) => e,
    };
    let Some(path) = state else {
        return Err(reader_error).with_context(|| format!("no card reader at {card}; is pqpiv-sim running?"));
    };
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let sim = pqpiv_sim::open_card(Some(path)).with_context(|| format!("opening {}", path.display()))?;
    let transport: Box<dyn Transport> = Box::new(sim);
    let client = PivClient::select(transport).context("selecting the PIV application")?;
    Ok((client, format!("card state {}", path.display())))
}

fn read_anchors(dir: &Path, root: &str, id_ca: &str) -> Result<(Vec<Certificate>, Vec<Certificate>)> {
    let anchors = store::read_certs(&dir.join(root)).map_err(boxed)?;
    let intermediates = store::read_certs(&dir.join(id_ca)).map_err(boxed)?;
    Ok((anchors, intermediates))
}

fn card_certificate(card: &mut Card, slot: Slot) -> Result<Certificate> {
    let der = card
        .get_certificate(slot)
        .with_context(|| format!("the card has no certificate in {:02X}", slot.id()))?;
    store::cert_from_der(&der).map_err(boxed)
}

/// Both authentication certificates, each validated to its own stack's
/// root. Returns the holder's identity.
fn check_card(dir: &Path, card: &mut Card) -> Result<pqpki::CacIdentity> {
    let (pq_anchors, pq_intermediates) = read_anchors(dir, PQ_ROOT, PQ_ID_CA)?;
    let (cl_anchors, cl_intermediates) = read_anchors(dir, CLASSICAL_ROOT, CLASSICAL_ID_CA)?;
    let pq = card_certificate(card, Slot::PqAuthentication)?;
    pqpki::validate_chain(
        &pq,
        &pq_intermediates,
        &pq_anchors,
        validate::now(),
        &[oids::EKU_CLIENT_AUTH],
    )?;
    let classical = card_certificate(card, Slot::Authentication)?;
    pqpki::validate_classical_chain(
        &classical,
        &cl_intermediates,
        &cl_anchors,
        validate::now(),
        &[oids::EKU_CLIENT_AUTH],
    )?;
    Ok(pqpki::extract_identity(&pq)?)
}

fn enroll(dir: &Path, mut card: Card, place: &str, holder: &CardHolder, classical: Classical, days: u64) -> Result<()> {
    let pq_ca = store::read_certs(&dir.join(PQ_ID_CA))
        .map_err(boxed)
        .context("run `pqpki init` first")?;
    let pq_key = store::read_mldsa_key(&dir.join("id-ca.key")).map_err(boxed)?;
    let cl_ca = store::read_certs(&dir.join(CLASSICAL_ID_CA))
        .map_err(boxed)
        .context("run `pqpki init --if-missing` to add the classical CAs")?;
    let cl_key = store::read_ecc_key(&dir.join("classical-id-ca.key")).map_err(boxed)?;

    card.authenticate_admin(&DEFAULT_MANAGEMENT_KEY)
        .context("card management key")?;

    let (main, card_auth) = classical.algorithms();
    let plan = [
        (Slot::Authentication, main),
        (Slot::Signature, main),
        (Slot::KeyManagement, main),
        (Slot::CardAuthentication, card_auth),
        (Slot::PqAuthentication, Algorithm::MlDsa87),
        (Slot::PqSignature, Algorithm::MlDsa87),
        (Slot::PqKeyManagement, Algorithm::MlKem1024),
        (Slot::PqCardAuthentication, Algorithm::MlKem1024),
    ];
    println!("Card enrolled for {} ({place})", holder.common_name());
    for (slot, alg) in plan {
        let public = card
            .generate_key(slot, alg)
            .with_context(|| format!("generating {} in {:02X}", alg.name(), slot.id()))?;
        let issuer = if slot.is_post_quantum() {
            Issuer::PostQuantum(&pq_key, &pq_ca[0])
        } else {
            Issuer::Classical(&cl_key, &cl_ca[0])
        };
        let cert = issue::issue_card_cert(issuer, holder, slot, alg, &public, days).map_err(boxed)?;
        let der = store::cert_to_der(&cert).map_err(boxed)?;
        card.put_certificate(slot, &der)?;
        store::write_certs(&dir.join(format!("card-{:02x}.pem", slot.id())), &[&cert]).map_err(boxed)?;
        println!(
            "  {:02X} {:<20} {:<11} key generated on the card, certificate {} bytes",
            slot.id(),
            slot.name(),
            alg.name(),
            der.len()
        );
    }
    println!("Classical slots chain to the classical root, post-quantum slots to the ML-DSA-87 root.");
    println!("PIN is the default, 123456.");
    Ok(())
}

/// Reissue the identity provider's TLS certificate when it does not name
/// every host asked for. Returns whether it did.
fn reissue_idp_tls_if_needed(dir: &Path, hosts: &[String]) -> Result<bool> {
    let current = store::read_certs(&dir.join("idp-tls.pem")).map_err(boxed)?;
    if hosts.iter().all(|h| validate::matches_host(&current[0], h)) {
        return Ok(false);
    }
    let sw_ca = store::read_certs(&dir.join("sw-ca.pem")).map_err(boxed)?.remove(0);
    let sw_key = store::read_mldsa_key(&dir.join("sw-ca.key")).map_err(boxed)?;
    let (tls_key, tls) =
        issue::issue_server_cert((&sw_key, &sw_ca), hosts, &["127.0.0.1".parse()?], 397).map_err(boxed)?;
    store::write_certs(&dir.join("idp-tls.pem"), &[&tls, &sw_ca]).map_err(boxed)?;
    store::write_mldsa_key(&dir.join("idp-tls.key"), &tls_key).map_err(boxed)?;
    println!(
        "Reissued {}/idp-tls.pem for {}, 127.0.0.1",
        dir.display(),
        hosts.join(", ")
    );
    Ok(true)
}

/// A short name for the key in a certificate.
fn key_name(cert: &Certificate) -> String {
    let spki = cert.tbs_certificate().subject_public_key_info();
    match spki.algorithm.oid {
        oids::ML_DSA_87 => "ML-DSA-87".into(),
        oids::ML_KEM_1024 => "ML-KEM-1024".into(),
        oids::EC_PUBLIC_KEY => match spki.algorithm.parameters.as_ref().and_then(|p| p.decode_as().ok()) {
            Some(oids::SECP256R1) => "ECC P-256".into(),
            Some(oids::SECP384R1) => "ECC P-384".into(),
            _ => "ECC".into(),
        },
        oids::RSA_ENCRYPTION => {
            let bits = spki.subject_public_key.raw_bytes().len() * 8;
            if bits > 3000 {
                "RSA 3072".into()
            } else {
                "RSA 2048".into()
            }
        }
        other => other.to_string(),
    }
}

fn show(dir: &Path, card_addr: &str, state: Option<&Path>) -> Result<()> {
    let (mut card, place) = open_card(card_addr, state)?;
    let auth = card_certificate(&mut card, Slot::PqAuthentication)?;
    let id = pqpki::extract_identity(&auth)?;
    println!("Card      {place}");
    println!("Subject   {}", id.subject_dn);
    println!("EDIPI     {}", id.edipi);
    println!("UPN       {}", id.upn.as_deref().unwrap_or("-"));
    println!("Email     {}", id.email.as_deref().unwrap_or("-"));
    let (pq_anchors, pq_intermediates) = read_anchors(dir, PQ_ROOT, PQ_ID_CA)?;
    let classical = read_anchors(dir, CLASSICAL_ROOT, CLASSICAL_ID_CA).ok();
    println!("Slots");
    for slot in Slot::ALL {
        let Ok(cert) = card_certificate(&mut card, slot) else {
            println!("  {:02X} {:<20} empty", slot.id(), slot.name());
            continue;
        };
        let verdict = match (slot.is_post_quantum(), &classical) {
            (true, _) => validate::validate_card_certificate(
                &cert,
                &pq_intermediates,
                &pq_anchors,
                validate::now(),
                Stack::PostQuantum,
            )
            .map(|_| "valid to SafeCAC Demo Root CA".to_owned()),
            (false, Some((anchors, intermediates))) => {
                validate::validate_card_certificate(&cert, intermediates, anchors, validate::now(), Stack::Classical)
                    .map(|_| "valid to SafeCAC Demo Classical Root CA".to_owned())
            }
            (false, None) => Ok("no classical root in this PKI".to_owned()),
        };
        println!(
            "  {:02X} {:<20} {:<11} {}",
            slot.id(),
            slot.name(),
            key_name(&cert),
            verdict.unwrap_or_else(|e| format!("REFUSED: {e}"))
        );
    }
    match check_card(dir, &mut card) {
        Ok(_) => {
            println!("Chain     both authentication certificates valid");
            Ok(())
        }
        Err(e) => bail!("chain refused: {e:#}"),
    }
}
