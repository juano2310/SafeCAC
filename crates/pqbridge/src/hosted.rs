//! `pqbridge --hosted URL`: sign in to a hosted SafeCAC service with the
//! simulated card on this machine, or with a card in a PC/SC reader.
//!
//! Fetches the service's PKI and returns a bridge configuration that reaches
//! the identity provider's post-quantum listener through a WebSocket tunnel.
//! A simulated card is enrolled with the service's test CA when it is not
//! enrolled there yet. A card in a reader is used as it is: its certificate
//! must come from the service's PKI (`pqpki certify --dir` that PKI).

use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context, Result};
use axum::http::Method;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use pqpiv_core::consts::DEFAULT_MANAGEMENT_KEY;
use pqpiv_core::Slot;
use pqpiv_host::vpcd::VpcdReader;
use pqpiv_host::PivClient;
use pqpki::enrollment::{HostedInfo, Key, Request, Response, KEY_PLAN};
use pqpki::Certificate;

use crate::{net, ApduMode, BridgeConfig, CardReader};

pub struct Enrollment {
    pub surname: String,
    pub given_name: String,
    pub pin: String,
    /// Replace keys on a card that is enrolled with another PKI.
    pub replace: bool,
}

enum CardState {
    Empty,
    EnrolledHere(String),
    EnrolledElsewhere(String),
}

/// The service's description and PKI, saved to `save`.
async fn fetch(base: &str, save: &Path) -> Result<HostedInfo> {
    let base = base.trim_end_matches('/');
    let (status, body) = net::request(&format!("{base}/hosted.json"), Method::GET, None)
        .await
        .with_context(|| format!("reaching {base}"))?;
    ensure!(status.is_success(), "{base}/hosted.json answered {status}");
    let info: HostedInfo = serde_json::from_slice(&body).context("reading hosted.json")?;
    save_pki(save, &info)?;
    Ok(info)
}

/// A bridge for the card in a PC/SC reader: nothing on the card changes.
/// The classical intermediates go with a classical certificate's chain.
pub async fn prepare_reader(base: &str, reader: &str, save: &Path) -> Result<(BridgeConfig, HostedInfo)> {
    let info = fetch(base, save).await?;
    let mut intermediates = pem(&info.pq_intermediates)?;
    intermediates.extend(pem(&info.classical_intermediates)?);
    let config = BridgeConfig {
        card: CardReader::Pcsc(reader.to_owned()),
        apdu: ApduMode::Auto,
        idp_addr: info.tunnel.clone(),
        idp_name: info.idp_name.clone(),
        anchors: pem(&info.pq_root)?,
        intermediates,
    };
    Ok((config, info))
}

pub async fn prepare(
    base: &str,
    card_addr: &str,
    enrollment: &Enrollment,
    save: &Path,
) -> Result<(BridgeConfig, HostedInfo)> {
    let info = fetch(base, save).await?;
    let anchors = pem(&info.pq_root)?;
    let intermediates = pem(&info.pq_intermediates)?;

    let addr = card_addr.to_owned();
    let (a, i) = (anchors.clone(), intermediates.clone());
    let state = tokio::task::spawn_blocking(move || card_state(&addr, &a, &i)).await??;
    match state {
        CardState::EnrolledHere(holder) => log!("hosted: card enrolled for {holder}"),
        CardState::EnrolledElsewhere(holder) if !enrollment.replace => bail!(
            "the card at {card_addr} is enrolled for {holder} with another PKI. Run a second simulator for the \
             hosted service (pqpiv-sim --listen 127.0.0.1:35964 --state hosted-card.bin, then --card \
             127.0.0.1:35964), or pass --replace-keys to re-key this one"
        ),
        CardState::EnrolledElsewhere(_) | CardState::Empty => enroll(card_addr, &info, enrollment).await?,
    }

    let config = BridgeConfig {
        card: CardReader::Simulator(card_addr.to_owned()),
        apdu: ApduMode::Auto,
        idp_addr: info.tunnel.clone(),
        idp_name: info.idp_name.clone(),
        anchors,
        intermediates,
    };
    Ok((config, info))
}

fn pem(text: &str) -> Result<Vec<Certificate>> {
    pqpki::store::certs_from_pem(text.as_bytes()).map_err(|e| anyhow!(e))
}

/// Keep the hosted PKI next to the user's files, for `pqpki show` and the
/// legacy check.
fn save_pki(dir: &Path, info: &HostedInfo) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    for (name, text) in [
        ("root-ca.pem", &info.pq_root),
        ("intermediates.pem", &info.pq_intermediates),
        ("classical-root-ca.pem", &info.classical_root),
        ("classical-intermediates.pem", &info.classical_intermediates),
    ] {
        std::fs::write(dir.join(name), text).with_context(|| format!("writing {name}"))?;
    }
    Ok(())
}

fn open(addr: &str) -> Result<PivClient<VpcdReader>> {
    let reader = VpcdReader::connect(addr).map_err(|e| anyhow!("no card at {addr} ({e}). Start pqpiv-sim first"))?;
    Ok(PivClient::select(reader)?)
}

fn card_state(addr: &str, anchors: &[Certificate], intermediates: &[Certificate]) -> Result<CardState> {
    let mut card = open(addr)?;
    let Ok(der) = card.get_certificate(Slot::PqAuthentication) else {
        return Ok(CardState::Empty);
    };
    let Ok(cert) = pqpki::store::cert_from_der(&der) else {
        return Ok(CardState::Empty);
    };
    let holder = pqpki::extract_identity(&cert)
        .map(|id| id.cn)
        .unwrap_or_else(|_| "an unknown holder".into());
    // Valid for at least another day, or enroll again.
    let tomorrow = pqpki::validate::now() + Duration::from_secs(86_400);
    let ekus = [pqpki::oids::EKU_CLIENT_AUTH];
    Ok(
        match pqpki::validate_chain(&cert, intermediates, anchors, tomorrow, &ekus) {
            Ok(_) => CardState::EnrolledHere(holder),
            Err(_) => CardState::EnrolledElsewhere(holder),
        },
    )
}

async fn enroll(card_addr: &str, info: &HostedInfo, enrollment: &Enrollment) -> Result<()> {
    let addr = card_addr.to_owned();
    let (surname, given_name, pin) = (
        enrollment.surname.clone(),
        enrollment.given_name.clone(),
        enrollment.pin.clone(),
    );
    let request = tokio::task::spawn_blocking(move || generate(&addr, surname, given_name, &pin)).await??;
    log!(
        "hosted: keys generated on the card, asking {} for certificates",
        info.enroll
    );
    let (status, body) = net::request(&info.enroll, Method::POST, Some(serde_json::to_vec(&request)?)).await?;
    if !status.is_success() {
        bail!(
            "enrollment refused ({status}): {}",
            String::from_utf8_lossy(&body).trim()
        );
    }
    let response: Response = serde_json::from_slice(&body).context("reading the enrollment answer")?;
    let addr = card_addr.to_owned();
    let installed = response.clone();
    tokio::task::spawn_blocking(move || install(&addr, &installed)).await??;
    log!(
        "hosted: card enrolled for {} (EDIPI {}), {} certificates installed",
        response.common_name,
        response.edipi,
        response.certificates.len()
    );
    Ok(())
}

/// New keys in every slot, and the request signed by the new BA key.
fn generate(addr: &str, surname: String, given_name: String, pin: &str) -> Result<Request> {
    let mut card = open(addr)?;
    card.authenticate_admin(&DEFAULT_MANAGEMENT_KEY)
        .context("card management key (the simulator ships with the default one)")?;
    let mut keys = Vec::with_capacity(KEY_PLAN.len());
    for (slot, algorithm) in KEY_PLAN {
        let public = card
            .generate_key(slot, algorithm)
            .with_context(|| format!("generating {} in {:02X}", algorithm.name(), slot.id()))?;
        keys.push(Key::new(slot, algorithm, &public));
    }
    let time = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut request = Request {
        surname,
        given_name,
        middle_name: None,
        time,
        keys,
        proof: String::new(),
    };
    card.verify_pin(pin).context("PIN")?;
    let proof = card.sign(Slot::PqAuthentication, &request.statement());
    let _ = card.reset_pin_status();
    request.proof = B64.encode(proof.context("signing the enrollment request")?);
    Ok(request)
}

fn install(addr: &str, response: &Response) -> Result<()> {
    let mut card = open(addr)?;
    card.authenticate_admin(&DEFAULT_MANAGEMENT_KEY)
        .context("card management key")?;
    for issued in &response.certificates {
        let slot = Slot::from_id(issued.slot).ok_or_else(|| anyhow!("unknown slot {:02X}", issued.slot))?;
        let der = B64.decode(&issued.der).context("certificate encoding")?;
        card.put_certificate(slot, &der)
            .with_context(|| format!("writing the {:02X} certificate", slot.id()))?;
    }
    Ok(())
}
