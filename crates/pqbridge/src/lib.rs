//! The SafeCAC bridge.
//!
//! Browsers cannot present an ML-DSA-87 client certificate, so a small
//! reverse proxy on the user's machine does it for them. The service
//! provider sends the browser to the bridge's `/saml/sso`; the bridge asks
//! which of the card's certificates to use and then for the PIN, in prompts
//! on a local page. It verifies the PIN on the card, opens a TLS 1.3
//! connection to the identity provider's post-quantum listener (ML-KEM-1024,
//! the card signing the handshake with its ML-DSA-87 key), forwards the
//! request and hands the identity provider's answer back to the browser.
//!
//! Any maker's PIV card works too, in any PC/SC reader. A card without a
//! post-quantum key signs the same handshake with its classical PIV
//! authentication key (9A, ECDSA or RSA), and so does a card with both when
//! that certificate is the one chosen: the key exchange is still
//! ML-KEM-1024, and the identity provider tells the service provider that
//! the credential was classical.
//!
//! The PIN is asked for on every sign-in and the card's PIN status is reset
//! afterwards. The bridge listens on loopback only, answers only to its own
//! host name (no DNS rebinding) and forwards only `/saml/sso`.
//!
//! The identity provider is reached over TCP, or through a WebSocket
//! (`wss://…/pq`) when it is hosted somewhere that only passes HTTP; the
//! post-quantum TLS runs inside the tunnel either way.
#![forbid(unsafe_code)]

mod card;
mod logging;
mod pages;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Form, Query, Request, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use pqtls::rustls::pki_types::{CertificateDer, ServerName};
use pqtls::rustls::ClientConfig;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

pub use card::{
    choose_reader, pcsc_readers, CardError, CardReader, CardSession, CardSigner, ClassicalCardSigner, Inventory,
    SignInKey,
};
pub use logging::{log_file, quiet_terminal};
pub use pages::certificate_dialog;
pub use pqpiv_host::ApduMode;

const PENDING_TTL: Duration = Duration::from_secs(300);
const MAX_PENDING: usize = 32;
const MAX_BODY: usize = 64 * 1024;
const MAX_UPSTREAM_BODY: usize = 1024 * 1024;

/// The version: the release tag the build was made for (`SAFECAC_VERSION`
/// when it was built), or the crate's.
pub const VERSION: &str = match option_env!("SAFECAC_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

/// A log line, with the time: on the terminal, and in the log file while
/// the background bridge's log is on.
pub fn log(message: std::fmt::Arguments<'_>) {
    logging::write(&stamped(message), true);
}

/// A line for the log file only, such as each request the bridge answers.
pub fn detail(message: std::fmt::Arguments<'_>) {
    if logging::to_file() {
        logging::write(&stamped(message), false);
    }
}

fn stamped(message: std::fmt::Arguments<'_>) -> String {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z {message}",
        now.year(),
        now.month() as u8,
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

macro_rules! log {
    ($($arg:tt)*) => { $crate::log(format_args!($($arg)*)) };
}

macro_rules! detail {
    ($($arg:tt)*) => { $crate::detail(format_args!($($arg)*)) };
}

pub mod background;
pub mod hosted;
pub mod link;
pub mod net;

pub struct BridgeConfig {
    /// Where the card is: the simulator over vpcd, or a PC/SC reader.
    pub card: CardReader,
    /// Short or extended APDUs; `Auto` asks the card.
    pub apdu: ApduMode,
    /// Where the identity provider's post-quantum listener is: `host:port`,
    /// or a `ws://` / `wss://` tunnel URL.
    pub idp_addr: String,
    /// The name in its TLS certificate (and the Host header sent).
    pub idp_name: String,
    /// Trust anchors for the identity provider's certificate.
    pub anchors: Vec<pqpki::Certificate>,
    /// Intermediate CAs, for both directions: to build the server's path
    /// and to send after the card's certificate.
    pub intermediates: Vec<pqpki::Certificate>,
}

struct Pending {
    request: Forwarded,
    created: Instant,
    /// The reader the card answered in.
    reader: String,
    /// The card's sign-in certificates, as the chooser showed them.
    candidates: Vec<SignInKey>,
    /// The one picked in the chooser.
    chosen: Option<SignInKey>,
}

/// The single sign-on request to replay on the post-quantum listener.
#[derive(Clone)]
pub struct Forwarded {
    pub method: Method,
    pub path_and_query: String,
    pub content_type: Option<HeaderValue>,
    pub body: Bytes,
}

/// What the bridge says for a path it does not serve; a second bridge looks
/// for it to tell that one is already running.
pub const NOT_FORWARDED: &str = "The bridge only forwards single sign-on requests.";

pub struct Bridge {
    config: BridgeConfig,
    allowed_hosts: Vec<String>,
    pending: Mutex<HashMap<String, Pending>>,
    /// One sign-in at a time: one card.
    flow: tokio::sync::Mutex<()>,
    /// Where `/__pqcac/link` sends a browser: the hosted service's link page
    /// and the current one-time code, while the link is up.
    link: Mutex<Option<(String, String)>>,
    /// The hosted service's link page, when the bridge has one.
    link_page: Mutex<Option<String>>,
    /// The task that keeps the link up.
    link_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Wakes that task from its wait between tries, for a browser waiting at
    /// `/__pqcac/link`.
    link_wake: tokio::sync::Notify,
}

/// What came back from the identity provider.
pub struct Upstream {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub tls: String,
}

impl Bridge {
    pub fn new(config: BridgeConfig, listen: SocketAddr) -> anyhow::Result<Arc<Self>> {
        anyhow::ensure!(
            listen.ip().is_loopback(),
            "the bridge must listen on a loopback address, not {listen}"
        );
        let port = listen.port();
        let allowed_hosts = vec![
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            format!("[::1]:{port}"),
        ];
        Ok(Arc::new(Self {
            config,
            allowed_hosts,
            pending: Mutex::new(HashMap::new()),
            flow: tokio::sync::Mutex::new(()),
            link: Mutex::new(None),
            link_page: Mutex::new(None),
            link_task: Mutex::new(None),
            link_wake: tokio::sync::Notify::new(),
        }))
    }

    /// Link this bridge to a hosted service: report its cards over
    /// `link_url`, and send browsers to `link_page` to link them.
    pub fn link_to(self: &Arc<Self>, link_url: String, link_page: String) {
        *self.link_page.lock().expect("link lock") = Some(link_page);
        let task = link::spawn(self.clone(), link_url);
        if let Some(old) = self.link_task.lock().expect("link lock").replace(task) {
            old.abort();
        }
    }

    /// End the link to the hosted service, if there is one.
    pub fn unlink(&self) {
        if let Some(task) = self.link_task.lock().expect("link lock").take() {
            task.abort();
        }
        self.set_link_code(None);
    }

    fn set_link_code(&self, code: Option<String>) {
        let page = self.link_page.lock().expect("link lock").clone();
        *self.link.lock().expect("link lock") = page.zip(code);
    }

    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/", get(status_page))
            .route("/saml/sso", get(begin).post(begin))
            .route("/__pqcac/cert", post(choose))
            .route("/__pqcac/link", get(link_browser))
            .route("/__pqcac/pin", post(unlock))
            .fallback(|| async { pages::page(StatusCode::NOT_FOUND, "Not found", NOT_FORWARDED, None) })
            .layer(DefaultBodyLimit::max(MAX_BODY))
            .layer(middleware::from_fn_with_state(self.clone(), check_host))
            .layer(middleware::from_fn(record))
            .with_state(self.clone())
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> anyhow::Result<()> {
        log!(
            "pqbridge: listening on http://{} | card: {} | identity provider {} ({})",
            listener.local_addr()?,
            self.config.card,
            self.config.idp_name,
            self.config.idp_addr
        );
        axum::serve(listener, self.router()).await?;
        Ok(())
    }

    /// The card's certificate and the configured intermediates above it, up
    /// to (not including) a root. The identity provider has its own copies
    /// too; these help when it does not.
    fn client_chain(&self, card_cert: Vec<u8>) -> Vec<CertificateDer<'static>> {
        let mut issuer = pqpki::store::cert_from_der(&card_cert)
            .ok()
            .map(|leaf| leaf.tbs_certificate().issuer().clone());
        let mut chain = vec![CertificateDer::from(card_cert)];
        while let Some(name) = issuer.take() {
            let Some(ca) = self
                .config
                .intermediates
                .iter()
                .find(|c| c.tbs_certificate().subject() == &name)
            else {
                break;
            };
            let self_signed = ca.tbs_certificate().issuer() == ca.tbs_certificate().subject();
            if self_signed || chain.len() >= pqpki::validate::MAX_CHAIN_DEPTH {
                break;
            }
            let Ok(der) = pqpki::store::cert_to_der(ca) else { break };
            chain.push(CertificateDer::from(der));
            issuer = Some(ca.tbs_certificate().issuer().clone());
        }
        chain
    }

    /// Open the card and read the key it signs in with.
    async fn read_card(&self) -> Result<Result<SignInKey, CardError>, tokio::task::JoinError> {
        let (reader, apdu) = (self.config.card.clone(), self.config.apdu);
        tokio::task::spawn_blocking(move || CardSession::open(&reader, apdu).and_then(|mut c| c.sign_in_key())).await
    }

    /// Open the card and read everything it holds, and the name of the
    /// reader it is in.
    async fn read_inventory(&self) -> Result<Result<(String, Inventory), CardError>, tokio::task::JoinError> {
        let (reader, apdu) = (self.config.card.clone(), self.config.apdu);
        tokio::task::spawn_blocking(move || {
            let mut session = CardSession::open(&reader, apdu)?;
            let inventory = session.inventory()?;
            Ok((session.reader().to_owned(), inventory))
        })
        .await
    }

    /// Open the card and read every key it could sign in with, and the name
    /// of the reader it is in.
    async fn read_candidates(&self) -> Result<Result<(String, Vec<SignInKey>), CardError>, tokio::task::JoinError> {
        let (reader, apdu) = (self.config.card.clone(), self.config.apdu);
        tokio::task::spawn_blocking(move || {
            let mut session = CardSession::open(&reader, apdu)?;
            let candidates = session.candidates()?;
            Ok((session.reader().to_owned(), candidates))
        })
        .await
    }

    /// TLS 1.3 to the identity provider with the card's key, one HTTP request.
    pub async fn forward(&self, tls_config: Arc<ClientConfig>, request: Forwarded) -> anyhow::Result<Upstream> {
        let addr = &self.config.idp_addr;
        let name = &self.config.idp_name;
        if addr.starts_with("ws://") || addr.starts_with("wss://") {
            let pipe = net::websocket(addr).await?;
            exchange(pipe, tls_config, name, name, request).await
        } else {
            let tcp = TcpStream::connect(addr)
                .await
                .with_context(|| format!("connecting to {addr}"))?;
            let port = addr.rsplit(':').next().unwrap_or("443");
            exchange(tcp, tls_config, name, &format!("{name}:{port}"), request).await
        }
    }

    fn remember(&self, pending: Pending) -> Option<String> {
        let mut map = self.pending.lock().expect("pending lock");
        map.retain(|_, p| p.created.elapsed() < PENDING_TTL);
        if map.len() >= MAX_PENDING {
            return None;
        }
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).ok()?;
        let id = hex::encode(id);
        map.insert(id.clone(), pending);
        Some(id)
    }
}

/// The post-quantum TLS handshake over `stream` (TCP, a tunnel or an
/// in-process pipe), then one HTTP request on it.
pub async fn exchange<S>(
    stream: S,
    tls_config: Arc<ClientConfig>,
    server_name: &str,
    host: &str,
    request: Forwarded,
) -> anyhow::Result<Upstream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let name = ServerName::try_from(server_name.to_owned())?;
    let tls = TlsConnector::from(tls_config)
        .connect(name, stream)
        .await
        .context("TLS handshake with the identity provider")?;
    let described = pqtls::describe(tls.get_ref().1);
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut builder = hyper::Request::builder()
        .method(request.method)
        .uri(request.path_and_query)
        .header(header::HOST, host)
        .header(header::CONNECTION, "close");
    if let Some(content_type) = request.content_type {
        builder = builder.header(header::CONTENT_TYPE, content_type);
    }
    let response = sender.send_request(builder.body(Full::new(request.body))?).await?;
    let status = response.status();
    let headers = response.headers().clone();
    let body = Limited::new(response.into_body(), MAX_UPSTREAM_BODY)
        .collect()
        .await
        .map_err(|e| anyhow!(e))?
        .to_bytes();
    Ok(Upstream {
        status,
        headers,
        body,
        tls: described,
    })
}

/// Each request and what it got, in the log file while it is on: the path
/// only, never the query, which carries the sign-in request.
async fn record(request: Request, next: Next) -> Response {
    if !logging::to_file() {
        return next.run(request).await;
    }
    let (method, path) = (request.method().clone(), request.uri().path().to_owned());
    let started = Instant::now();
    let response = next.run(request).await;
    detail!(
        "bridge: {method} {path} answered {} in {} ms",
        response.status().as_u16(),
        started.elapsed().as_millis()
    );
    response
}

/// Whether a SafeCAC bridge answers at `listen`: its answer for a path it
/// does not serve, which asks nothing of the card.
pub async fn running_at(listen: SocketAddr) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let ask = async {
        let mut stream = TcpStream::connect(listen).await.ok()?;
        let request = format!("GET /__pqcac/who HTTP/1.1\r\nHost: {listen}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut answer = Vec::new();
        stream.take(64 * 1024).read_to_end(&mut answer).await.ok()?;
        Some(String::from_utf8_lossy(&answer).contains(NOT_FORWARDED))
    };
    tokio::time::timeout(Duration::from_secs(2), ask)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

async fn check_host(State(bridge): State<Arc<Bridge>>, request: Request, next: Next) -> Response {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    if !bridge.allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
        return pages::page(
            StatusCode::MISDIRECTED_REQUEST,
            "Misdirected request",
            "The bridge only answers to its own loopback address.",
            Some("bad_host"),
        );
    }
    next.run(request).await
}

async fn status_page(State(bridge): State<Arc<Bridge>>) -> Response {
    let card = match bridge.read_card().await {
        Ok(Ok(key)) => Ok(key),
        Ok(Err(e)) => Err(e.to_string()),
        Err(e) => Err(format!("card check failed: {e}")),
    };
    pages::status(
        &bridge.config.card.to_string(),
        &bridge.config.idp_name,
        &bridge.config.idp_addr,
        card.as_ref().map_err(String::as_str),
    )
}

/// Link the browser to this bridge: send it to the hosted service with the
/// current one-time code. Only to the service the bridge was started with.
#[derive(Deserialize)]
struct LinkTo {
    /// Where the service shows the browser once linked: `check` for the
    /// card check, otherwise the sign-in screen.
    #[serde(default)]
    to: String,
}

async fn link_browser(State(bridge): State<Arc<Bridge>>, Query(to): Query<LinkTo>) -> Response {
    // Only a word the service knows goes on, never a free address.
    let to = if to.to == "check" { "&to=check" } else { "" };
    let Some(service) = bridge.link_page.lock().expect("link lock").clone() else {
        return pages::page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Not connected",
            "The bridge is not connected to a hosted service. Start it with --hosted, wait for it to connect, then try again.",
            Some("not_linked"),
        );
    };
    // The link is down for a moment whenever the service ends the connection
    // or restarts: have it try again at once, and wait for its next code.
    let deadline = Instant::now() + LINK_WAIT;
    loop {
        let link = bridge.link.lock().expect("link lock").clone();
        if let Some((page, code)) = link {
            return (
                StatusCode::SEE_OTHER,
                [
                    (header::LOCATION, format!("{page}?code={code}{to}")),
                    (header::CACHE_CONTROL, "no-store".to_owned()),
                ],
            )
                .into_response();
        }
        if Instant::now() >= deadline {
            break;
        }
        bridge.link_wake.notify_one();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let host = net::Url::parse(&service).map_or(service, |url| url.host);
    pages::page(
        StatusCode::SERVICE_UNAVAILABLE,
        "Not connected",
        &format!(
            "The bridge cannot reach {host} right now. It keeps trying: check this computer's internet connection, then try again."
        ),
        Some("not_linked"),
    )
}

/// How long `/__pqcac/link` waits for the link to the hosted service to come
/// back. It is down for a moment whenever the service ends the connection,
/// as Cloud Run does to every request after a few minutes, or restarts.
const LINK_WAIT: Duration = if cfg!(test) {
    Duration::from_secs(1)
} else {
    Duration::from_secs(10)
};

/// Take `name=value` out of a path and query, for a parameter meant for the
/// bridge and not the identity provider.
fn take_parameter(path_and_query: &str, name: &str) -> (String, Option<String>) {
    let Some((path, query)) = path_and_query.split_once('?') else {
        return (path_and_query.to_owned(), None);
    };
    let mut found = None;
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| match pair.split_once('=') {
            Some((key, value)) if key == name => {
                found = Some(value.to_owned());
                false
            }
            _ => true,
        })
        .collect();
    let rest = if kept.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", kept.join("&"))
    };
    (rest, found)
}

async fn begin(
    State(bridge): State<Arc<Bridge>>,
    method: Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // A certificate already chosen on the hosted service's page.
    let (path_and_query, preselected) = take_parameter(
        uri.path_and_query().map(|p| p.as_str()).unwrap_or("/saml/sso"),
        "pqcac_key",
    );
    let (reader, candidates) = match bridge.read_candidates().await {
        Ok(Ok(found)) => found,
        Ok(Err(e)) => return pages::card_problem(&e),
        Err(e) => {
            return pages::page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Card check failed",
                &e.to_string(),
                None,
            )
        }
    };
    let pending = Pending {
        request: Forwarded {
            method,
            path_and_query,
            content_type: headers.get(header::CONTENT_TYPE).cloned(),
            body,
        },
        created: Instant::now(),
        reader: reader.clone(),
        candidates: candidates.clone(),
        chosen: preselected.and_then(|wanted| {
            candidates
                .iter()
                .find(|key| key.reference().eq_ignore_ascii_case(&wanted))
                .cloned()
        }),
    };
    let chosen = pending.chosen.clone();
    match bridge.remember(pending) {
        Some(id) => match chosen {
            Some(key) => pages::pin(&id, &key, &bridge.config.idp_name, None),
            None => pages::certificate(&id, &reader, &candidates, &bridge.config.idp_name),
        },
        None => pages::page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Too many sign-ins waiting",
            "Finish or close the other sign-in pages first.",
            Some("too_many_pending"),
        ),
    }
}

#[derive(Deserialize)]
struct PinForm {
    pending: String,
    #[serde(default)]
    pin: String,
    /// Set by the prompt's Cancel button.
    #[serde(default)]
    cancel: Option<String>,
}

#[derive(Deserialize)]
struct CertificateForm {
    pending: String,
    /// The chosen certificate's key reference: "BA", "9A".
    #[serde(default)]
    key: String,
    /// Set by the chooser's Cancel button.
    #[serde(default)]
    cancel: Option<String>,
}

/// Accept a prompt's form only from the bridge's own page. Browsers send Fetch
/// Metadata (`Sec-Fetch-Site`), which a page cannot forge, and the Origin
/// must be ours when present. A browser sends `Origin: null` for a form on a
/// page with a strict referrer policy, so null passes only when Fetch
/// Metadata says the request is same-origin.
fn same_origin(headers: &HeaderMap) -> bool {
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    let site = headers
        .get(HeaderName::from_static("sec-fetch-site"))
        .and_then(|s| s.to_str().ok());
    let origin_ok = match headers.get(header::ORIGIN).map(|o| o.to_str().unwrap_or("")) {
        None => true,
        Some("null") => site == Some("same-origin"),
        Some(origin) => origin == format!("http://{host}"),
    };
    origin_ok && matches!(site, None | Some("same-origin") | Some("none"))
}

fn expired() -> Response {
    pages::page(
        StatusCode::BAD_REQUEST,
        "Sign-in expired",
        "Start again from the application you were signing in to.",
        Some("expired"),
    )
}

/// The certificate chooser's answer: remember the choice and ask for the
/// PIN. The card is not touched until the PIN arrives.
async fn choose(State(bridge): State<Arc<Bridge>>, headers: HeaderMap, Form(form): Form<CertificateForm>) -> Response {
    if !same_origin(&headers) {
        return pages::page(
            StatusCode::FORBIDDEN,
            "Refused",
            "A certificate can only be chosen on the bridge's own page.",
            Some("cross_origin"),
        );
    }
    let idp = &bridge.config.idp_name;
    let mut map = bridge.pending.lock().expect("pending lock");
    let Some(waiting) = map.get_mut(&form.pending).filter(|p| p.created.elapsed() < PENDING_TTL) else {
        return expired();
    };
    if form.cancel.is_some() {
        let holder = waiting
            .candidates
            .first()
            .map(|key| key.holder.clone())
            .unwrap_or_default();
        map.remove(&form.pending);
        log!("sign-in for {holder} cancelled at the certificate chooser");
        return pages::cancelled();
    }
    let wanted = form.key.trim();
    let chosen = waiting
        .candidates
        .iter()
        .find(|key| key.reference().eq_ignore_ascii_case(wanted))
        .cloned();
    match chosen {
        Some(key) => {
            waiting.chosen = Some(key.clone());
            pages::pin(&form.pending, &key, idp, None)
        }
        // An answer that names no certificate shows the chooser again.
        None => pages::certificate(&form.pending, &waiting.reader, &waiting.candidates, idp),
    }
}

async fn unlock(State(bridge): State<Arc<Bridge>>, headers: HeaderMap, Form(form): Form<PinForm>) -> Response {
    if !same_origin(&headers) {
        return pages::page(
            StatusCode::FORBIDDEN,
            "Refused",
            "The PIN can only be sent from the bridge's own page.",
            Some("cross_origin"),
        );
    }
    let _flow = bridge.flow.lock().await;
    let found = {
        let map = bridge.pending.lock().expect("pending lock");
        map.get(&form.pending)
            .filter(|p| p.created.elapsed() < PENDING_TTL)
            .map(|p| {
                (
                    p.request.clone(),
                    p.reader.clone(),
                    p.candidates.clone(),
                    p.chosen.clone(),
                )
            })
    };
    let Some((request, card_reader, candidates, chosen)) = found else {
        return expired();
    };
    if form.cancel.is_some() {
        bridge.pending.lock().expect("pending lock").remove(&form.pending);
        let holder = candidates.first().map(|key| key.holder.as_str()).unwrap_or_default();
        log!("sign-in for {holder} cancelled at the PIN prompt");
        return pages::cancelled();
    }
    // The PIN comes after the chooser; without a choice, show the chooser.
    let Some(shown) = chosen else {
        return pages::certificate(&form.pending, &card_reader, &candidates, &bridge.config.idp_name);
    };

    let (reader, apdu) = (bridge.config.card.clone(), bridge.config.apdu);
    let (pin, wanted) = (form.pin, shown.key_reference);
    let opened = tokio::task::spawn_blocking(move || {
        let mut session = CardSession::open(&reader, apdu)?;
        session.choose(wanted)?;
        let key = session.sign_in_key()?;
        let cert = session.certificate()?;
        session.verify_pin(&pin)?;
        Ok::<_, CardError>((session, key, cert))
    })
    .await;
    let (session, key, cert) = match opened {
        Ok(Ok(opened)) => opened,
        Ok(Err(CardError::WrongPin(left))) => {
            return pages::pin(
                &form.pending,
                &shown,
                &bridge.config.idp_name,
                Some(&pqui::wrong_pin(left)),
            )
        }
        Ok(Err(CardError::BadPinFormat)) => {
            return pages::pin(
                &form.pending,
                &shown,
                &bridge.config.idp_name,
                Some("The PIN is 6 to 8 digits."),
            )
        }
        Ok(Err(e)) => return pages::card_problem(&e),
        Err(e) => {
            return pages::page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Card check failed",
                &e.to_string(),
                None,
            )
        }
    };

    let reader_name = match session.apdu_mode() {
        Some(ApduMode::Extended) => format!("{}, extended APDUs", session.reader()),
        _ => format!("{}, short APDUs", session.reader()),
    };
    let session = Arc::new(Mutex::new(session));
    let verifier = pqtls::ServerVerifier::new(bridge.config.anchors.clone(), bridge.config.intermediates.clone());
    // The chosen key signs: the post-quantum one itself, a classical 9A key
    // what pqtls prepares for it. The key exchange is ML-KEM-1024 either way.
    let certified = if key.post_quantum {
        Ok(pqtls::certified_key(
            bridge.client_chain(cert),
            Arc::new(card::CardSigner(session.clone())),
        ))
    } else {
        pqtls::classical_certified_key(
            bridge.client_chain(cert),
            Arc::new(card::ClassicalCardSigner(session.clone())),
        )
    };
    let result = match certified.and_then(|certified| pqtls::client_config(verifier, certified)) {
        Ok(config) => tokio::time::timeout(Duration::from_secs(30), bridge.forward(Arc::new(config), request))
            .await
            .unwrap_or_else(|_| Err(anyhow!("the identity provider did not answer in time"))),
        Err(e) => Err(e.into()),
    };
    // Whatever happened, the card is locked and disconnected before the
    // next sign-in.
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(mut s) = session.lock() {
            s.close();
        }
    })
    .await;

    match result {
        Ok(upstream) => {
            bridge.pending.lock().expect("pending lock").remove(&form.pending);
            log!(
                "bridge: {} ({}) via {reader_name} -> {} [{}] answered {}",
                key.holder,
                key.describe(),
                bridge.config.idp_name,
                upstream.tls,
                upstream.status
            );
            passthrough(upstream)
        }
        Err(e) => {
            log!(
                "bridge: {} ({}) via {reader_name} -> {} failed: {e:#}",
                key.holder,
                key.describe(),
                bridge.config.idp_name
            );
            pages::page(
                StatusCode::BAD_GATEWAY,
                "Could not sign in",
                &format!("The post-quantum connection to the identity provider failed: {e:#}"),
                Some("upstream_failed"),
            )
        }
    }
}

/// The identity provider's answer, with only the headers that matter to it.
pub fn passthrough(upstream: Upstream) -> Response {
    const KEEP: [HeaderName; 7] = [
        header::CONTENT_TYPE,
        header::CONTENT_SECURITY_POLICY,
        header::CACHE_CONTROL,
        header::LOCATION,
        header::X_FRAME_OPTIONS,
        header::REFERRER_POLICY,
        header::X_CONTENT_TYPE_OPTIONS,
    ];
    let mut response = (upstream.status, upstream.body).into_response();
    for name in KEEP {
        if let Some(value) = upstream.headers.get(&name) {
            response.headers_mut().insert(name, value.clone());
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A bridge on a free port whose link page, if any, is at `service`.
    async fn bridge(service: Option<&str>) -> (Arc<Bridge>, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen = listener.local_addr().unwrap();
        let config = BridgeConfig {
            card: CardReader::Simulator("127.0.0.1:9".into()),
            apdu: ApduMode::Auto,
            idp_addr: "127.0.0.1:9".into(),
            idp_name: "idp.test".into(),
            anchors: Vec::new(),
            intermediates: Vec::new(),
        };
        let bridge = Bridge::new(config, listen).unwrap();
        *bridge.link_page.lock().unwrap() = service.map(str::to_owned);
        tokio::spawn(bridge.clone().serve(listener));
        (bridge, listen)
    }

    async fn get(listen: SocketAddr, path: &str) -> String {
        let mut stream = TcpStream::connect(listen).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: {listen}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response.to_ascii_lowercase()
    }

    #[tokio::test]
    async fn a_browser_waits_while_the_link_comes_back() {
        let (bridge, listen) = bridge(Some("https://service.test/login/link")).await;
        let later = bridge.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            later.set_link_code(Some("c0de".into()));
        });
        let response = get(listen, "/__pqcac/link?to=check").await;
        assert!(response.starts_with("http/1.1 303"), "{response}");
        assert!(
            response.contains("location: https://service.test/login/link?code=c0de&to=check\r\n"),
            "{response}"
        );
    }

    #[tokio::test]
    async fn a_link_that_stays_down_names_the_service() {
        let (_bridge, listen) = bridge(Some("https://service.test/login/link")).await;
        let started = Instant::now();
        let response = get(listen, "/__pqcac/link").await;
        assert!(started.elapsed() >= LINK_WAIT, "it waits for the link first");
        assert!(response.starts_with("http/1.1 503"), "{response}");
        assert!(response.contains("cannot reach service.test right now"), "{response}");
    }

    #[tokio::test]
    async fn a_bridge_without_a_service_says_so_at_once() {
        let (_bridge, listen) = bridge(None).await;
        let started = Instant::now();
        let response = get(listen, "/__pqcac/link").await;
        assert!(started.elapsed() < LINK_WAIT);
        assert!(response.starts_with("http/1.1 503"), "{response}");
        assert!(response.contains("start it with --hosted"), "{response}");
    }

    #[test]
    fn a_bridge_parameter_comes_out_of_the_query() {
        assert_eq!(
            take_parameter("/saml/sso?SAMLRequest=abc&pqcac_key=9A", "pqcac_key"),
            ("/saml/sso?SAMLRequest=abc".to_owned(), Some("9A".to_owned()))
        );
        assert_eq!(
            take_parameter("/saml/sso?pqcac_key=BA&SAMLRequest=abc&RelayState=x", "pqcac_key"),
            (
                "/saml/sso?SAMLRequest=abc&RelayState=x".to_owned(),
                Some("BA".to_owned())
            )
        );
        assert_eq!(take_parameter("/saml/sso?SAMLRequest=abc", "pqcac_key").1, None);
        assert_eq!(take_parameter("/saml/sso", "pqcac_key"), ("/saml/sso".to_owned(), None));
        assert_eq!(take_parameter("/saml/sso?pqcac_key=9A", "pqcac_key").0, "/saml/sso");
    }
}
