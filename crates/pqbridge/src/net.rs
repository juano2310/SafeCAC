//! Reaching a hosted identity provider: HTTPS requests for its PKI and
//! enrollment, and a WebSocket that carries the post-quantum TLS connection
//! through hosting that only passes HTTP (Cloud Run, most proxies).
//!
//! The outer TLS is ordinary web TLS, checked against the public web roots.
//! The inner TLS is the ML-DSA-87 / ML-KEM-1024 handshake, end to end between
//! the card and the identity provider; the tunnel never sees inside it.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use axum::body::Bytes;
use axum::http::header::{CONNECTION, CONTENT_TYPE, HOST, USER_AGENT};
use axum::http::{Method, StatusCode};
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use pqtls::rustls::pki_types::ServerName;
use pqtls::rustls::{self, ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

/// A connected byte stream, plain or TLS.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

const MAX_RESPONSE: usize = 1024 * 1024;
/// A tunnel lasts one sign-in; this bounds a stuck one.
const TUNNEL_LIFETIME: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub secure: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Url {
    pub fn parse(url: &str) -> Result<Self> {
        let (scheme, rest) = url.split_once("://").ok_or_else(|| anyhow!("{url:?} is not a URL"))?;
        let secure = match scheme {
            "https" | "wss" => true,
            "http" | "ws" => false,
            other => bail!("unsupported URL scheme {other:?}"),
        };
        let (authority, path) = match rest.find(['/', '?']) {
            Some(i) if rest[i..].starts_with('/') => (&rest[..i], &rest[i..]),
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let default_port = if secure { 443 } else { 80 };
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (host, after) = v6
                .split_once(']')
                .ok_or_else(|| anyhow!("bad IPv6 address in {url:?}"))?;
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().context("bad port")?,
                None => default_port,
            };
            (host.to_owned(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (host.to_owned(), port.parse().context("bad port")?),
                None => (authority.to_owned(), default_port),
            }
        };
        if host.is_empty() {
            bail!("{url:?} has no host");
        }
        let path = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        Ok(Self {
            secure,
            host,
            port,
            path,
        })
    }

    /// The Host header value.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == if self.secure { 443 } else { 80 } {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Web TLS with the public roots, HTTP/1.1 only.
fn web_tls() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let roots = RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            let mut config =
                ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                    .with_safe_default_protocol_versions()
                    .expect("rustls protocol versions")
                    .with_root_certificates(roots)
                    .with_no_client_auth();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(config)
        })
        .clone()
}

pub async fn connect(url: &Url) -> Result<Box<dyn Io>> {
    let tcp = TcpStream::connect((url.host.as_str(), url.port))
        .await
        .with_context(|| format!("connecting to {}", url.authority()))?;
    if !url.secure {
        return Ok(Box::new(tcp));
    }
    let name = ServerName::try_from(url.host.clone()).context("server name")?;
    let tls = TlsConnector::from(web_tls())
        .connect(name, tcp)
        .await
        .with_context(|| format!("TLS to {}", url.host))?;
    Ok(Box::new(tls))
}

/// One HTTP/1.1 request; JSON in, whatever came back out.
pub async fn request(url: &str, method: Method, json: Option<Vec<u8>>) -> Result<(StatusCode, Bytes)> {
    let parsed = Url::parse(url)?;
    let io = connect(&parsed).await?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(&parsed.path)
        .header(HOST, parsed.authority())
        .header(CONNECTION, "close")
        .header(USER_AGENT, concat!("pqbridge/", env!("CARGO_PKG_VERSION")));
    if json.is_some() {
        builder = builder.header(CONTENT_TYPE, "application/json");
    }
    let response = sender
        .send_request(builder.body(Full::new(Bytes::from(json.unwrap_or_default())))?)
        .await
        .with_context(|| url.to_owned())?;
    let status = response.status();
    let body = Limited::new(response.into_body(), MAX_RESPONSE)
        .collect()
        .await
        .map_err(|e| anyhow!(e))?
        .to_bytes();
    Ok((status, body))
}

/// A `ws://` or `wss://` WebSocket, presented as a byte pipe for TLS.
pub async fn websocket(url: &str) -> Result<DuplexStream> {
    let parsed = Url::parse(url)?;
    let io = connect(&parsed).await?;
    let (ws, _) = tokio_tungstenite::client_async(url, io)
        .await
        .with_context(|| format!("WebSocket handshake with {url}"))?;
    let (near, far) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let _ = tokio::time::timeout(TUNNEL_LIFETIME, pump(ws, far)).await;
    });
    Ok(near)
}

/// Copy bytes between the pipe and binary WebSocket messages until either
/// side closes.
async fn pump<S: AsyncRead + AsyncWrite + Unpin>(ws: WebSocketStream<S>, pipe: DuplexStream) {
    let (mut tx, mut rx) = ws.split();
    let (mut from_tls, mut to_tls) = tokio::io::split(pipe);
    let up = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match from_tls.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(Message::binary(buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = tx.send(Message::Close(None)).await;
    };
    let down = async {
        while let Some(Ok(message)) = rx.next().await {
            match message {
                Message::Binary(data) => {
                    if to_tls.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
        let _ = to_tls.shutdown().await;
    };
    tokio::join!(up, down);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_urls_a_bridge_meets() {
        let u = Url::parse("wss://pqcac-123.us-central1.run.app/pq").unwrap();
        assert_eq!((u.secure, u.port, u.path.as_str()), (true, 443, "/pq"));
        assert_eq!(u.authority(), "pqcac-123.us-central1.run.app");
        let u = Url::parse("http://127.0.0.1:8080").unwrap();
        assert_eq!(
            (u.secure, u.host.as_str(), u.port, u.path.as_str()),
            (false, "127.0.0.1", 8080, "/")
        );
        assert_eq!(u.authority(), "127.0.0.1:8080");
        let u = Url::parse("ws://[::1]:9000/pq").unwrap();
        assert_eq!((u.host.as_str(), u.port), ("::1", 9000));
        assert_eq!(u.authority(), "[::1]:9000");
        assert!(Url::parse("ftp://x").is_err());
        assert!(Url::parse("https://").is_err());
    }
}
