use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use pqbridge::background::{self, LogSwitch};
use pqbridge::hosted::{self, Enrollment};
use pqbridge::{ApduMode, Bridge, BridgeConfig, CardReader};

/// SafeCAC bridge: sign in from a browser with the card.
///
/// The installers run a bridge in the background, safecac-bridge, from the
/// moment you sign in to the computer; the commands control it. The options
/// run a bridge here instead, for as long as this window is open.
#[derive(Parser)]
#[command(version = pqbridge::VERSION, args_conflicts_with_subcommands = true)]
struct Args {
    #[command(subcommand)]
    command: Option<Background>,
    /// Loopback address for the browser. The SSO URL registered with the
    /// service provider is http://<this>/saml/sso. Default 127.0.0.1:7443,
    /// or the address a hosted service names.
    #[arg(long)]
    listen: Option<SocketAddr>,
    /// The card simulator's reader address (the vpcd protocol over TCP).
    #[arg(long, default_value = "127.0.0.1:35963")]
    card: String,
    /// Use a card in a PC/SC reader instead of the simulator: the reader's
    /// name, a part of its name, its number in --list-readers, or "auto"
    /// for the first reader with a card. Any maker's PIV card works; one
    /// without a post-quantum key signs in with its classical 9A key.
    /// With --hosted, the card is used as it is, and its certificate must
    /// come from the hosted service's PKI.
    #[arg(long)]
    reader: Option<String>,
    /// List the PC/SC readers and exit.
    #[arg(long)]
    list_readers: bool,
    /// APDU framing: "auto" asks the card at each connection; "short"
    /// (command chaining) works with every PIV card; "extended" is faster
    /// on cards that take it.
    #[arg(long, value_enum, default_value_t = Apdu::Auto)]
    apdu: Apdu,
    /// Use a hosted SafeCAC service (https://…): fetch its PKI, enroll the
    /// card with its test CA when needed, and reach its identity provider
    /// through a WebSocket tunnel. Replaces --idp-addr, --idp-name, --trust
    /// and --intermediate.
    #[arg(long)]
    hosted: Option<String>,
    /// Hosted enrollment: the holder's surname.
    #[arg(long, default_value = "DOE")]
    surname: String,
    /// Hosted enrollment: the holder's given name.
    #[arg(long, default_value = "JANE")]
    given_name: String,
    /// Hosted enrollment: the card's PIN, which unlocks the key that signs
    /// the request.
    #[arg(long, default_value = "123456")]
    pin: String,
    /// Hosted enrollment: re-key a card that is enrolled with another PKI.
    #[arg(long)]
    replace_keys: bool,
    /// Hosted mode: where to save the service's CA certificates.
    #[arg(long, default_value = "hosted-pki")]
    save_pki: PathBuf,
    /// The identity provider's post-quantum listener: host:port, or a
    /// ws:// or wss:// tunnel URL.
    #[arg(long, default_value = "127.0.0.1:8443")]
    idp_addr: String,
    /// The name in the identity provider's TLS certificate.
    #[arg(long, default_value = "idp.safecac.test")]
    idp_name: String,
    /// Trust anchor for the identity provider's certificate.
    #[arg(long, default_value = "demo/pki/root-ca.pem")]
    trust: PathBuf,
    /// Intermediate CA certificates (repeatable): those above the card's
    /// certificate are sent after it, and all are used to build the
    /// server's path.
    #[arg(long, default_values = ["demo/pki/id-ca.pem", "demo/pki/sw-ca.pem"])]
    intermediate: Vec<PathBuf>,
}

/// The bridge that runs in the background (docs/bridge.md).
#[derive(Subcommand)]
enum Background {
    /// Start the background bridge, unless it runs. It also starts each time
    /// you sign in to the computer.
    Start,
    /// Stop the background bridge until it is started again or you next sign
    /// in.
    Stop,
    /// The background bridge's log: on, off, or follow (on, showing new lines
    /// as they come). With nothing, whether it is on and where it is.
    Logs {
        #[arg(value_enum)]
        switch: Option<LogSwitch>,
    },
    /// The hosted service the background bridge connects to: an address, or
    /// "default" for https://try.safecac.com. With nothing, the one it uses.
    Service { url: Option<String> },
}

#[derive(Clone, Copy, ValueEnum)]
enum Apdu {
    Auto,
    Short,
    Extended,
}

impl From<Apdu> for ApduMode {
    fn from(apdu: Apdu) -> Self {
        match apdu {
            Apdu::Auto => ApduMode::Auto,
            Apdu::Short => ApduMode::Short,
            Apdu::Extended => ApduMode::Extended,
        }
    }
}

fn list_readers() -> Result<()> {
    let readers = pqbridge::pcsc_readers().map_err(|e| anyhow!(e))?;
    if readers.is_empty() {
        println!("No PC/SC reader is connected.");
    }
    for (index, (name, card)) in readers.iter().enumerate() {
        println!("{index}: {name}{}", if *card { "  (card present)" } else { "" });
    }
    Ok(())
}

fn certs(path: &Path) -> Result<Vec<pqpki::Certificate>> {
    pqpki::store::read_certs(path)
        .map_err(|e| anyhow!(e))
        .with_context(|| format!("reading {}", path.display()))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    match &args.command {
        Some(Background::Start) => return background::start(),
        Some(Background::Stop) => return background::stop(),
        Some(Background::Logs { switch }) => return background::logs(*switch),
        Some(Background::Service { url }) => return background::service(url.as_deref()),
        None => {}
    }
    if args.list_readers {
        return list_readers();
    }
    let mut listen = args.listen.unwrap_or(SocketAddr::from(([127, 0, 0, 1], 7443)));
    let mut link = None;
    let mut next_step = None;
    let config = match &args.hosted {
        Some(url) => {
            let enrollment = Enrollment {
                surname: args.surname.clone(),
                given_name: args.given_name.clone(),
                pin: args.pin.clone(),
                replace: args.replace_keys,
            };
            let (config, info) = match &args.reader {
                Some(reader) => hosted::prepare_reader(url, reader, &args.save_pki).await?,
                None => hosted::prepare(url, &args.card, &enrollment, &args.save_pki).await?,
            };
            match args.listen {
                None => {
                    listen = info
                        .bridge_listen
                        .parse()
                        .with_context(|| format!("the service's bridge address {:?}", info.bridge_listen))?;
                }
                Some(own) if own.to_string() != info.bridge_listen => eprintln!(
                    "pqbridge: the hosted demo sends browsers to {}, but this bridge listens on {own}",
                    info.bridge_listen
                ),
                Some(_) => {}
            }
            next_step = Some(format!(
                "pqbridge: open {} and choose \"connect your card reader\"",
                info.demo
            ));
            link = (!info.link.is_empty()).then(|| (info.link.clone(), format!("{}/link", info.demo)));
            config
        }
        None => {
            let mut intermediates = Vec::new();
            for path in &args.intermediate {
                intermediates.extend(certs(path)?);
            }
            BridgeConfig {
                card: match &args.reader {
                    Some(reader) => CardReader::Pcsc(reader.clone()),
                    None => CardReader::Simulator(args.card.clone()),
                },
                apdu: args.apdu.into(),
                idp_addr: args.idp_addr.clone(),
                idp_name: args.idp_name.clone(),
                anchors: certs(&args.trust)?,
                intermediates,
            }
        }
    };
    let bridge = Bridge::new(config, listen)?;
    let listener = listen_on(listen).await?;
    if let Some(next_step) = next_step {
        eprintln!("{next_step}");
    }
    if let Some((link_url, link_page)) = link {
        bridge.link_to(link_url, link_page);
    }
    bridge.serve(listener).await
}

/// Listen on `listen`, or say plainly why the bridge cannot: most often
/// another bridge already runs there, the one in the background or one
/// started in a terminal earlier.
async fn listen_on(listen: SocketAddr) -> Result<tokio::net::TcpListener> {
    match tokio::net::TcpListener::bind(listen).await {
        Ok(listener) => Ok(listener),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            if pqbridge::running_at(listen).await {
                bail!(
                    "a SafeCAC bridge is already running at http://{listen}. Use that one, or stop it (pqbridge stop \
                     for the one in the background, Ctrl+C in its window for another) and start this one again."
                );
            }
            bail!("another program is using {listen}, where the bridge listens. Close it, then start the bridge again.")
        }
        Err(e) => Err(e).with_context(|| format!("listening on {listen}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_second_bridge_says_one_is_running() {
        let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen = first.local_addr().unwrap();
        let config = BridgeConfig {
            card: CardReader::Simulator("127.0.0.1:9".into()),
            apdu: ApduMode::Auto,
            idp_addr: "127.0.0.1:9".into(),
            idp_name: "idp.test".into(),
            anchors: Vec::new(),
            intermediates: Vec::new(),
        };
        tokio::spawn(Bridge::new(config, listen).unwrap().serve(first));
        let error = listen_on(listen).await.unwrap_err().to_string();
        assert!(
            error.starts_with("a SafeCAC bridge is already running at http://127.0.0.1:"),
            "{error}"
        );

        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = other.local_addr().unwrap();
        let error = listen_on(taken).await.unwrap_err().to_string();
        assert!(error.starts_with("another program is using 127.0.0.1:"), "{error}");
    }
}
