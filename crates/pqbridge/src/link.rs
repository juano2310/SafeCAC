//! The bridge's link to a hosted service, so the service's own sign-in page
//! can offer the cards this bridge reaches, beside its virtual card.
//!
//! The bridge keeps a WebSocket open to the service and reports its cards'
//! sign-in certificates whenever a card is inserted or removed: public
//! information only. The service sends back one-time codes. A browser is
//! linked to this bridge by visiting `/__pqcac/link` here, which sends it to
//! the service with the current code. When that browser picks one of this
//! bridge's certificates, the service sends it back here to sign in, so the
//! PIN is entered on this machine and never reaches the service.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use pqpki::enrollment::{LinkMessage, LinkedCard, LinkedKey};
use tokio_tungstenite::tungstenite::Message;

use crate::{net, Bridge, CardReader};

/// How often the bridge looks at its reader for a card going in or out.
const WATCH: Duration = Duration::from_secs(2);
/// A simulator has no reader to watch; it is read again this often.
const SIMULATOR_REREAD: u32 = 10;

/// Keep the bridge linked to the service at `url` for as long as it runs,
/// reconnecting when the connection drops.
pub fn spawn(bridge: Arc<Bridge>, url: String) {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).expect("operating system randomness");
    let id = hex::encode(id);
    tokio::spawn(async move {
        let mut wait = Duration::from_secs(1);
        loop {
            let started = std::time::Instant::now();
            let ended = run(&bridge, &url, &id).await;
            // A link that was up a while (the service ends long connections)
            // reconnects at once; one that keeps failing waits longer each time.
            if ended.is_ok() || started.elapsed() > Duration::from_secs(30) {
                wait = Duration::from_secs(1);
            }
            if let Err(e) = ended {
                log!("link: {e:#}; trying again in {}s", wait.as_secs());
            }
            bridge.set_link_code(None);
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(Duration::from_secs(30));
        }
    });
}

/// One connection: say who this bridge is, report its cards, take codes.
async fn run(bridge: &Arc<Bridge>, url: &str, id: &str) -> Result<()> {
    let parsed = net::Url::parse(url)?;
    let io = net::connect(&parsed).await?;
    let (ws, _) = tokio_tungstenite::client_async(url, io)
        .await
        .with_context(|| format!("WebSocket handshake with {url}"))?;
    let (mut tx, mut rx) = ws.split();
    let send = |message: &LinkMessage| Message::text(serde_json::to_string(message).expect("link message"));
    tx.send(send(&LinkMessage::Hello { bridge: id.to_owned() })).await?;

    let mut seen: Option<Vec<(String, bool)>> = None;
    let mut reported: Option<Vec<LinkedCard>> = None;
    let mut ticks = 0u32;
    let mut watch = tokio::time::interval(WATCH);
    loop {
        tokio::select! {
            incoming = rx.next() => match incoming {
                Some(Ok(Message::Text(text))) => {
                    if let Ok(LinkMessage::Code(code)) = serde_json::from_str(text.as_str()) {
                        bridge.set_link_code(Some(code));
                    }
                }
                Some(Ok(Message::Ping(data))) => tx.send(Message::Pong(data)).await?,
                Some(Ok(Message::Close(_))) | None => return Ok(()),
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(e.into()),
            },
            _ = watch.tick() => {
                // A reader is read again only when a card goes in or out; a
                // simulator now and then, and both at the first tick.
                let now = presence(&bridge.config.card);
                let changed = match &now {
                    Some(readers) => seen.as_ref() != Some(readers),
                    None => ticks.is_multiple_of(SIMULATOR_REREAD),
                };
                ticks = ticks.wrapping_add(1);
                if changed || reported.is_none() {
                    seen = now;
                    let cards = cards(bridge).await;
                    if reported.as_ref() != Some(&cards) {
                        tx.send(send(&LinkMessage::Cards(cards.clone()))).await?;
                        log!("link: reported {}", describe(&cards));
                        reported = Some(cards);
                    }
                }
                tx.send(Message::Ping(Vec::new().into())).await?;
            }
        }
    }
}

/// The PC/SC readers and whether each has a card, without talking to any
/// card; None for a simulator.
fn presence(card: &CardReader) -> Option<Vec<(String, bool)>> {
    match card {
        CardReader::Pcsc(_) => Some(crate::pcsc_readers().unwrap_or_default()),
        CardReader::Simulator(_) => None,
    }
}

/// The card's sign-in certificates now, or none when no card answers.
async fn cards(bridge: &Arc<Bridge>) -> Vec<LinkedCard> {
    // Not while a sign-in is using the card.
    let _card = bridge.flow.lock().await;
    let simulator = matches!(bridge.config.card, CardReader::Simulator(_));
    match bridge.read_candidates().await {
        Ok(Ok((place, keys))) => vec![LinkedCard {
            place,
            keys: keys
                .into_iter()
                // A simulator is a virtual card: the site offers its
                // post-quantum certificate only, as it does its own.
                .filter(|key| key.post_quantum || !simulator)
                .map(|key| LinkedKey {
                    holder: key.holder,
                    algorithm: key.algorithm,
                    key_reference: key.key_reference,
                    post_quantum: key.post_quantum,
                    issuer: key.issuer,
                    expires: key.expires,
                })
                .collect(),
        }],
        _ => Vec::new(),
    }
}

fn describe(cards: &[LinkedCard]) -> String {
    match cards.first().and_then(|card| card.keys.first().map(|key| (card, key))) {
        Some((card, key)) => format!("{} in {}, {} certificate(s)", key.holder, card.place, card.keys.len()),
        None => "no card".to_owned(),
    }
}
