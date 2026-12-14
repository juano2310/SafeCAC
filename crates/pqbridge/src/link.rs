//! The bridge's link to a hosted service, so the service's own sign-in page
//! can offer the cards this bridge reaches.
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

/// How often the bridge looks at its readers for a card going in or out:
/// often, so a page showing the card reacts at once. Looking asks PC/SC for
/// the readers' states only; the card itself is read when one changes.
const WATCH: Duration = Duration::from_millis(250);
/// A simulator has no reader to watch; it is read again every this many
/// looks.
const SIMULATOR_REREAD: u32 = 20;
/// The link is pinged every this many looks, to keep it open.
const PING_EVERY: u32 = 8;
/// A card that went in but did not answer is read again every this many
/// looks, up to [`REREADS`] times. Windows often holds a card it has just
/// seen, to find its driver and copy out its certificates, and a read in
/// that moment fails though nothing is wrong with the card.
const REREAD_EVERY: u32 = 2;
const REREADS: u32 = 20;

/// Keep the bridge linked to the service at `url` until the returned task is
/// aborted, reconnecting when the connection drops.
pub fn spawn(bridge: Arc<Bridge>, url: String) -> tokio::task::JoinHandle<()> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).expect("operating system randomness");
    let id = hex::encode(id);
    tokio::spawn(async move {
        let mut wait = Duration::from_secs(1);
        loop {
            let started = std::time::Instant::now();
            let ended = run(&bridge, &url, &id).await;
            bridge.set_link_code(None);
            wait = if started.elapsed() > Duration::from_secs(30) {
                // Up a while: the service ended it, as Cloud Run ends every
                // request after a few minutes. Back at once.
                Duration::ZERO
            } else if ended.is_ok() {
                Duration::from_secs(1)
            } else {
                // Failing: longer each time.
                wait
            };
            match ended {
                Err(e) if wait.is_zero() => log!("link: {e:#}; connecting again"),
                Err(e) => log!("link: {e:#}; trying again in {}s", wait.as_secs()),
                Ok(()) => {}
            }
            // A browser waiting at /__pqcac/link cuts the wait short.
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = bridge.link_wake.notified() => {}
            }
            wait = (wait * 2).clamp(Duration::from_secs(1), Duration::from_secs(30));
        }
    })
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
    // Whether the service takes cards without sign-in certificates, every
    // key on a card, and word that a card is being read. It says so after
    // Hello; an older service does not, and gets what it always has.
    let mut summaries = false;
    let mut ticks = 0u32;
    // Reads left for a card that is in a reader but has not answered yet.
    let mut rereads = 0u32;
    let mut watch = tokio::time::interval(WATCH);
    watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            incoming = rx.next() => match incoming {
                Some(Ok(Message::Text(text))) => match serde_json::from_str(text.as_str()) {
                    Ok(LinkMessage::Code(code)) => bridge.set_link_code(Some(code)),
                    Ok(LinkMessage::Accepts { summaries: true }) if !summaries => {
                        summaries = true;
                        // Report again, with everything.
                        reported = None;
                    }
                    _ => {}
                },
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
                let read = read_now(changed, reported.is_none(), rereads, ticks);
                ticks = ticks.wrapping_add(1);
                if let Some(first) = read {
                    // Say at once that a card went in: reading it takes a
                    // moment, and the page should react before that.
                    if let Some(place) = inserted(seen.as_deref(), now.as_deref()).filter(|_| summaries) {
                        tx.send(send(&LinkMessage::Reading { place })).await?;
                    }
                    let has_card = now.as_ref().is_some_and(|readers| readers.iter().any(|(_, card)| *card));
                    seen = now;
                    let cards = match cards(bridge, summaries).await {
                        Ok(cards) => {
                            rereads = 0;
                            Some(cards)
                        }
                        Err(e) => {
                            rereads = after_failure(first, has_card, rereads);
                            if rereads == 0 {
                                log!("link: no card to offer: {e}");
                                Some(Vec::new())
                            } else {
                                // The page goes on saying the card is being read.
                                if first {
                                    log!("link: the card did not answer yet ({e}); trying again");
                                }
                                None
                            }
                        }
                    };
                    if let Some(cards) = cards.filter(|cards| reported.as_ref() != Some(cards)) {
                        tx.send(send(&LinkMessage::Cards(cards.clone()))).await?;
                        log!("link: reported {}", describe(&cards));
                        reported = Some(cards);
                    }
                }
                if ticks.is_multiple_of(PING_EVERY) {
                    tx.send(Message::Ping(Vec::new().into())).await?;
                }
            }
        }
    }
}

/// Whether to read the card at this look and, if so, whether as a first read
/// (a card went in or out, or nothing is reported yet) rather than another
/// try at a card that has not answered. A card that does not answer is read
/// again every [`REREAD_EVERY`] looks while `rereads` lasts, and only then.
fn read_now(changed: bool, unreported: bool, rereads: u32, tick: u32) -> Option<bool> {
    if changed || (unreported && rereads == 0) {
        Some(true)
    } else if rereads > 0 && tick.is_multiple_of(REREAD_EVERY) {
        Some(false)
    } else {
        None
    }
}

/// The tries left after a read that failed: [`REREADS`] after a first read
/// of a reader that has a card, one fewer after each try, none when no card
/// is in a reader to try.
fn after_failure(first: bool, has_card: bool, rereads: u32) -> u32 {
    match (first, has_card) {
        (true, true) => REREADS,
        (true, false) => 0,
        (false, _) => rereads.saturating_sub(1),
    }
}

/// A reader that has a card now and did not before.
fn inserted(before: Option<&[(String, bool)]>, now: Option<&[(String, bool)]>) -> Option<String> {
    let had = |name: &str| before.is_some_and(|b| b.iter().any(|(n, card)| n == name && *card));
    now?.iter()
        .find(|(name, card)| *card && !had(name))
        .map(|(name, _)| name.clone())
}

/// The PC/SC readers and whether each has a card, without talking to any
/// card; None for a simulator.
fn presence(card: &CardReader) -> Option<Vec<(String, bool)>> {
    match card {
        CardReader::Pcsc(_) => Some(crate::pcsc_readers().unwrap_or_default()),
        CardReader::Simulator(_) => None,
    }
}

/// The card now, or none when it has nothing to offer; why when no card
/// answers. With `summaries`, every key on it too, and a card with no
/// sign-in certificate is reported as well.
async fn cards(bridge: &Arc<Bridge>, summaries: bool) -> Result<Vec<LinkedCard>, String> {
    // Not while a sign-in is using the card.
    let _card = bridge.flow.lock().await;
    let simulator = matches!(bridge.config.card, CardReader::Simulator(_));
    match bridge.read_inventory().await {
        Ok(Ok((place, inventory))) => {
            let keys: Vec<LinkedKey> = inventory
                .sign_in
                .into_iter()
                // A simulator offers its post-quantum certificate only: a
                // classical certificate is for a real card in a reader.
                .filter(|key| key.post_quantum || !simulator)
                .map(|key| LinkedKey {
                    holder: key.holder,
                    algorithm: key.algorithm,
                    key_reference: key.key_reference,
                    post_quantum: key.post_quantum,
                    issuer: key.issuer,
                    expires: key.expires,
                })
                .collect();
            if !summaries {
                if keys.is_empty() {
                    log!("link: no card to offer: the card in {place} has no certificate to sign in with");
                    return Ok(Vec::new());
                }
                return Ok(vec![LinkedCard {
                    place,
                    keys,
                    slots: Vec::new(),
                    label: None,
                }]);
            }
            Ok(vec![LinkedCard {
                place,
                keys,
                slots: inventory.slots,
                label: inventory.label,
            }])
        }
        Ok(Err(e)) => Err(e.to_string()),
        Err(e) => Err(format!("reading the card stopped: {e}")),
    }
}

fn describe(cards: &[LinkedCard]) -> String {
    let Some(card) = cards.first() else {
        return "no card".to_owned();
    };
    match card.keys.first() {
        Some(key) => format!(
            "{} in {}, {} sign-in certificate(s), {} key(s) in all",
            key.holder,
            card.place,
            card.keys.len(),
            card.slots.len().max(card.keys.len())
        ),
        None => format!(
            "a card in {} with no sign-in certificate, {} key(s) in all",
            card.place,
            card.slots.len()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_card_going_in_is_seen_at_once() {
        let reader = |name: &str, card: bool| (name.to_owned(), card);
        let empty = [reader("Identiv", false), reader("YubiKey", true)];
        let full = [reader("Identiv", true), reader("YubiKey", true)];
        assert_eq!(inserted(Some(&empty), Some(&full)), Some("Identiv".to_owned()));
        assert_eq!(inserted(Some(&full), Some(&empty)), None);
        assert_eq!(inserted(Some(&full), Some(&full)), None);
        // A reader plugged in with its key in it, and the first look.
        assert_eq!(inserted(Some(&empty[..1]), Some(&empty)), Some("YubiKey".to_owned()));
        assert_eq!(inserted(None, Some(&empty)), Some("YubiKey".to_owned()));
        assert_eq!(inserted(Some(&empty), None), None);
    }

    /// A card that never answers, in the reader when the bridge starts: one
    /// first read and REREADS more, then "no card" once, and nothing after.
    #[test]
    fn a_card_that_never_answers_is_tried_a_while_then_left() {
        let (mut rereads, mut reported, mut reads, mut firsts) = (0, false, 0, 0);
        for tick in 0..1000u32 {
            let Some(first) = read_now(tick == 0, !reported, rereads, tick) else {
                continue;
            };
            reads += 1;
            firsts += u32::from(first);
            rereads = after_failure(first, true, rereads);
            if rereads == 0 {
                reported = true;
            }
        }
        assert_eq!((firsts, reads, reported), (1, 1 + REREADS, true));
        // Taken out while being tried: no more tries.
        assert_eq!(after_failure(true, false, 7), 0);
    }
}
