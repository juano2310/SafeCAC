//! The bridge's own pages, in the Fox One design system (see `pqui`).

use axum::http::header::CONTENT_SECURITY_POLICY;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use pqui::{escape, headline, row, row_html, section, CertificateChoice, CertificatePrompt, PinPrompt, Tone};

use crate::card::{CardError, SignInKey};

const CSP: &str =
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

fn html(status: StatusCode, page: String) -> Response {
    let mut response = (status, Html(page)).into_response();
    let headers = response.headers_mut();
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    // same-origin, not no-referrer: under no-referrer browsers send
    // `Origin: null` on the PIN form, which hides where it came from.
    headers.insert("referrer-policy", HeaderValue::from_static("same-origin"));
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    response
}

/// A result page. Anything but success means the sign-in did not happen.
pub fn page(status: StatusCode, title: &str, message: &str, reason: Option<&str>) -> Response {
    let top = if status.is_success() {
        (Tone::Ok, title)
    } else {
        (Tone::Alert, "Not signed in")
    };
    html(status, pqui::result(title, top, message, reason))
}

/// The dialog that asks which of a card's certificates to sign in with: one
/// row for each, the first chosen. `card` says where the card is, a reader's
/// name or "simulator at 127.0.0.1:35964". The hosted service shows the same dialog over its
/// own screen.
pub fn certificate_dialog(action: &str, pending: &str, card: &str, idp: &str, candidates: &[SignInKey]) -> String {
    let named: Vec<(String, String)> = candidates
        .iter()
        .map(|key| {
            (
                key.reference(),
                format!("PIV authentication {:02X}, {}", key.key_reference, key.algorithm),
            )
        })
        .collect();
    let choices: Vec<CertificateChoice<'_>> = candidates
        .iter()
        .zip(&named)
        .map(|(key, (value, name))| CertificateChoice {
            value,
            holder: &key.holder,
            key: name,
            stack: if key.post_quantum {
                (Tone::Ok, "Post-quantum")
            } else {
                (Tone::Muted, "Classical")
            },
            issuer: &key.issuer,
            expires: &key.expires,
        })
        .collect();
    pqui::certificate_prompt(&CertificatePrompt {
        action,
        pending,
        card,
        purpose: &format!("Sign in to {idp}"),
        choices: &choices,
    })
}

/// The sign-in screen with the certificate chooser over it, as a browser
/// shows its own when a site asks for a client certificate.
pub fn certificate(pending: &str, reader: &str, candidates: &[SignInKey], idp: &str) -> Response {
    let holder = candidates.first().map(|key| key.holder.as_str()).unwrap_or_default();
    let behind = [
        headline(
            "Sign in with your card",
            Some("Choose the certificate to sign in with. Your PIN then unlocks the card, and the card signs a TLS 1.3 handshake to the identity provider."),
        ),
        section(
            "Card",
            &[
                row_html("Holder", &format!(r#"<span id="holder">{}</span>"#, escape(holder))),
                row("Reader", reader),
                row("Identity provider", idp),
                row("Key exchange", "ML-KEM-1024"),
            ],
        ),
    ]
    .concat();
    html(
        StatusCode::OK,
        pqui::screen_with_dialog(
            "SafeCAC: select a certificate",
            Some((Tone::Ok, "Card present")),
            &behind,
            &certificate_dialog("/__pqcac/cert", pending, reader, idp, candidates),
        ),
    )
}

/// The sign-in screen with the card's PIN prompt over it, as a browser
/// shows the operating system's prompt over the page for a real card.
pub fn pin(pending: &str, key: &SignInKey, idp: &str, error: Option<&str>) -> Response {
    let (signature, detail) = if key.post_quantum {
        (
            format!("{} (post-quantum, slot {:02X})", key.algorithm, key.key_reference),
            "Your PIN unlocks the card, and the card signs a TLS 1.3 handshake to the identity provider with its post-quantum key.",
        )
    } else {
        (
            format!("{} (classical, slot {:02X})", key.algorithm, key.key_reference),
            "Your PIN unlocks the card, and the card signs a TLS 1.3 handshake to the identity provider with its classical PIV authentication key. The key exchange is post-quantum; the card's signature is not.",
        )
    };
    let behind = [
        headline("Sign in with your card", Some(detail)),
        section(
            "Card",
            &[
                row_html(
                    "Holder",
                    &format!(r#"<span id="holder">{}</span>"#, escape(&key.holder)),
                ),
                row("Identity provider", idp),
                row("Signature", &signature),
                row("Key exchange", "ML-KEM-1024"),
            ],
        ),
    ]
    .concat();
    let key_name = format!("PIV authentication key {:02X} ({})", key.key_reference, key.algorithm);
    let purpose = format!("Sign in to {idp}");
    let dialog = pqui::pin_prompt(&PinPrompt {
        action: "/__pqcac/pin",
        pending,
        holder: &key.holder,
        key: &key_name,
        purpose: &purpose,
        hint: None,
        error,
    });
    html(
        StatusCode::OK,
        pqui::screen_with_dialog(
            "SafeCAC: enter your PIN",
            Some((Tone::Ok, "Card present")),
            &behind,
            &dialog,
        ),
    )
}

/// A prompt was cancelled: the sign-in is dropped and nothing reached the
/// identity provider.
pub fn cancelled() -> Response {
    html(
        StatusCode::OK,
        pqui::result(
            "Sign-in cancelled",
            (Tone::Muted, "Not signed in"),
            "You cancelled the prompt, so the card was not used. Start again from the application you were signing in to.",
            None,
        ),
    )
}

pub fn card_problem(error: &CardError) -> Response {
    let (status, title, hint, reason) = match error {
        CardError::NoReader(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "No card",
            "Insert the card in the reader (or start the card simulator, pqpiv-sim) and try again.",
            "no_card",
        ),
        CardError::NotEnrolled => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Card not enrolled",
            "A simulated card is enrolled with pqpki enroll; another card needs its issuer.",
            "not_enrolled",
        ),
        CardError::PinBlocked => (
            StatusCode::FORBIDDEN,
            "PIN blocked",
            "The card's PIN is blocked. Its issuer can unblock it; a simulated card is re-created.",
            "pin_blocked",
        ),
        _ => (
            StatusCode::BAD_GATEWAY,
            "Card error",
            "The card refused the operation.",
            "card_error",
        ),
    };
    html(
        status,
        pqui::result(title, (Tone::Alert, title), &format!("{error}. {hint}"), Some(reason)),
    )
}

/// The bridge's home page. `card` is the card's sign-in key, or why there
/// is none.
pub fn status(reader: &str, idp_name: &str, idp_addr: &str, card: Result<&SignInKey, &str>) -> Response {
    let (top, card_rows) = match card {
        Ok(key) => (
            (Tone::Ok, "Card present"),
            vec![
                row("Reader", reader),
                row("Holder", &key.holder),
                row("Client key", &format!("{}, on the card", key.describe())),
            ],
        ),
        Err(why) => (
            (Tone::Alert, "No card"),
            vec![row("Reader", reader), row("Holder", &format!("None: {why}"))],
        ),
    };
    let body = format!(
        "{}{}{}",
        headline(
            "SafeCAC bridge",
            Some("Forwards single sign-on from this browser to the identity provider, and signs the TLS handshake with your card."),
        ),
        section("Card", &card_rows),
        section(
            "Identity provider",
            &[
                row("Name", idp_name),
                row("Address", idp_addr),
                row("Protocol", "TLS 1.3 only"),
                row("Key exchange", "ML-KEM-1024"),
            ],
        ),
    );
    html(StatusCode::OK, pqui::screen("SafeCAC bridge", Some(top), &body))
}
