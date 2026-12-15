//! The demo's screens in the Fox One design system.
//!
//! The bridge and the identity provider show a handful of small pages. They
//! are built from Fox One: its tokens and component classes are copied
//! unchanged into `fox/` (see `fox/README.md`). This crate adds the few
//! layout rules the screens need (`screens.css`) and helpers that keep the
//! markup the same on every page.
#![forbid(unsafe_code)]

/// The stylesheet every page carries inline: the pages' content security
/// policy allows inline styles and nothing else, and Fox One uses the
/// platform's own fonts, so nothing is downloaded.
pub const STYLE: &str = concat!(
    include_str!("../fox/tokens.css"),
    "\n",
    include_str!("../fox/bundle.css"),
    "\n",
    include_str!("screens.css"),
);

/// Escape text for element content and quoted attribute values.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// What a status dot means. Colour only ever marks status, always with a word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    /// Working, done.
    Ok,
    /// Needs attention.
    Alert,
    /// Neutral.
    Muted,
    /// Not available.
    Off,
}

impl Tone {
    fn class(self) -> &'static str {
        match self {
            Tone::Ok => "ok",
            Tone::Alert => "alert",
            Tone::Muted => "muted",
            Tone::Off => "off",
        }
    }
}

/// A status tag: the dot and the word that says what it means.
pub fn status(tone: Tone, word: &str) -> String {
    format!(
        r#"<span class="fox-status fox-status--{}">{}</span>"#,
        tone.class(),
        escape(word)
    )
}

/// The SafeCAC lockup in the top bar: the mark (the card's contact plate
/// split by an S whose middle is the centre pad) beside the name, outlined in
/// Bai Jamjuree Bold with "CAC" in the accent, so it looks the same on every system. Inline, in the text
/// colour, so the pages' policy needs nothing new for it. The same drawing
/// as `assets/brand/safecac-logo.svg`.
const LOCKUP: &str = r##"<svg viewBox="0 0 160.33 28" width="160.33" height="28" aria-hidden="true" focusable="false"><g transform="scale(1.166667)"><defs><clipPath id="sc-chip"><rect x="2" y="4" width="20" height="16" rx="2.5"/></clipPath></defs><g clip-path="url(#sc-chip)"><rect x="2" y="4" width="5.875" height="4.375" fill="#ffa585"/><rect x="16.125" y="4" width="5.875" height="4.375" fill="#d4441a"/><rect x="2" y="9.625" width="5.875" height="4.75" fill="#ffa585"/><rect x="16.125" y="9.625" width="5.875" height="4.75" fill="#d4441a"/><rect x="2" y="15.625" width="5.875" height="4.375" fill="#ffa585"/><rect x="16.125" y="15.625" width="5.875" height="4.375" fill="#d4441a"/><rect x="9.125" y="4" width="5.75" height="16" fill="#ff6a3d"/></g></g><path d="M39.11 17.65H43.08Q43.08 19.16 43.85 20.02Q44.62 20.88 45.99 20.88H49.23Q50.51 20.88 51.31 20.34Q52.12 19.8 52.12 18.9V17.91Q52.12 16.48 50.02 16.13L44.65 15.23Q42.02 14.79 40.67 13.55Q39.31 12.31 39.31 10.38V8.75Q39.31 7.2 40.14 6.02Q40.98 4.84 42.51 4.2Q44.04 3.56 46.05 3.56H49.35Q51.24 3.56 52.7 4.35Q54.16 5.13 54.96 6.55Q55.76 7.96 55.76 9.83H51.8Q51.8 8.6 51.12 7.86Q50.45 7.12 49.35 7.12H46.05Q44.83 7.12 44.08 7.64Q43.34 8.17 43.34 9.04V9.83Q43.34 11.29 45.35 11.64L50.69 12.57Q53.34 13.04 54.74 14.22Q56.14 15.4 56.14 17.27V19.19Q56.14 20.74 55.28 21.93Q54.42 23.13 52.88 23.79Q51.33 24.44 49.29 24.44H45.93Q42.73 24.44 40.92 22.65Q39.11 20.85 39.11 17.65ZM58.07 20.3V19.22Q58.07 17.38 59.53 16.26Q60.98 15.14 63.38 15.14H65.15Q65.91 15.14 66.79 15.34Q67.66 15.55 68.39 15.9V14.38Q68.39 13.65 67.91 13.2Q67.43 12.75 66.64 12.75H64.13Q63.32 12.75 62.82 13.12Q62.33 13.5 62.33 14.15H58.48Q58.48 12.02 60.04 10.72Q61.6 9.42 64.13 9.42H66.64Q69.21 9.42 70.78 10.78Q72.36 12.13 72.36 14.38V24.21H68.68V22.46Q67.98 23.36 66.96 23.9Q65.94 24.44 64.95 24.44H63.14Q60.87 24.44 59.47 23.3Q58.07 22.17 58.07 20.3ZM65.24 21.41Q66.32 21.41 67.17 20.85Q68.01 20.3 68.39 19.37V18.87Q67.93 18.52 67.09 18.32Q66.26 18.11 65.33 18.11H63.49Q62.79 18.11 62.35 18.46Q61.92 18.81 61.92 19.4V20.15Q61.92 20.71 62.4 21.06Q62.88 21.41 63.67 21.41ZM76.62 13.04H74.11V9.65H76.62V8.69Q76.62 6.33 78.12 5Q79.62 3.68 82.3 3.68H84.4V7.06H82.36Q81.43 7.06 81.01 7.47Q80.58 7.88 80.58 8.75V9.65H84.08V13.04H80.58V24.21H76.62ZM85.45 18.99V15.23Q85.45 13.5 86.24 12.19Q87.03 10.88 88.44 10.15Q89.86 9.42 91.7 9.42H94.03Q96.83 9.42 98.52 11Q100.21 12.57 100.21 15.2V18.29H89.42V18.99Q89.42 19.95 90.03 20.53Q90.65 21.12 91.7 21.12H93.97Q94.99 21.12 95.62 20.66Q96.25 20.21 96.25 19.48H100.15Q100.15 20.94 99.37 22.08Q98.58 23.22 97.16 23.83Q95.75 24.44 93.91 24.44H91.7Q89.86 24.44 88.44 23.76Q87.03 23.07 86.24 21.83Q85.45 20.59 85.45 18.99ZM96.3 15.43V15.2Q96.3 14.06 95.69 13.37Q95.08 12.69 94.06 12.69H91.7Q90.65 12.69 90 13.42Q89.36 14.15 89.36 15.34V15.43Z" fill="currentColor"/><path d="M102.14 16.68V11.32Q102.14 9.01 103.09 7.25Q104.03 5.48 105.77 4.52Q107.5 3.56 109.78 3.56H112.87Q115.06 3.56 116.72 4.49Q118.38 5.43 119.3 7.1Q120.22 8.78 120.22 11H116.25Q116.25 9.25 115.32 8.18Q114.39 7.12 112.87 7.12H109.78Q108.15 7.12 107.15 8.33Q106.16 9.54 106.16 11.49V16.51Q106.16 18.46 107.12 19.67Q108.09 20.88 109.66 20.88H112.81Q114.36 20.88 115.34 19.69Q116.31 18.49 116.31 16.54H120.28Q120.28 18.9 119.35 20.69Q118.41 22.49 116.72 23.46Q115.03 24.44 112.81 24.44H109.66Q107.42 24.44 105.71 23.48Q104 22.52 103.07 20.75Q102.14 18.99 102.14 16.68ZM134.45 19.45H126.81L125 24.21H120.8L128.8 3.79H130.6Q132.5 3.79 133.17 5.54L140.43 24.21H136.23ZM127.89 16.07H133.38L130.66 8.72H130.63ZM141.48 16.68V11.32Q141.48 9.01 142.43 7.25Q143.38 5.48 145.11 4.52Q146.85 3.56 149.13 3.56H152.22Q154.4 3.56 156.07 4.49Q157.73 5.43 158.65 7.1Q159.57 8.78 159.57 11H155.6Q155.6 9.25 154.67 8.18Q153.73 7.12 152.22 7.12H149.13Q147.49 7.12 146.5 8.33Q145.51 9.54 145.51 11.49V16.51Q145.51 18.46 146.47 19.67Q147.43 20.88 149.01 20.88H152.16Q153.7 20.88 154.68 19.69Q155.66 18.49 155.66 16.54H159.63Q159.63 18.9 158.69 20.69Q157.76 22.49 156.07 23.46Q154.38 24.44 152.16 24.44H149.01Q146.76 24.44 145.06 23.48Q143.35 22.52 142.42 20.75Q141.48 18.99 141.48 16.68Z" fill="#ff6a3d"/></svg>"##;

/// The tab icon, `assets/brand/safecac-favicon.svg` as a data URL: the chip
/// mark, which holds up at 16 px.
const FAVICON: &str = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cdefs%3E%3CclipPath id='sc-chip'%3E%3Crect x='2' y='4' width='20' height='16' rx='2.5'/%3E%3C/clipPath%3E%3C/defs%3E%3Cg clip-path='url(%23sc-chip)'%3E%3Crect x='2' y='4' width='5.875' height='4.375' fill='%23ffa585'/%3E%3Crect x='16.125' y='4' width='5.875' height='4.375' fill='%23d4441a'/%3E%3Crect x='2' y='9.625' width='5.875' height='4.75' fill='%23ffa585'/%3E%3Crect x='16.125' y='9.625' width='5.875' height='4.75' fill='%23d4441a'/%3E%3Crect x='2' y='15.625' width='5.875' height='4.375' fill='%23ffa585'/%3E%3Crect x='16.125' y='15.625' width='5.875' height='4.375' fill='%23d4441a'/%3E%3Crect x='9.125' y='4' width='5.75' height='16' fill='%23ff6a3d'/%3E%3C/g%3E%3C/svg%3E";

/// A whole page: the top bar with the wordmark and, on the right, one status
/// tag; then `body`, which is markup.
pub fn screen(title: &str, top: Option<(Tone, &str)>, body: &str) -> String {
    page(title, top, body, None)
}

/// A page with a dialog over it, such as [`pin_prompt`]: the screen behind
/// is dimmed and inert, so the dialog holds the keyboard and the pointer
/// without any script, which the pages' policy does not allow.
pub fn screen_with_dialog(title: &str, top: Option<(Tone, &str)>, behind: &str, dialog: &str) -> String {
    page(title, top, behind, Some(dialog))
}

fn page(title: &str, top: Option<(Tone, &str)>, body: &str, dialog: Option<&str>) -> String {
    let tag = top.map(|(tone, word)| status(tone, word)).unwrap_or_default();
    let screen = format!(
        "<header class=\"fox-topbar\"><a class=\"fox-wordmark\" href=\"https://safecac.com/\" aria-label=\"SafeCAC\">{LOCKUP}</a>{tag}</header>\
<main class=\"pq-screen\">{body}</main>"
    );
    let content = match dialog {
        None => screen,
        Some(dialog) => format!("<div class=\"pq-behind\" inert>{screen}</div>{dialog}"),
    };
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<meta name=\"color-scheme\" content=\"dark\"><title>{title}</title><link rel=\"icon\" href=\"{FAVICON}\">\
<style>{STYLE}</style></head>\
<body class=\"fox\">{content}</body></html>\n",
        title = escape(title),
    )
}

/// The card in the PIN prompt: a card outline with the SafeCAC contact plate.
const CARD_ICON: &str = r##"<svg class="pq-dialog__icon" viewBox="0 0 56 40" width="56" height="40" aria-hidden="true" focusable="false"><rect x="0.5" y="0.5" width="55" height="39" fill="none" stroke="currentColor"/><g transform="translate(8 11)"><rect x="0" y="0" width="5.875" height="4.375" fill="#ffa585"/><rect x="14.125" y="0" width="5.875" height="4.375" fill="#d4441a"/><rect x="0" y="5.625" width="5.875" height="4.75" fill="#ffa585"/><rect x="14.125" y="5.625" width="5.875" height="4.75" fill="#d4441a"/><rect x="0" y="11.625" width="5.875" height="4.375" fill="#ffa585"/><rect x="14.125" y="11.625" width="5.875" height="4.375" fill="#d4441a"/><rect x="7.125" y="0" width="5.75" height="16" fill="#ff6a3d"/></g><path d="M34 14h14M34 20h10M34 26h12" stroke="currentColor" stroke-opacity="0.45"/></svg>"##;

/// A PIN prompt, as the operating system shows one for a smart card: the
/// card, the key the PIN unlocks, what it is for, and the PIN field.
pub struct PinPrompt<'a> {
    /// Where the form posts `pending` and `pin`, or `cancel` instead.
    pub action: &'a str,
    /// The sign-in waiting for this PIN.
    pub pending: &'a str,
    /// The certificate's common name.
    pub holder: &'a str,
    /// "PIV authentication key BA (ML-DSA-87)".
    pub key: &'a str,
    /// What the PIN is for: "Sign in to idp.safecac.test".
    pub purpose: &'a str,
    /// A line under the field, such as a demo card's PIN.
    pub hint: Option<&'a str>,
    /// Why the last PIN was refused.
    pub error: Option<&'a str>,
}

/// A prompt's frame: the title bar, the card and heading, rows that say what
/// it is about, then the form. A prompt shown for the first time fades in; one
/// shown again after a refused answer stays put, as a dialog does.
fn dialog(bar: &str, heading: &str, rows: &[(&str, &str)], form: &str, fresh: bool, wide: bool) -> String {
    let rows: String = rows
        .iter()
        .map(|(label, value)| {
            format!(
                r#"<div class="pq-dialog__row"><span class="fox-label">{}</span><span class="pq-dialog__value">{}</span></div>"#,
                escape(label),
                escape(value)
            )
        })
        .collect();
    let class = format!(
        "pq-dialog{}{}",
        if wide { " pq-dialog--wide" } else { "" },
        if fresh { " pq-dialog--new" } else { "" }
    );
    format!(
        r#"<div class="pq-modal"><section class="{class}" role="dialog" aria-modal="true" aria-labelledby="pq-dialog-title"><header class="pq-dialog__bar"><span class="fox-label">{bar}</span><span class="fox-label">SafeCAC</span></header><div class="pq-dialog__head">{CARD_ICON}<h2 class="fox-title" id="pq-dialog-title">{heading}</h2></div><div class="pq-dialog__rows">{rows}</div>{form}</section></div>"#,
        bar = escape(bar),
        heading = escape(&sentence(heading)),
    )
}

/// OK and Cancel. OK comes first in the form, so Enter chooses it; Cancel
/// skips the form's checks.
const DIALOG_ACTIONS: &str = r#"<div class="pq-actions"><button class="fox-button fox-button--filled" type="submit">OK</button><button class="fox-button" type="submit" name="cancel" value="1" formnovalidate>Cancel</button></div>"#;

/// The dialog for [`screen_with_dialog`]. OK comes first in the form, so
/// Enter in the PIN field submits the PIN; Cancel skips the PIN's checks.
pub fn pin_prompt(prompt: &PinPrompt<'_>) -> String {
    let hint = prompt
        .hint
        .map(|h| format!(r#"<p class="fox-label pq-dialog__hint">{}</p>"#, escape(h)))
        .unwrap_or_default();
    let error = prompt.error.map(alert).unwrap_or_default();
    let form = format!(
        r#"<form method="post" action="{action}"><input type="hidden" name="pending" value="{pending}"><div class="pq-field"><label class="fox-label" for="pin">PIN</label><input class="fox-field" id="pin" name="pin" type="password" inputmode="numeric" autocomplete="off" minlength="6" maxlength="8" pattern="[0-9]{{6,8}}" required autofocus></div>{hint}{error}{DIALOG_ACTIONS}</form>"#,
        action = escape(prompt.action),
        pending = escape(prompt.pending),
    );
    dialog(
        "Smart card PIN",
        "Enter your PIN",
        &[("Card", prompt.holder), ("Key", prompt.key), ("For", prompt.purpose)],
        &form,
        prompt.error.is_none(),
        false,
    )
}

/// One certificate in a [`CertificatePrompt`].
pub struct CertificateChoice<'a> {
    /// What the form posts as `key` when this one is chosen: "BA", "9A".
    pub value: &'a str,
    /// The certificate's common name.
    pub holder: &'a str,
    /// "PIV authentication BA, ML-DSA-87".
    pub key: &'a str,
    /// A status word for the key: post-quantum is the working tone.
    pub stack: (Tone, &'a str),
    /// The issuing CA's common name.
    pub issuer: &'a str,
    /// The certificate's last day.
    pub expires: &'a str,
}

/// A certificate chooser, as a browser shows one when a site asks for a
/// client certificate: the card's sign-in certificates, the first chosen.
pub struct CertificatePrompt<'a> {
    /// Where the form posts `pending` and `key`, or `cancel` instead.
    pub action: &'a str,
    pub pending: &'a str,
    /// The card: a reader's name, or "simulator at 127.0.0.1:35964".
    pub card: &'a str,
    /// What the certificate is for: "Sign in to idp.safecac.test".
    pub purpose: &'a str,
    pub choices: &'a [CertificateChoice<'a>],
}

/// The dialog for [`screen_with_dialog`].
pub fn certificate_prompt(prompt: &CertificatePrompt<'_>) -> String {
    let choices: String = prompt
        .choices
        .iter()
        .enumerate()
        .map(|(i, choice)| {
            format!(
                r#"<label class="pq-choice"><input type="radio" name="key" value="{value}"{checked} required><span class="pq-choice__mark"></span><span class="pq-choice__name">{holder}</span>{stack}<span class="pq-choice__detail">{key}</span><span class="pq-choice__detail">Issued by {issuer} · valid to {expires}</span></label>"#,
                value = escape(choice.value),
                checked = if i == 0 { " checked autofocus" } else { "" },
                holder = escape(choice.holder),
                key = escape(choice.key),
                issuer = escape(choice.issuer),
                expires = escape(choice.expires),
                stack = status(choice.stack.0, choice.stack.1),
            )
        })
        .collect();
    let form = format!(
        r#"<form method="post" action="{action}"><input type="hidden" name="pending" value="{pending}"><fieldset class="pq-choices"><legend class="fox-label">Certificates on the card</legend>{choices}</fieldset>{DIALOG_ACTIONS}</form>"#,
        action = escape(prompt.action),
        pending = escape(prompt.pending),
    );
    dialog(
        "Select a certificate",
        "Select a certificate",
        &[("Card", prompt.card), ("For", prompt.purpose)],
        &form,
        true,
        true,
    )
}

/// What a prompt says after a wrong PIN, as the Windows prompt words it.
pub fn wrong_pin(tries_left: u8) -> String {
    match tries_left {
        1 => "Wrong PIN. One try left before the card locks.".to_owned(),
        n => format!("Wrong PIN. {n} tries left."),
    }
}

/// A headline is a short phrase in sentence case with a full stop.
pub fn sentence(text: &str) -> String {
    let text = text.trim_end();
    if text.ends_with(['.', '?', '!', '\u{2026}']) {
        text.to_owned()
    } else {
        format!("{text}.")
    }
}

/// Body text: starts with a capital and ends with a full stop, so error
/// details read as sentences.
pub fn prose(text: &str) -> String {
    let mut chars = text.trim().chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    sentence(&format!("{}{}", first.to_uppercase(), chars.as_str()))
}

/// The screen's one headline, and an optional line of explanation under it.
pub fn headline(text: &str, detail: Option<&str>) -> String {
    let detail = detail
        .map(|d| format!(r#"<p class="fox-body">{}</p>"#, escape(d)))
        .unwrap_or_default();
    format!(
        r#"<div class="pq-head"><h1 class="fox-display">{}</h1>{detail}</div>"#,
        escape(&sentence(text))
    )
}

/// A row of data: an uppercase label and a value in mono. `value_html` is
/// markup, so escape text before passing it (see [`row`]).
pub fn row_html(label: &str, value_html: &str) -> String {
    format!(
        r#"<div class="pq-row"><span class="fox-label pq-row__label">{}</span><span class="pq-row__value">{value_html}</span></div>"#,
        escape(label)
    )
}

/// A row of data with a plain-text value.
pub fn row(label: &str, value: &str) -> String {
    row_html(label, &escape(value))
}

/// A section: its label over a full-width rule, then its rows.
pub fn section(label: &str, rows: &[String]) -> String {
    format!(
        r#"<section class="pq-section"><h2 class="fox-section-label">{}</h2>{}</section>"#,
        escape(label),
        rows.concat()
    )
}

/// A paragraph of body text.
pub fn paragraph(text: &str) -> String {
    format!(r#"<p class="fox-body pq-prose">{}</p>"#, escape(text))
}

/// Commands or text to copy, kept as typed.
pub fn code(text: &str) -> String {
    format!(r#"<pre class="pq-code">{}</pre>"#, escape(text))
}

/// The actions bar with link buttons: label, href, and whether it is the
/// filled (primary) one.
pub fn link_actions(links: &[(&str, &str, bool)]) -> String {
    let buttons: String = links
        .iter()
        .map(|(label, href, filled)| {
            format!(
                r#"<a class="fox-button{}" href="{}">{}</a>"#,
                if *filled { " fox-button--filled" } else { "" },
                escape(href),
                escape(label)
            )
        })
        .collect();
    format!(r#"<div class="pq-actions">{buttons}</div>"#)
}

/// The error line above the actions: a one-pixel alert rule and the message.
pub fn alert(message: &str) -> String {
    format!(r#"<p class="fox-alert-strip" role="alert">{}</p>"#, escape(message))
}

/// A result page (Fox One's message): the outcome in the top bar, the
/// headline, what happened and what to do, and the reason code if any.
pub fn result(title: &str, top: (Tone, &str), text: &str, reason: Option<&str>) -> String {
    let details = reason
        .map(|r| section("Details", &[row("Reason code", r)]))
        .unwrap_or_default();
    screen(
        title,
        Some(top),
        &format!("{}{details}", headline(title, Some(&prose(text)))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_and_builds_one_page() {
        assert_eq!(escape(r#"<a href="x">'&"#), "&lt;a href=&quot;x&quot;&gt;&#x27;&amp;");
        assert_eq!(sentence("Card not accepted"), "Card not accepted.");
        assert_eq!(sentence("Signed out."), "Signed out.");
        assert_eq!(prose(" no trusted issuer found"), "No trusted issuer found.");
        let page = result(
            "PIN <blocked>",
            (Tone::Alert, "PIN blocked"),
            "Re-create the card.",
            Some("pin_blocked"),
        );
        assert!(page.contains("<h1 class=\"fox-display\">PIN &lt;blocked&gt;.</h1>"));
        assert!(page.contains("fox-status--alert"));
        assert!(page.contains("--fox-bg: #0a0a09"));
        assert_eq!(page.matches("<h1").count(), 1);
        assert!(page.contains("aria-label=\"SafeCAC\""));
        assert!(page.contains(r#"<a class="fox-wordmark" href="https://safecac.com/" aria-label="SafeCAC">"#));
    }

    /// The PIN prompt sits over an inert screen, posts the PIN with OK as
    /// the form's default button, and escapes what it shows.
    #[test]
    fn pin_prompt_is_a_dialog_over_an_inert_screen() {
        let dialog = pin_prompt(&PinPrompt {
            action: "/try/pin",
            pending: "abc\"123",
            holder: "DOE.JANE.<1234567890>",
            key: "PIV authentication key BA (ML-DSA-87)",
            purpose: "Sign in to idp.safecac.test",
            hint: Some("Demo card PIN: 123456"),
            error: Some(&wrong_pin(2)),
        });
        let page = screen_with_dialog(
            "SafeCAC: enter your PIN",
            Some((Tone::Ok, "Card present")),
            "<p>behind</p>",
            &dialog,
        );
        assert!(page.contains(r#"<div class="pq-behind" inert><header class="fox-topbar">"#));
        assert!(page.contains(r#"role="dialog" aria-modal="true" aria-labelledby="pq-dialog-title""#));
        assert!(page.contains(r#"name="pending" value="abc&quot;123""#));
        assert!(page.contains("DOE.JANE.&lt;1234567890&gt;"));
        assert!(page.contains("Wrong PIN. 2 tries left."));
        assert!(page.contains("Demo card PIN: 123456"));
        // A refused PIN shows the prompt again without the entrance animation.
        assert!(page.contains(r#"<section class="pq-dialog" role="dialog""#));
        // OK is the form's first submit button, so Enter sends the PIN.
        let ok = page.find(">OK</button>").unwrap();
        let cancel = page
            .find(r#"name="cancel" value="1" formnovalidate>Cancel</button>"#)
            .unwrap();
        assert!(ok < cancel);
        assert_eq!(
            page.matches("<h1").count(),
            0,
            "the headline belongs to the screen behind"
        );
        assert_eq!(wrong_pin(1), "Wrong PIN. One try left before the card locks.");
        assert!(!screen("x", None, "").contains(r#"<div class="pq-behind" inert>"#));
    }

    /// The certificate chooser lists every choice, with the first chosen.
    #[test]
    fn certificate_prompt_offers_each_certificate() {
        let choices = [
            CertificateChoice {
                value: "BA",
                holder: "DOE.JANE.1234567890",
                key: "PIV authentication BA, ML-DSA-87",
                stack: (Tone::Ok, "Post-quantum"),
                issuer: "SafeCAC Demo ID CA-1",
                expires: "2027-12-11",
            },
            CertificateChoice {
                value: "9A",
                holder: "DOE.JANE.1234567890",
                key: "PIV authentication 9A, ECC P-384",
                stack: (Tone::Muted, "Classical"),
                issuer: "SafeCAC <Classical> ID CA-1",
                expires: "2027-12-11",
            },
        ];
        let dialog = certificate_prompt(&CertificatePrompt {
            action: "/try/cert",
            pending: "abc",
            card: "simulator at 127.0.0.1:35964",
            purpose: "Sign in to idp.safecac.test",
            choices: &choices,
        });
        assert!(dialog.contains(r#"name="key" value="BA" checked autofocus required>"#));
        assert!(dialog.contains(r#"name="key" value="9A" required>"#));
        assert!(dialog.contains("Issued by SafeCAC &lt;Classical&gt; ID CA-1 · valid to 2027-12-11"));
        assert!(dialog.contains(r#"<span class="fox-status fox-status--muted">Classical</span>"#));
        assert!(dialog.contains(r#"<section class="pq-dialog pq-dialog--wide pq-dialog--new" role="dialog""#));
        assert_eq!(dialog.matches(r#"type="radio""#).count(), 2);
    }

    /// The top bar and the tab draw the same lockup and mark as the brand files.
    #[test]
    fn mark_matches_the_brand_files() {
        let brand = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/brand/");
        // The chip's contacts: the rects inside the clipped group.
        let chip = |svg: &str| {
            let svg = svg
                .replace("%3C", "<")
                .replace("%3E", ">")
                .replace("%23", "#")
                .replace('\'', "\"");
            let start = svg.find("clip-path=").expect("the chip");
            let group = &svg[start..];
            group[..group.find("</g>").unwrap()]
                .split("<rect")
                .skip(1)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let logo = std::fs::read_to_string(format!("{brand}safecac-logo.svg")).unwrap();
        let mark = std::fs::read_to_string(format!("{brand}safecac-mark.svg")).unwrap();
        let favicon = std::fs::read_to_string(format!("{brand}safecac-favicon.svg")).unwrap();
        assert_eq!(chip(LOCKUP).len(), 7, "seven contacts");
        assert_eq!(chip(LOCKUP), chip(&mark));
        assert_eq!(chip(LOCKUP), chip(&logo));
        assert_eq!(chip(FAVICON), chip(&favicon));
        assert_eq!(chip(FAVICON), chip(&mark));
        let paths: Vec<&str> = LOCKUP
            .split(" d=\"")
            .skip(1)
            .map(|p| p.split('"').next().unwrap())
            .collect();
        assert_eq!(paths.len(), 2, "\"Safe\" and \"CAC\"");
        for path in paths {
            assert!(logo.contains(path), "the lockup matches safecac-logo.svg");
        }
    }
}
