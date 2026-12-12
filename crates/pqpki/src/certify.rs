//! A certificate from the demo PKI for another maker's card.
//!
//! The card generates a key in 9A, the PIV authentication slot, and the
//! classical ID CA certifies it, so the identity provider's default
//! `classical_trust_anchors` accept the card for sign-in. Nothing else on
//! the card changes: the PIN, the other slots and their certificates stay as
//! they were. A card whose 9A already holds a certificate is left alone
//! unless the caller says to replace it, since its old key cannot come back.
//!
//! The card management key is tried once
//! ([`PivClient::authenticate_management`]): cards count wrong keys, and
//! some lock for good.

use pqpiv_core::{Algorithm, Slot};
use pqpiv_host::{CardError, ManagementKey, PivClient, Transport};
use x509_cert::Certificate;

use crate::issue::{self, CardHolder, Issuer};
use crate::store;

#[derive(Debug, thiserror::Error)]
pub enum CertifyError {
    #[error("slot 9A already holds a certificate for {0}")]
    Occupied(String),
    #[error("{0} cannot go in 9A, the PIV authentication slot")]
    Algorithm(&'static str),
    #[error("the card refused the management key ({0})")]
    ManagementKey(CardError),
    /// The card would not start authentication under the key's algorithm
    /// (`status`); `offered` lists those it will start one under.
    #[error("the card has no management key of that algorithm (status {status:04X})")]
    KeyAlgorithm { status: u16, offered: Vec<u8> },
    #[error("card: {0}")]
    Card(#[from] CardError),
    #[error("certificate: {0}")]
    Issue(String),
}

/// What [`certify_authentication`] put on the card.
pub struct Certified {
    pub certificate: Certificate,
    pub der: Vec<u8>,
    /// The holder of the certificate it replaced, if 9A held one.
    pub replaced: Option<String>,
}

/// The subject's common name, or the whole subject, for messages.
fn holder_of(der: &[u8]) -> String {
    match store::cert_from_der(der) {
        Ok(cert) => crate::extract_identity(&cert)
            .map(|id| id.cn)
            .unwrap_or_else(|_| cert.tbs_certificate().subject().to_string()),
        Err(_) => "a certificate this tool cannot read".to_owned(),
    }
}

/// Generate `algorithm` in 9A on the card and install a certificate for it
/// from `issuer`, the classical ID CA. Runs in one card transaction, so no
/// other program's commands land between the management key and the writes.
pub fn certify_authentication<T: Transport>(
    card: &mut PivClient<T>,
    key: &ManagementKey,
    issuer: Issuer<'_>,
    holder: &CardHolder,
    algorithm: Algorithm,
    days: u64,
    replace: bool,
) -> Result<Certified, CertifyError> {
    let slot = Slot::Authentication;
    if !slot.allows(algorithm) {
        return Err(CertifyError::Algorithm(algorithm.name()));
    }
    let outcome = card.exclusive(|card| {
        card.reselect()?;
        let replaced = match card.certificate(slot) {
            Ok(found) => found.as_deref().map(holder_of),
            // A card that will not say has none we can read.
            Err(CardError::Status(_)) => None,
            Err(e) => return Err(e),
        };
        if let (Some(existing), false) = (&replaced, replace) {
            return Ok(Err(CertifyError::Occupied(existing.clone())));
        }
        match card.authenticate_management(key) {
            Ok(()) => {}
            Err(CardError::Status(status @ (0x6A80 | 0x6A86))) => {
                let offered = card.management_key_algorithms()?;
                return Ok(Err(CertifyError::KeyAlgorithm { status, offered }));
            }
            Err(refused) => return Ok(Err(CertifyError::ManagementKey(refused))),
        }
        let public = card.generate_key(slot, algorithm)?;
        let issued = issue::issue_card_cert(issuer, holder, slot, algorithm, &public, days)
            .and_then(|cert| Ok((store::cert_to_der(&cert)?, cert)));
        let (der, certificate) = match issued {
            Ok(issued) => issued,
            Err(e) => return Ok(Err(CertifyError::Issue(e.to_string()))),
        };
        card.put_certificate(slot, &der)?;
        Ok(Ok(Certified {
            certificate,
            der,
            replaced,
        }))
    })?;
    outcome
}

#[cfg(test)]
mod tests {
    use pqpiv_core::consts::DEFAULT_MANAGEMENT_KEY;

    use super::*;
    use crate::{oids, validate};

    fn holder() -> CardHolder {
        CardHolder {
            surname: "DOE".into(),
            given_name: "JANE".into(),
            middle_name: None,
            edipi: "1234567891".into(),
            email: None,
        }
    }

    /// The simulator stands in for another maker's card: its management key
    /// is AES-256, and its 9A starts empty.
    #[test]
    fn certifies_9a_once_and_replaces_only_when_asked() {
        let (root_key, root) = issue::new_classical_root("Test Classical Root", 30).unwrap();
        let (ca_key, ca) = issue::new_classical_intermediate((&root_key, &root), "Test Classical ID CA", 30).unwrap();
        let issuer = || Issuer::Classical(&ca_key, &ca);
        let mut card = PivClient::select(pqpiv_sim::open_card(None).unwrap()).unwrap();
        let key = ManagementKey::Aes256(DEFAULT_MANAGEMENT_KEY);

        let first =
            certify_authentication(&mut card, &key, issuer(), &holder(), Algorithm::Rsa2048, 30, false).unwrap();
        assert!(first.replaced.is_none());
        assert_eq!(card.get_certificate(Slot::Authentication).unwrap(), first.der);
        validate::validate_classical_chain(
            &first.certificate,
            std::slice::from_ref(&ca),
            std::slice::from_ref(&root),
            validate::now(),
            &[oids::EKU_CLIENT_AUTH],
        )
        .unwrap();

        // A second run leaves the card alone...
        let again = certify_authentication(&mut card, &key, issuer(), &holder(), Algorithm::EccP256, 30, false);
        assert!(matches!(again, Err(CertifyError::Occupied(ref cn)) if cn == "DOE.JANE.1234567891"));
        assert_eq!(card.get_certificate(Slot::Authentication).unwrap(), first.der);

        // ...unless told to replace it.
        let second =
            certify_authentication(&mut card, &key, issuer(), &holder(), Algorithm::EccP256, 30, true).unwrap();
        assert_eq!(second.replaced.as_deref(), Some("DOE.JANE.1234567891"));
        assert_ne!(second.der, first.der);
        assert_eq!(card.get_certificate(Slot::Authentication).unwrap(), second.der);
    }

    #[test]
    fn a_refused_management_key_changes_nothing() {
        let (root_key, root) = issue::new_classical_root("Test Classical Root", 30).unwrap();
        let (ca_key, ca) = issue::new_classical_intermediate((&root_key, &root), "Test Classical ID CA", 30).unwrap();
        let mut card = PivClient::select(pqpiv_sim::open_card(None).unwrap()).unwrap();

        let wrong = ManagementKey::Aes256([0x55; 32]);
        let refused = certify_authentication(
            &mut card,
            &wrong,
            Issuer::Classical(&ca_key, &ca),
            &holder(),
            Algorithm::EccP384,
            30,
            false,
        );
        assert!(
            matches!(refused, Err(CertifyError::ManagementKey(_))),
            "{:?}",
            refused.err()
        );
        assert!(card.certificate(Slot::Authentication).unwrap().is_none());

        // The simulator's key is AES-256: a 3DES key is refused before it is
        // used, and the refusal says which algorithm the card does start.
        let tdes = certify_authentication(
            &mut card,
            &ManagementKey::Tdes([0; 24]),
            Issuer::Classical(&ca_key, &ca),
            &holder(),
            Algorithm::EccP384,
            30,
            false,
        );
        assert!(
            matches!(tdes, Err(CertifyError::KeyAlgorithm { status: 0x6A86, ref offered }) if *offered == [0x0C]),
            "{:?}",
            tdes.err()
        );

        let post_quantum = certify_authentication(
            &mut card,
            &ManagementKey::Aes256(DEFAULT_MANAGEMENT_KEY),
            Issuer::Classical(&ca_key, &ca),
            &holder(),
            Algorithm::MlDsa87,
            30,
            false,
        );
        assert!(matches!(post_quantum, Err(CertifyError::Algorithm("ML-DSA-87"))));
    }
}
