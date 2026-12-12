//! Objects: the certificate, public key and private key the module shows for
//! each filled slot of the card, and the session objects applications create
//! or derive.

use cryptoki_sys::*;
use pqpiv_core::{Algorithm, Role, Slot};
use zeroize::{Zeroize, Zeroizing};

use crate::attr::{flag, ulong, ulongs, Template};
use crate::cert::{CertInfo, Usage};
use crate::crypto::Hash;
use crate::error::{fail, Result};
use crate::keys::{ec_point_attribute, Curve, KeyMaterial, ML_DSA_87_PUBLIC_LEN, ML_KEM_1024_PUBLIC_LEN};
use crate::mechanism::{allowed_for, allowed_for_public, Uses};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Bytes(Vec<u8>),
    /// Exists but is never revealed: the private parts of a key.
    Sensitive,
}

/// A private key on the card: which key reference and which algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CardKey {
    pub slot: Slot,
    pub alg: Algorithm,
}

pub enum Kind {
    Certificate,
    Public(KeyMaterial),
    Private {
        card: CardKey,
        public: KeyMaterial,
    },
    /// A derived or encapsulated secret. Its value, when the application
    /// may read it, is the CKA_VALUE attribute; the module has no
    /// symmetric mechanisms, so a sensitive secret keeps no value at all.
    Secret,
}

pub struct Object {
    pub handle: CK_OBJECT_HANDLE,
    pub kind: Kind,
    attrs: Vec<(CK_ATTRIBUTE_TYPE, Value)>,
}

impl Object {
    pub fn get(&self, kind: CK_ATTRIBUTE_TYPE) -> Option<&Value> {
        self.attrs.iter().find(|(t, _)| *t == kind).map(|(_, v)| v)
    }

    pub fn flag(&self, kind: CK_ATTRIBUTE_TYPE) -> bool {
        matches!(self.get(kind), Some(Value::Bytes(v)) if v.as_slice() == [CK_TRUE])
    }

    pub fn is_private(&self) -> bool {
        self.flag(CKA_PRIVATE)
    }

    /// Whether every attribute of the template has exactly the given value.
    pub fn matches(&self, template: &Template) -> bool {
        template
            .iter()
            .all(|(kind, value)| matches!(self.get(*kind), Some(Value::Bytes(v)) if v == value))
    }

    /// Replace the value of an attribute the object already has.
    pub fn set(&mut self, kind: CK_ATTRIBUTE_TYPE, value: Vec<u8>) {
        if let Some((_, v)) = self.attrs.iter_mut().find(|(t, _)| *t == kind) {
            *v = Value::Bytes(value);
        }
    }

    /// The mechanisms CKA_ALLOWED_MECHANISMS lists.
    pub fn allows(&self, mechanism: CK_MECHANISM_TYPE) -> bool {
        match self.get(CKA_ALLOWED_MECHANISMS) {
            Some(Value::Bytes(list)) => list
                .as_chunks::<{ std::mem::size_of::<CK_ULONG>() }>()
                .0
                .iter()
                .any(|m| *m == mechanism.to_ne_bytes()),
            _ => true,
        }
    }
}

impl Drop for Object {
    /// Secrets live in attribute values; wipe them all on the way out.
    fn drop(&mut self) {
        for (_, value) in &mut self.attrs {
            if let Value::Bytes(bytes) = value {
                bytes.zeroize();
            }
        }
    }
}

/// Attribute list under construction.
#[derive(Default)]
struct Attrs(Vec<(CK_ATTRIBUTE_TYPE, Value)>);

impl Attrs {
    fn bytes(&mut self, kind: CK_ATTRIBUTE_TYPE, value: impl Into<Vec<u8>>) -> &mut Self {
        self.0.push((kind, Value::Bytes(value.into())));
        self
    }

    fn flag(&mut self, kind: CK_ATTRIBUTE_TYPE, value: bool) -> &mut Self {
        self.bytes(kind, flag(value))
    }

    fn ulong(&mut self, kind: CK_ATTRIBUTE_TYPE, value: CK_ULONG) -> &mut Self {
        self.bytes(kind, ulong(value))
    }

    fn sensitive(&mut self, kind: CK_ATTRIBUTE_TYPE) -> &mut Self {
        self.0.push((kind, Value::Sensitive));
        self
    }
}

/// The name of a slot's role, for labels.
pub fn slot_title(slot: Slot) -> &'static str {
    match slot {
        Slot::Authentication => "PIV Authentication",
        Slot::Signature => "Digital Signature",
        Slot::KeyManagement => "Key Management",
        Slot::CardAuthentication => "Card Authentication",
        Slot::PqAuthentication => "PQ PIV Authentication",
        Slot::PqSignature => "PQ Digital Signature",
        Slot::PqKeyManagement => "PQ Key Management",
        Slot::PqCardAuthentication => "PQ Card Authentication",
    }
}

/// What the card's key may do: the operations the card allows for the slot
/// and the algorithm, narrowed by the certificate's KeyUsage when it has
/// one. Key agreement is for key management keys only (SP 800-73-4 part 2,
/// 3.2.4).
pub fn card_key_uses(slot: Slot, key: &KeyMaterial, usage: Option<Usage>) -> Uses {
    let key_management = slot.role() == Role::KeyManagement;
    let signs = |u: Usage| u.digital_signature || u.non_repudiation;
    match key {
        KeyMaterial::Rsa { .. } => Uses {
            sign: usage.map_or(!key_management, signs),
            decrypt: usage.map_or(key_management, |u| u.key_encipherment || u.data_encipherment),
            ..Uses::default()
        },
        KeyMaterial::Ec { .. } => Uses {
            sign: usage.map_or(!key_management, signs),
            derive: key_management && usage.is_none_or(|u| u.key_agreement),
            ..Uses::default()
        },
        KeyMaterial::MlDsa87(_) => Uses {
            sign: true,
            ..Uses::default()
        },
        KeyMaterial::MlKem1024(_) => Uses {
            decapsulate: true,
            ..Uses::default()
        },
    }
}

/// The attributes every key has, public part included.
fn key_attrs(attrs: &mut Attrs, key: &KeyMaterial, private: bool, spki: &[u8]) {
    attrs
        .ulong(CKA_KEY_TYPE, key.key_type())
        .bytes(CKA_START_DATE, Vec::new())
        .bytes(CKA_END_DATE, Vec::new())
        .flag(CKA_LOCAL, false)
        .ulong(CKA_KEY_GEN_MECHANISM, CK_UNAVAILABLE_INFORMATION)
        .bytes(CKA_PUBLIC_KEY_INFO, spki.to_vec());
    match key {
        KeyMaterial::Rsa { modulus, exponent } => {
            attrs
                .bytes(CKA_MODULUS, modulus.clone())
                .ulong(CKA_MODULUS_BITS, key.modulus_bits() as CK_ULONG)
                .bytes(CKA_PUBLIC_EXPONENT, exponent.clone());
            if private {
                for part in [
                    CKA_PRIVATE_EXPONENT,
                    CKA_PRIME_1,
                    CKA_PRIME_2,
                    CKA_EXPONENT_1,
                    CKA_EXPONENT_2,
                    CKA_COEFFICIENT,
                ] {
                    attrs.sensitive(part);
                }
            }
        }
        KeyMaterial::Ec { curve, point } => {
            attrs
                .bytes(CKA_EC_PARAMS, curve.params())
                .bytes(CKA_EC_POINT, ec_point_attribute(point));
            if private {
                attrs.sensitive(CKA_VALUE);
            }
        }
        KeyMaterial::MlDsa87(public) | KeyMaterial::MlKem1024(public) => {
            let set = if matches!(key, KeyMaterial::MlDsa87(_)) {
                CKP_ML_DSA_87
            } else {
                CKP_ML_KEM_1024
            };
            attrs.ulong(CKA_PARAMETER_SET, set);
            if private {
                attrs.sensitive(CKA_VALUE).sensitive(CKA_SEED);
            } else {
                attrs.bytes(CKA_VALUE, public.clone());
            }
        }
    }
}

/// The certificate, public key and private key for a filled slot. `None`
/// when the certificate's key cannot live in that slot.
pub fn card_objects(slot: Slot, cert: &CertInfo, mut next: impl FnMut() -> CK_OBJECT_HANDLE) -> Option<Vec<Object>> {
    let alg = cert.key.card_algorithm()?;
    if !slot.allows(alg) {
        return None;
    }
    let id = vec![slot.id()];
    let title = slot_title(slot);
    let uses = card_key_uses(slot, &cert.key, cert.usage);
    let unique = |what: &str| format!("{:02X}-{what}", slot.id()).into_bytes();
    let check_value = Hash::Sha1.digest(&[&cert.der])[..3].to_vec();

    let mut c = Attrs::default();
    c.ulong(CKA_CLASS, CKO_CERTIFICATE)
        .flag(CKA_TOKEN, true)
        .flag(CKA_PRIVATE, false)
        .flag(CKA_MODIFIABLE, false)
        .flag(CKA_COPYABLE, false)
        .flag(CKA_DESTROYABLE, false)
        .bytes(CKA_LABEL, format!("Certificate for {title}"))
        .bytes(CKA_UNIQUE_ID, unique("certificate"))
        .ulong(CKA_CERTIFICATE_TYPE, CKC_X_509)
        .flag(CKA_TRUSTED, false)
        .ulong(CKA_CERTIFICATE_CATEGORY, CK_CERTIFICATE_CATEGORY_TOKEN_USER)
        .bytes(CKA_CHECK_VALUE, check_value)
        .bytes(CKA_START_DATE, cert.not_before.clone())
        .bytes(CKA_END_DATE, cert.not_after.clone())
        .bytes(CKA_PUBLIC_KEY_INFO, cert.spki.clone())
        .bytes(CKA_SUBJECT, cert.subject.clone())
        .bytes(CKA_ID, id.clone())
        .bytes(CKA_ISSUER, cert.issuer.clone())
        .bytes(CKA_SERIAL_NUMBER, cert.serial.clone())
        .bytes(CKA_VALUE, cert.der.clone())
        .bytes(CKA_URL, Vec::new())
        .bytes(CKA_HASH_OF_SUBJECT_PUBLIC_KEY, Vec::new())
        .bytes(CKA_HASH_OF_ISSUER_PUBLIC_KEY, Vec::new())
        .ulong(CKA_JAVA_MIDP_SECURITY_DOMAIN, CK_SECURITY_DOMAIN_UNSPECIFIED);

    let is_rsa = matches!(cert.key, KeyMaterial::Rsa { .. });
    let verify = uses.sign;
    let encrypt = is_rsa && uses.decrypt;
    let encapsulate = uses.decapsulate;
    let mut p = Attrs::default();
    p.ulong(CKA_CLASS, CKO_PUBLIC_KEY)
        .flag(CKA_TOKEN, true)
        .flag(CKA_PRIVATE, false)
        .flag(CKA_MODIFIABLE, false)
        .flag(CKA_COPYABLE, false)
        .flag(CKA_DESTROYABLE, false)
        .bytes(CKA_LABEL, format!("Public key for {title}"))
        .bytes(CKA_UNIQUE_ID, unique("public"))
        .bytes(CKA_ID, id.clone())
        .bytes(CKA_SUBJECT, cert.subject.clone())
        // keyAgreement maps to CKA_DERIVE (PKCS #11 3.2, public key objects).
        .flag(CKA_DERIVE, uses.derive)
        .flag(CKA_ENCRYPT, encrypt)
        .flag(CKA_VERIFY, verify)
        .flag(CKA_VERIFY_RECOVER, false)
        .flag(CKA_WRAP, false)
        .flag(CKA_ENCAPSULATE, encapsulate)
        .flag(CKA_TRUSTED, false)
        .bytes(
            CKA_ALLOWED_MECHANISMS,
            ulongs(&allowed_for_public(&cert.key, verify, encrypt, encapsulate)),
        );
    key_attrs(&mut p, &cert.key, false, &cert.spki);

    // Card authentication keys work without the PIN, so their private key
    // is a public object; the others are visible once the user logs in.
    let needs_pin = slot.role() != Role::CardAuthentication;
    let mut k = Attrs::default();
    k.ulong(CKA_CLASS, CKO_PRIVATE_KEY)
        .flag(CKA_TOKEN, true)
        .flag(CKA_PRIVATE, needs_pin)
        .flag(CKA_MODIFIABLE, false)
        .flag(CKA_COPYABLE, false)
        .flag(CKA_DESTROYABLE, false)
        .bytes(CKA_LABEL, format!("Private key for {title}"))
        .bytes(CKA_UNIQUE_ID, unique("private"))
        .bytes(CKA_ID, id)
        .bytes(CKA_SUBJECT, cert.subject.clone())
        .flag(CKA_DERIVE, uses.derive)
        .flag(CKA_SENSITIVE, true)
        .flag(CKA_DECRYPT, uses.decrypt)
        .flag(CKA_SIGN, uses.sign)
        .flag(CKA_SIGN_RECOVER, false)
        .flag(CKA_UNWRAP, false)
        .flag(CKA_DECAPSULATE, uses.decapsulate)
        .flag(CKA_EXTRACTABLE, false)
        .flag(CKA_ALWAYS_SENSITIVE, true)
        .flag(CKA_NEVER_EXTRACTABLE, true)
        .flag(CKA_WRAP_WITH_TRUSTED, false)
        .flag(CKA_ALWAYS_AUTHENTICATE, slot.role() == Role::Signature)
        .bytes(CKA_ALLOWED_MECHANISMS, ulongs(&allowed_for(&cert.key, uses)));
    key_attrs(&mut k, &cert.key, true, &cert.spki);

    Some(vec![
        Object {
            handle: next(),
            kind: Kind::Certificate,
            attrs: c.0,
        },
        Object {
            handle: next(),
            kind: Kind::Public(cert.key.clone()),
            attrs: p.0,
        },
        Object {
            handle: next(),
            kind: Kind::Private {
                card: CardKey { slot, alg },
                public: cert.key.clone(),
            },
            attrs: k.0,
        },
    ])
}

/// Attributes an application may set on a session object it creates, with
/// the module's defaults; everything else in a template is refused.
const SETTABLE_COMMON: &[CK_ATTRIBUTE_TYPE] = &[
    CKA_CLASS,
    CKA_TOKEN,
    CKA_PRIVATE,
    CKA_MODIFIABLE,
    CKA_COPYABLE,
    CKA_DESTROYABLE,
    CKA_LABEL,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_START_DATE,
    CKA_END_DATE,
    CKA_SUBJECT,
];

fn check_template(template: &Template, allowed: &[CK_ATTRIBUTE_TYPE], read_only: &[CK_ATTRIBUTE_TYPE]) -> Result<()> {
    for (kind, _) in template.iter() {
        if read_only.contains(kind) {
            return fail(CKR_ATTRIBUTE_READ_ONLY);
        }
        if !SETTABLE_COMMON.contains(kind) && !allowed.contains(kind) {
            return fail(CKR_ATTRIBUTE_TYPE_INVALID);
        }
    }
    if template.flag(CKA_TOKEN)? == Some(true) {
        // The card's storage holds certificates the card issuer wrote, not
        // application objects.
        return fail(CKR_TEMPLATE_INCONSISTENT);
    }
    Ok(())
}

fn session_common(
    attrs: &mut Attrs,
    handle: CK_OBJECT_HANDLE,
    template: &Template,
    class: CK_OBJECT_CLASS,
) -> Result<()> {
    if template.ulong(CKA_CLASS)?.is_some_and(|c| c != class) {
        return fail(CKR_TEMPLATE_INCONSISTENT);
    }
    attrs
        .ulong(CKA_CLASS, class)
        .flag(CKA_TOKEN, false)
        .flag(CKA_PRIVATE, template.flag(CKA_PRIVATE)?.unwrap_or(false))
        .flag(CKA_MODIFIABLE, template.flag(CKA_MODIFIABLE)?.unwrap_or(true))
        .flag(CKA_COPYABLE, false)
        .flag(CKA_DESTROYABLE, template.flag(CKA_DESTROYABLE)?.unwrap_or(true))
        .bytes(CKA_LABEL, template.get(CKA_LABEL).unwrap_or_default())
        .bytes(CKA_UNIQUE_ID, format!("session-{handle}"))
        .bytes(CKA_ID, template.get(CKA_ID).unwrap_or_default())
        .bytes(CKA_START_DATE, template.get(CKA_START_DATE).unwrap_or_default())
        .bytes(CKA_END_DATE, template.get(CKA_END_DATE).unwrap_or_default())
        .bytes(CKA_SUBJECT, template.get(CKA_SUBJECT).unwrap_or_default());
    Ok(())
}

/// A public key an application hands over with C_CreateObject, for
/// verification, encryption or encapsulation in software.
pub fn public_key(handle: CK_OBJECT_HANDLE, template: &Template) -> Result<Object> {
    check_template(
        template,
        &[
            CKA_MODULUS,
            CKA_PUBLIC_EXPONENT,
            CKA_EC_PARAMS,
            CKA_EC_POINT,
            CKA_PARAMETER_SET,
            CKA_VALUE,
            CKA_VERIFY,
            CKA_ENCRYPT,
            CKA_ENCAPSULATE,
            CKA_DERIVE,
            CKA_WRAP,
            CKA_VERIFY_RECOVER,
            CKA_TRUSTED,
        ],
        &[CKA_LOCAL, CKA_KEY_GEN_MECHANISM, CKA_UNIQUE_ID, CKA_MODULUS_BITS],
    )?;
    let missing = |v: Option<&[u8]>| v.map(<[u8]>::to_vec).ok_or(CKR_TEMPLATE_INCOMPLETE);
    let key_type = template.ulong(CKA_KEY_TYPE)?.ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    let key = match key_type {
        CKK_RSA => {
            let strip = |v: Vec<u8>| v.into_iter().skip_while(|&b| b == 0).collect::<Vec<u8>>();
            let modulus = strip(missing(template.get(CKA_MODULUS))?);
            let exponent = strip(missing(template.get(CKA_PUBLIC_EXPONENT))?);
            if !(1024..=4096).contains(&(modulus.len() * 8)) || exponent.is_empty() {
                return fail(CKR_ATTRIBUTE_VALUE_INVALID);
            }
            KeyMaterial::Rsa { modulus, exponent }
        }
        CKK_EC => {
            let curve = Curve::from_params(&missing(template.get(CKA_EC_PARAMS))?).ok_or(CKR_CURVE_NOT_SUPPORTED)?;
            let point = crate::keys::peer_point(curve, &missing(template.get(CKA_EC_POINT))?)
                .ok_or(CKR_ATTRIBUTE_VALUE_INVALID)?;
            KeyMaterial::Ec { curve, point }
        }
        CKK_ML_DSA | CKK_ML_KEM => {
            let (set, len) = if key_type == CKK_ML_DSA {
                (CKP_ML_DSA_87, ML_DSA_87_PUBLIC_LEN)
            } else {
                (CKP_ML_KEM_1024, ML_KEM_1024_PUBLIC_LEN)
            };
            if template.ulong(CKA_PARAMETER_SET)?.ok_or(CKR_TEMPLATE_INCOMPLETE)? != set {
                return fail(CKR_PARAMETER_SET_NOT_SUPPORTED);
            }
            let value = missing(template.get(CKA_VALUE))?;
            if value.len() != len {
                return fail(CKR_ATTRIBUTE_VALUE_INVALID);
            }
            if key_type == CKK_ML_DSA {
                KeyMaterial::MlDsa87(value)
            } else {
                KeyMaterial::MlKem1024(value)
            }
        }
        _ => return fail(CKR_ATTRIBUTE_VALUE_INVALID),
    };
    if template.flag(CKA_TRUSTED)? == Some(true) {
        return fail(CKR_ATTRIBUTE_READ_ONLY);
    }
    let is_rsa = key_type == CKK_RSA;
    let verify = template.flag(CKA_VERIFY)?.unwrap_or(key_type != CKK_ML_KEM);
    let encrypt = template.flag(CKA_ENCRYPT)?.unwrap_or(is_rsa);
    let encapsulate = template.flag(CKA_ENCAPSULATE)?.unwrap_or(key_type == CKK_ML_KEM);
    let spki = key.spki().unwrap_or_default();
    let mut attrs = Attrs::default();
    session_common(&mut attrs, handle, template, CKO_PUBLIC_KEY)?;
    attrs
        .flag(CKA_DERIVE, false)
        .flag(CKA_VERIFY, verify)
        .flag(CKA_ENCRYPT, encrypt)
        .flag(CKA_ENCAPSULATE, encapsulate)
        .flag(CKA_VERIFY_RECOVER, false)
        .flag(CKA_WRAP, false)
        .flag(CKA_TRUSTED, false);
    key_attrs(&mut attrs, &key, false, &spki);
    Ok(Object {
        handle,
        kind: Kind::Public(key),
        attrs: attrs.0,
    })
}

/// Key types a derived or encapsulated secret may take. The module has no
/// symmetric mechanisms; the value is for the application to read.
const SECRET_KEY_TYPES: &[CK_KEY_TYPE] = &[
    CKK_GENERIC_SECRET,
    CKK_AES,
    CKK_SHA_1_HMAC,
    CKK_SHA224_HMAC,
    CKK_SHA256_HMAC,
    CKK_SHA384_HMAC,
    CKK_SHA512_HMAC,
];

const SECRET_ATTRS: &[CK_ATTRIBUTE_TYPE] = &[
    CKA_VALUE_LEN,
    CKA_SENSITIVE,
    CKA_EXTRACTABLE,
    CKA_ENCRYPT,
    CKA_DECRYPT,
    CKA_SIGN,
    CKA_VERIFY,
    CKA_WRAP,
    CKA_UNWRAP,
    CKA_DERIVE,
    CKA_WRAP_WITH_TRUSTED,
    CKA_TRUSTED,
];

const SECRET_READ_ONLY: &[CK_ATTRIBUTE_TYPE] = &[
    CKA_VALUE,
    CKA_LOCAL,
    CKA_ALWAYS_SENSITIVE,
    CKA_NEVER_EXTRACTABLE,
    CKA_KEY_GEN_MECHANISM,
    CKA_UNIQUE_ID,
];

/// The key type and length a secret-key template asks for. `natural` is
/// what the mechanism produces; `max` is the most it can produce (`None`
/// when a KDF stretches it to any length).
pub fn secret_shape(template: &Template, natural: usize, max: Option<usize>) -> Result<(CK_KEY_TYPE, usize)> {
    check_template(template, SECRET_ATTRS, SECRET_READ_ONLY)?;
    if template.ulong(CKA_CLASS)?.is_some_and(|c| c != CKO_SECRET_KEY) {
        return fail(CKR_TEMPLATE_INCONSISTENT);
    }
    let key_type = template.ulong(CKA_KEY_TYPE)?.unwrap_or(CKK_GENERIC_SECRET);
    if !SECRET_KEY_TYPES.contains(&key_type) {
        return fail(CKR_TEMPLATE_INCONSISTENT);
    }
    let asked = template
        .ulong(CKA_VALUE_LEN)?
        .map(|len| usize::try_from(len).map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID))
        .transpose()?;
    let len = asked.unwrap_or(natural);
    if len == 0 || max.is_some_and(|max| len > max) || len > 1024 {
        return fail(CKR_ATTRIBUTE_VALUE_INVALID);
    }
    if key_type == CKK_AES && ![16, 24, 32].contains(&len) {
        return fail(if asked.is_some() {
            CKR_ATTRIBUTE_VALUE_INVALID
        } else {
            CKR_TEMPLATE_INCOMPLETE
        });
    }
    Ok((key_type, len))
}

/// Where a session secret came from, which decides two of its attributes.
pub enum Origin {
    /// C_DeriveKey from a card key (always sensitive, never extractable).
    Derived,
    /// C_EncapsulateKey or C_DecapsulateKey.
    Kem,
}

/// A session secret key holding `value`.
pub fn secret_key(
    handle: CK_OBJECT_HANDLE,
    template: &Template,
    key_type: CK_KEY_TYPE,
    value: Zeroizing<Vec<u8>>,
    origin: Origin,
) -> Result<Object> {
    if template.flag(CKA_TRUSTED)? == Some(true) {
        return fail(CKR_ATTRIBUTE_READ_ONLY);
    }
    // Sensitive keys would be useless here: the module cannot use them.
    let sensitive = template.flag(CKA_SENSITIVE)?.unwrap_or(false);
    let extractable = template.flag(CKA_EXTRACTABLE)?.unwrap_or(true);
    let (always_sensitive, never_extractable) = match origin {
        Origin::Derived => (sensitive, !extractable),
        Origin::Kem => (false, false),
    };
    let mut attrs = Attrs::default();
    session_common(&mut attrs, handle, template, CKO_SECRET_KEY)?;
    attrs
        .ulong(CKA_KEY_TYPE, key_type)
        .flag(CKA_DERIVE, template.flag(CKA_DERIVE)?.unwrap_or(false))
        .flag(CKA_LOCAL, false)
        .ulong(CKA_KEY_GEN_MECHANISM, CK_UNAVAILABLE_INFORMATION)
        .flag(CKA_SENSITIVE, sensitive)
        .flag(CKA_EXTRACTABLE, extractable)
        .flag(CKA_ALWAYS_SENSITIVE, always_sensitive)
        .flag(CKA_NEVER_EXTRACTABLE, never_extractable)
        .flag(CKA_ENCRYPT, template.flag(CKA_ENCRYPT)?.unwrap_or(false))
        .flag(CKA_DECRYPT, template.flag(CKA_DECRYPT)?.unwrap_or(false))
        .flag(CKA_SIGN, template.flag(CKA_SIGN)?.unwrap_or(false))
        .flag(CKA_VERIFY, template.flag(CKA_VERIFY)?.unwrap_or(false))
        .flag(CKA_WRAP, template.flag(CKA_WRAP)?.unwrap_or(false))
        .flag(CKA_UNWRAP, template.flag(CKA_UNWRAP)?.unwrap_or(false))
        .flag(
            CKA_WRAP_WITH_TRUSTED,
            template.flag(CKA_WRAP_WITH_TRUSTED)?.unwrap_or(false),
        )
        .flag(CKA_TRUSTED, false)
        .ulong(CKA_VALUE_LEN, value.len() as CK_ULONG);
    if sensitive || !extractable {
        attrs.sensitive(CKA_VALUE);
    } else {
        attrs.bytes(CKA_VALUE, value.to_vec());
    }
    Ok(Object {
        handle,
        kind: Kind::Secret,
        attrs: attrs.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template(attrs: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)]) -> Template {
        Template(attrs.to_vec())
    }

    #[test]
    fn secret_templates_are_checked() {
        let empty = template(&[]);
        assert_eq!(secret_shape(&empty, 48, Some(48)), Ok((CKK_GENERIC_SECRET, 48)));
        let aes = template(&[(CKA_KEY_TYPE, ulong(CKK_AES))]);
        assert_eq!(secret_shape(&aes, 32, Some(32)), Ok((CKK_AES, 32)));
        assert_eq!(
            secret_shape(&aes, 48, Some(48)),
            Err(crate::error::Error::Rv(CKR_TEMPLATE_INCOMPLETE))
        );
        let aes16 = template(&[(CKA_KEY_TYPE, ulong(CKK_AES)), (CKA_VALUE_LEN, ulong(16))]);
        assert_eq!(secret_shape(&aes16, 48, Some(48)), Ok((CKK_AES, 16)));
        let too_long = template(&[(CKA_VALUE_LEN, ulong(64))]);
        assert!(secret_shape(&too_long, 48, Some(48)).is_err());
        assert_eq!(secret_shape(&too_long, 48, None), Ok((CKK_GENERIC_SECRET, 64)));
        let token = template(&[(CKA_TOKEN, flag(true))]);
        assert!(secret_shape(&token, 32, Some(32)).is_err());
        let value = template(&[(CKA_VALUE, vec![1])]);
        assert_eq!(
            secret_shape(&value, 32, Some(32)),
            Err(crate::error::Error::Rv(CKR_ATTRIBUTE_READ_ONLY))
        );
        let unknown = template(&[(CKA_MODULUS, vec![1])]);
        assert_eq!(
            secret_shape(&unknown, 32, Some(32)),
            Err(crate::error::Error::Rv(CKR_ATTRIBUTE_TYPE_INVALID))
        );
    }

    #[test]
    fn secret_values_follow_sensitivity() {
        let open = secret_key(
            7,
            &template(&[]),
            CKK_GENERIC_SECRET,
            Zeroizing::new(vec![9; 32]),
            Origin::Kem,
        )
        .unwrap();
        assert_eq!(open.get(CKA_VALUE), Some(&Value::Bytes(vec![9; 32])));
        assert!(!open.flag(CKA_ALWAYS_SENSITIVE));
        let closed = secret_key(
            8,
            &template(&[(CKA_SENSITIVE, flag(true))]),
            CKK_GENERIC_SECRET,
            Zeroizing::new(vec![9; 32]),
            Origin::Derived,
        )
        .unwrap();
        assert_eq!(closed.get(CKA_VALUE), Some(&Value::Sensitive));
        assert!(closed.flag(CKA_ALWAYS_SENSITIVE));
        assert!(!closed.flag(CKA_NEVER_EXTRACTABLE));
    }

    #[test]
    fn key_management_ec_keys_derive_and_others_sign() {
        let ec = KeyMaterial::Ec {
            curve: Curve::P384,
            point: vec![4; 97],
        };
        let agree = Usage {
            key_agreement: true,
            ..Usage::default()
        };
        let km = card_key_uses(Slot::KeyManagement, &ec, Some(agree));
        assert!(km.derive && !km.sign);
        let auth = card_key_uses(Slot::Authentication, &ec, Some(agree));
        assert!(!auth.derive && !auth.sign);
        let auth = card_key_uses(Slot::Authentication, &ec, None);
        assert!(auth.sign && !auth.derive);
        let kem = card_key_uses(Slot::PqCardAuthentication, &KeyMaterial::MlKem1024(vec![]), None);
        assert!(kem.decapsulate && !kem.sign);
    }
}
