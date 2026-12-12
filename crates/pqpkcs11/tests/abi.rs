//! The built module, loaded with libloading and driven through its C API
//! against two cards in this process: a SafeCAC dual-stack card and a
//! classical-only RSA card standing in for another maker's.

mod common;

use std::ptr;
use std::sync::atomic::Ordering;

use common::*;
use cryptoki_sys::*;
use p384::elliptic_curve::Generate;
use pqpiv_core::{PublicKey, Slot};
use sha2::Digest;

/// The tag 86 encoding: an EC point or a post-quantum key.
fn ec_point(public: &PublicKey) -> Vec<u8> {
    public.encoded().unwrap().to_vec()
}

fn p384_key(public: &PublicKey) -> p384::ecdsa::VerifyingKey {
    p384::ecdsa::VerifyingKey::from_sec1_bytes(&ec_point(public)).unwrap()
}

fn rsa_key(public: &PublicKey) -> rsa::PublicKey {
    let PublicKey::Rsa { modulus, exponent } = public else {
        panic!("not an RSA key")
    };
    rsa::PublicKey::new(
        rsa::BoxedUint::from_be_slice_vartime(modulus),
        rsa::BoxedUint::from_be_slice_vartime(exponent),
    )
    .unwrap()
}

fn sign_context(hedge: CK_HEDGE_TYPE, context: &mut Vec<u8>) -> Mech {
    Mech::with(
        CKM_ML_DSA,
        CK_SIGN_ADDITIONAL_CONTEXT {
            hedgeVariant: hedge,
            pContext: if context.is_empty() {
                ptr::null_mut()
            } else {
                context.as_mut_ptr()
            },
            ulContextLen: context.len() as CK_ULONG,
        },
    )
}

#[test]
fn interfaces_function_lists_and_initialization() {
    let (fx, _turn) = fixture();
    let m = &fx.module;
    assert_eq!((m.f.version.major, m.f.version.minor), (3, 2));
    assert_eq!((m.f30.version.major, m.f30.version.minor), (3, 0));
    assert_eq!((m.f240.version.major, m.f240.version.minor), (2, 40));

    // SAFETY: valid pointers throughout; the module's statics outlive the test.
    unsafe {
        let mut count = 0;
        rv((m.f.C_GetInterfaceList.unwrap())(ptr::null_mut(), &mut count)).unwrap();
        assert_eq!(count, 2);
        let mut list: [CK_INTERFACE; 2] = std::mem::zeroed();
        let mut short = 1;
        assert_eq!(
            (m.f.C_GetInterfaceList.unwrap())(list.as_mut_ptr(), &mut short),
            CKR_BUFFER_TOO_SMALL
        );
        assert_eq!(short, 2);
        rv((m.f.C_GetInterfaceList.unwrap())(list.as_mut_ptr(), &mut count)).unwrap();
        for (interface, version) in list.iter().zip([(3, 2), (3, 0)]) {
            let name = std::ffi::CStr::from_ptr(interface.pInterfaceName as *const std::ffi::c_char);
            assert_eq!(name.to_str().unwrap(), "PKCS 11");
            let v = *(interface.pFunctionList as *const CK_VERSION);
            assert_eq!((v.major, v.minor), version);
        }

        // Asking for versions and names that do not exist.
        let mut interface = ptr::null_mut();
        let mut old = CK_VERSION { major: 2, minor: 40 };
        assert_eq!(
            (m.f.C_GetInterface.unwrap())(ptr::null_mut(), &mut old, &mut interface, 0),
            CKR_ARGUMENTS_BAD
        );
        let mut vendor = b"Vendor\0".to_vec();
        assert_eq!(
            (m.f.C_GetInterface.unwrap())(vendor.as_mut_ptr(), ptr::null_mut(), &mut interface, 0),
            CKR_ARGUMENTS_BAD
        );
        assert_eq!(
            (m.f.C_GetInterface.unwrap())(
                ptr::null_mut(),
                ptr::null_mut(),
                &mut interface,
                CKF_INTERFACE_FORK_SAFE
            ),
            CKR_ARGUMENTS_BAD
        );
        let mut name = b"PKCS 11\0".to_vec();
        rv((m.f.C_GetInterface.unwrap())(
            name.as_mut_ptr(),
            ptr::null_mut(),
            &mut interface,
            0,
        ))
        .unwrap();

        // Nothing works before C_Initialize.
        let mut info: CK_INFO = std::mem::zeroed();
        assert_eq!((m.f.C_GetInfo.unwrap())(&mut info), CKR_CRYPTOKI_NOT_INITIALIZED);
        assert_eq!((m.f.C_Finalize.unwrap())(ptr::null_mut()), CKR_CRYPTOKI_NOT_INITIALIZED);

        // Initialization arguments: all mutex functions or none, and the
        // module can only use the operating system's locks.
        let mut args: CK_C_INITIALIZE_ARGS = std::mem::zeroed();
        args.flags = CKF_OS_LOCKING_OK;
        args.pReserved = ptr::dangling_mut();
        assert_eq!(
            (m.f.C_Initialize.unwrap())(&mut args as *mut _ as *mut _),
            CKR_ARGUMENTS_BAD
        );
        unsafe extern "C" fn create(_: *mut *mut std::ffi::c_void) -> CK_RV {
            CKR_OK
        }
        unsafe extern "C" fn other(_: *mut std::ffi::c_void) -> CK_RV {
            CKR_OK
        }
        args.pReserved = ptr::null_mut();
        args.CreateMutex = Some(create);
        assert_eq!(
            (m.f.C_Initialize.unwrap())(&mut args as *mut _ as *mut _),
            CKR_ARGUMENTS_BAD
        );
        args.DestroyMutex = Some(other);
        args.LockMutex = Some(other);
        args.UnlockMutex = Some(other);
        args.flags = 0;
        assert_eq!(
            (m.f.C_Initialize.unwrap())(&mut args as *mut _ as *mut _),
            CKR_CANT_LOCK
        );
        args.flags = CKF_OS_LOCKING_OK;
        rv((m.f.C_Initialize.unwrap())(&mut args as *mut _ as *mut _)).unwrap();
        assert_eq!(
            (m.f.C_Initialize.unwrap())(ptr::null_mut()),
            CKR_CRYPTOKI_ALREADY_INITIALIZED
        );

        // C_GetInfo answers with the version of the list it came through.
        rv((m.f.C_GetInfo.unwrap())(&mut info)).unwrap();
        assert_eq!((info.cryptokiVersion.major, info.cryptokiVersion.minor), (3, 2));
        assert!(info.manufacturerID.starts_with(b"SafeCAC "));
        rv((m.f240.C_GetInfo.unwrap())(&mut info)).unwrap();
        assert_eq!((info.cryptokiVersion.major, info.cryptokiVersion.minor), (2, 40));
        rv((m.f30.C_GetInfo.unwrap())(&mut info)).unwrap();
        assert_eq!((info.cryptokiVersion.major, info.cryptokiVersion.minor), (3, 0));
        rv((m.f.C_Finalize.unwrap())(ptr::null_mut())).unwrap();
    }
}

#[test]
fn one_slot_per_reader_and_tokens_from_the_cards() {
    let (fx, _turn) = fixture();
    let m = &fx.module;
    let _session = Session::start(m);
    let all = m.slots(false);
    assert_eq!(all.len(), 3, "three readers");
    let present = m.slots(true);
    assert_eq!(present.len(), 2, "the empty reader has no token");
    let empty = all.iter().find(|s| !present.contains(s)).copied().unwrap();
    let info = m.slot_info(empty);
    assert!(info.slotDescription.starts_with(b"Empty reader"));
    assert_eq!(info.flags & CKF_TOKEN_PRESENT, 0);
    assert_eq!(m.token_info(empty).unwrap_err(), CKR_TOKEN_NOT_PRESENT);

    let dual = m.slot_with("DOE.JANE.Q.1234567890");
    let info = m.slot_info(dual);
    assert_eq!(info.flags, CKF_TOKEN_PRESENT | CKF_REMOVABLE_DEVICE | CKF_HW_SLOT);
    let token = m.token_info(dual).unwrap();
    assert!(token.model.starts_with(b"PQ-PIV"));
    assert_eq!((token.ulMinPinLen, token.ulMaxPinLen), (6, 8));
    assert_eq!(
        token.flags,
        CKF_TOKEN_INITIALIZED | CKF_USER_PIN_INITIALIZED | CKF_LOGIN_REQUIRED
    );
    assert!(token.serialNumber.iter().all(|c| c.is_ascii_hexdigit()));
    let legacy = m.slot_with("ROE.RICHARD.2345678901");
    assert_ne!(dual, legacy);

    // The mechanisms, with sizes as PKCS #11 3.2 counts them.
    // SAFETY: valid out-pointers sized by the first call.
    unsafe {
        let mut count = 0;
        rv((m.f.C_GetMechanismList.unwrap())(dual, ptr::null_mut(), &mut count)).unwrap();
        let mut mechanisms = vec![0; count as usize];
        rv((m.f.C_GetMechanismList.unwrap())(
            dual,
            mechanisms.as_mut_ptr(),
            &mut count,
        ))
        .unwrap();
        for wanted in [
            CKM_ECDSA,
            CKM_ECDSA_SHA256,
            CKM_ECDSA_SHA384,
            CKM_RSA_PKCS,
            CKM_RSA_PKCS_PSS,
            CKM_RSA_PKCS_OAEP,
            CKM_ECDH1_DERIVE,
            CKM_ML_DSA,
            CKM_ML_KEM,
        ] {
            assert!(mechanisms.contains(&wanted), "{wanted:#x}");
        }
        let mut info: CK_MECHANISM_INFO = std::mem::zeroed();
        rv((m.f.C_GetMechanismInfo.unwrap())(dual, CKM_ML_KEM, &mut info)).unwrap();
        assert_eq!((info.ulMinKeySize, info.ulMaxKeySize), (1568, 1568));
        assert_eq!(
            info.flags & (CKF_ENCAPSULATE | CKF_DECAPSULATE),
            CKF_ENCAPSULATE | CKF_DECAPSULATE
        );
        rv((m.f.C_GetMechanismInfo.unwrap())(dual, CKM_ML_DSA, &mut info)).unwrap();
        assert_eq!((info.ulMinKeySize, info.ulMaxKeySize), (2592, 2592));
        assert_eq!(info.flags & CKF_SIGN, CKF_SIGN);
        assert_eq!(
            (m.f.C_GetMechanismInfo.unwrap())(dual, CKM_SHA_1, &mut info),
            CKR_MECHANISM_INVALID
        );
    }
}

#[test]
fn objects_come_from_the_certificates() {
    let (fx, _turn) = fixture();
    let m = &fx.module;
    let _session = Session::start(m);
    let s = m.open(m.slot_with("DOE.JANE"));
    let class = |c| vec![(CKA_CLASS, ulong_bytes(c))];

    // Before login: every certificate and public key, and the private keys
    // of the two card authentication slots, which need no PIN.
    assert_eq!(m.find(s, class(CKO_CERTIFICATE)).len(), 8);
    assert_eq!(m.find(s, class(CKO_PUBLIC_KEY)).len(), 8);
    let public_private: Vec<_> = m
        .find(s, class(CKO_PRIVATE_KEY))
        .into_iter()
        .map(|k| m.attr(s, k, CKA_ID).unwrap())
        .collect();
    assert_eq!(public_private, [vec![0x9E], vec![0xBE]]);
    m.login(s, CKU_USER, PIN).unwrap();
    assert_eq!(m.find(s, class(CKO_PRIVATE_KEY)).len(), 8);

    for slot in Slot::ALL {
        let cert = m.object(s, CKO_CERTIFICATE, slot);
        assert_eq!(m.attr(s, cert, CKA_VALUE).unwrap(), fx.dual.certificates[&slot.id()]);
        assert_eq!(m.attr(s, cert, CKA_CERTIFICATE_TYPE).unwrap(), ulong_bytes(CKC_X_509));
        let parsed = <x509_cert::Certificate as der::Decode>::from_der(&fx.dual.certificates[&slot.id()]).unwrap();
        assert_eq!(
            m.attr(s, cert, CKA_SUBJECT).unwrap(),
            der::Encode::to_der(parsed.tbs_certificate().subject()).unwrap()
        );
        let private = m.object(s, CKO_PRIVATE_KEY, slot);
        assert_eq!(
            m.attr(s, private, CKA_SUBJECT).unwrap(),
            m.attr(s, cert, CKA_SUBJECT).unwrap()
        );
        // The private parts never leave the card.
        assert_eq!(m.attr(s, private, CKA_VALUE).unwrap_err(), CKR_ATTRIBUTE_SENSITIVE);
        // Only the digital signature keys need the PIN before each use.
        let always = matches!(slot, Slot::Signature | Slot::PqSignature);
        assert_eq!(m.flag(s, private, CKA_ALWAYS_AUTHENTICATE), always);
    }

    let label = |object| String::from_utf8(m.attr(s, object, CKA_LABEL).unwrap()).unwrap();
    assert_eq!(
        label(m.object(s, CKO_CERTIFICATE, Slot::Authentication)),
        "Certificate for PIV Authentication"
    );
    assert_eq!(
        label(m.object(s, CKO_PRIVATE_KEY, Slot::PqSignature)),
        "Private key for PQ Digital Signature"
    );

    // Classical keys: EC parameters and the point from the certificate.
    let auth = m.object(s, CKO_PUBLIC_KEY, Slot::Authentication);
    assert_eq!(m.attr(s, auth, CKA_KEY_TYPE).unwrap(), ulong_bytes(CKK_EC));
    assert_eq!(
        m.attr(s, auth, CKA_EC_PARAMS).unwrap(),
        [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22]
    );
    let point = ec_point(fx.dual.key(Slot::Authentication));
    let mut wrapped = vec![0x04, point.len() as u8];
    wrapped.extend_from_slice(&point);
    assert_eq!(m.attr(s, auth, CKA_EC_POINT).unwrap(), wrapped);
    let auth_key = m.object(s, CKO_PRIVATE_KEY, Slot::Authentication);
    assert!(m.flag(s, auth_key, CKA_SIGN) && !m.flag(s, auth_key, CKA_DERIVE));
    let km = m.object(s, CKO_PRIVATE_KEY, Slot::KeyManagement);
    assert!(m.flag(s, km, CKA_DERIVE) && !m.flag(s, km, CKA_SIGN));

    // Post-quantum keys: CKA_PARAMETER_SET and the raw FIPS 203/204 key.
    let ba = m.object(s, CKO_PUBLIC_KEY, Slot::PqAuthentication);
    assert_eq!(m.attr(s, ba, CKA_KEY_TYPE).unwrap(), ulong_bytes(CKK_ML_DSA));
    assert_eq!(m.attr(s, ba, CKA_PARAMETER_SET).unwrap(), ulong_bytes(CKP_ML_DSA_87));
    assert_eq!(
        m.attr(s, ba, CKA_VALUE).unwrap(),
        ec_point(fx.dual.key(Slot::PqAuthentication))
    );
    let bd = m.object(s, CKO_PUBLIC_KEY, Slot::PqKeyManagement);
    assert_eq!(m.attr(s, bd, CKA_KEY_TYPE).unwrap(), ulong_bytes(CKK_ML_KEM));
    assert_eq!(m.attr(s, bd, CKA_PARAMETER_SET).unwrap(), ulong_bytes(CKP_ML_KEM_1024));
    assert!(m.flag(s, bd, CKA_ENCAPSULATE));
    let bd_private = m.object(s, CKO_PRIVATE_KEY, Slot::PqKeyManagement);
    assert!(m.flag(s, bd_private, CKA_DECAPSULATE));
    assert_eq!(m.attr(s, bd_private, CKA_SEED).unwrap_err(), CKR_ATTRIBUTE_SENSITIVE);

    // Find by value, and C_GetAttributeValue's rules for odd requests.
    assert_eq!(
        m.find(
            s,
            vec![
                (CKA_KEY_TYPE, ulong_bytes(CKK_ML_DSA)),
                (CKA_CLASS, ulong_bytes(CKO_PRIVATE_KEY))
            ]
        )
        .len(),
        2
    );
    assert_eq!(m.attr(s, ba, CKA_MODULUS).unwrap_err(), CKR_ATTRIBUTE_TYPE_INVALID);
    let mut small = [0u8; 4];
    let mut attr = CK_ATTRIBUTE {
        type_: CKA_VALUE,
        pValue: small.as_mut_ptr() as *mut _,
        ulValueLen: 4,
    };
    // SAFETY: the attribute's buffer is valid for four bytes.
    let code = unsafe { (m.f.C_GetAttributeValue.unwrap())(s, ba, &mut attr, 1) };
    assert_eq!(code, CKR_BUFFER_TOO_SMALL);
    assert_eq!(attr.ulValueLen, CK_UNAVAILABLE_INFORMATION);

    // The classical-only card has no post-quantum objects.
    let legacy = m.open(m.slot_with("ROE.RICHARD"));
    assert_eq!(m.find(legacy, class(CKO_CERTIFICATE)).len(), 4);
    assert!(m.find(legacy, vec![(CKA_ID, vec![0xBA])]).is_empty());
    let rsa = m.object(legacy, CKO_PUBLIC_KEY, Slot::Signature);
    assert_eq!(m.attr(legacy, rsa, CKA_MODULUS_BITS).unwrap(), ulong_bytes(3072));
}

#[test]
fn ecdsa_signatures_from_the_classical_slots() {
    let (fx, _turn) = fixture();
    let m = &fx.module;
    let _session = Session::start(m);
    let slot = m.slot_with("DOE.JANE");
    let s = m.open(slot);

    // 9E works without the PIN.
    let card_auth = m.object(s, CKO_PRIVATE_KEY, Slot::CardAuthentication);
    let signature = m.sign(s, Mech::new(CKM_ECDSA_SHA256), card_auth, b"door").unwrap();
    assert_eq!(signature.len(), 64);
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&ec_point(fx.dual.key(Slot::CardAuthentication))).unwrap();
    p256::ecdsa::signature::Verifier::verify(&key, b"door", &p256::ecdsa::Signature::from_slice(&signature).unwrap())
        .unwrap();

    // 9A needs the user: before login the key is not even visible.
    assert!(m
        .find(s, vec![(CKA_CLASS, ulong_bytes(CKO_PRIVATE_KEY)), (CKA_ID, vec![0x9A])])
        .is_empty());
    m.login(s, CKU_USER, PIN).unwrap();
    let auth = m.object(s, CKO_PRIVATE_KEY, Slot::Authentication);
    let key = p384_key(fx.dual.key(Slot::Authentication));
    use p384::ecdsa::signature::hazmat::PrehashVerifier;
    use p384::ecdsa::signature::Verifier;

    let signature = m.sign(s, Mech::new(CKM_ECDSA_SHA384), auth, b"logon").unwrap();
    assert_eq!(signature.len(), 96);
    key.verify(b"logon", &p384::ecdsa::Signature::from_slice(&signature).unwrap())
        .unwrap();

    // Raw ECDSA over a hash of any length: longer ones are cut to the
    // curve, shorter ones are the same integer.
    for digest in [
        sha2::Sha384::digest(b"x").to_vec(),
        sha2::Sha512::digest(b"x").to_vec(),
        sha2::Sha256::digest(b"x").to_vec(),
    ] {
        let signature = m.sign(s, Mech::new(CKM_ECDSA), auth, &digest).unwrap();
        let signature = p384::ecdsa::Signature::from_slice(&signature).unwrap();
        let mut fitted = vec![0u8; 48usize.saturating_sub(digest.len())];
        fitted.extend_from_slice(&digest[..digest.len().min(48)]);
        key.verify_prehash(&fitted, &signature).unwrap();
    }

    // Multi-part, and the buffer conventions of section 5.2.
    let mut mech = Mech::new(CKM_ECDSA_SHA384);
    m.sign_init(s, &mut mech, auth).unwrap();
    for part in [&b"lo"[..], b"g", b"on"] {
        m.sign_update(s, part).unwrap();
    }
    let signature = m.sign_final(s).unwrap();
    key.verify(b"logon", &p384::ecdsa::Signature::from_slice(&signature).unwrap())
        .unwrap();

    let mut mech = Mech::new(CKM_ECDSA_SHA384);
    m.sign_init(s, &mut mech, auth).unwrap();
    let mut data = b"logon".to_vec();
    let mut short = [0u8; 10];
    let mut len = short.len() as CK_ULONG;
    // SAFETY: buffers are valid for the lengths given.
    let code = unsafe { (m.f.C_Sign.unwrap())(s, data.as_mut_ptr(), 5, short.as_mut_ptr(), &mut len) };
    assert_eq!((code, len), (CKR_BUFFER_TOO_SMALL, 96));
    // The operation is still active after CKR_BUFFER_TOO_SMALL.
    let signature = m.sign_data(s, b"logon").unwrap();
    key.verify(b"logon", &p384::ecdsa::Signature::from_slice(&signature).unwrap())
        .unwrap();
    // And over after the signature.
    assert_eq!(m.sign_data(s, b"logon").unwrap_err(), CKR_OPERATION_NOT_INITIALIZED);

    // Software verification with the public key object.
    let public = m.object(s, CKO_PUBLIC_KEY, Slot::Authentication);
    m.verify(s, Mech::new(CKM_ECDSA_SHA384), public, b"logon", &signature)
        .unwrap();
    assert_eq!(
        m.verify(s, Mech::new(CKM_ECDSA_SHA384), public, b"logoff", &signature)
            .unwrap_err(),
        CKR_SIGNATURE_INVALID
    );
}

#[test]
fn the_digital_signature_keys_need_the_pin_before_each_use() {
    let (fx, _turn) = fixture();
    let m = &fx.module;
    let _session = Session::start(m);
    let s = m.open(m.slot_with("DOE.JANE"));
    m.login(s, CKU_USER, PIN).unwrap();
    assert_eq!(
        m.login(s, CKU_CONTEXT_SPECIFIC, PIN).unwrap_err(),
        CKR_OPERATION_NOT_INITIALIZED
    );
    let sig_key = m.object(s, CKO_PRIVATE_KEY, Slot::Signature);
    let key = p384_key(fx.dual.key(Slot::Signature));
    use p384::ecdsa::signature::Verifier;

    // Without the context-specific login the card is not asked.
    let mut mech = Mech::new(CKM_ECDSA_SHA384);
    m.sign_init(s, &mut mech, sig_key).unwrap();
    assert_eq!(m.sign_data(s, b"contract").unwrap_err(), CKR_USER_NOT_LOGGED_IN);

    for _ in 0..2 {
        let mut mech = Mech::new(CKM_ECDSA_SHA384);
        m.sign_init(s, &mut mech, sig_key).unwrap();
        assert_eq!(
            m.login(s, CKU_CONTEXT_SPECIFIC, "999999").unwrap_err(),
            CKR_PIN_INCORRECT
        );
        m.login(s, CKU_CONTEXT_SPECIFIC, PIN).unwrap();
        let signature = m.sign_data(s, b"contract").unwrap();
        key.verify(b"contract", &p384::ecdsa::Signature::from_slice(&signature).unwrap())
            .unwrap();
        // The card dropped the PIN after that signature; 9A keeps working
        // because the module verifies the user's PIN again.
        let auth = m.object(s, CKO_PRIVATE_KEY, Slot::Authentication);
        m.sign(s, Mech::new(CKM_ECDSA_SHA384), auth, b"logon").unwrap();
    }

    // The post-quantum signature key behaves the same.
    let bc = m.object(s, CKO_PRIVATE_KEY, Slot::PqSignature);
    let mut mech = Mech::new(CKM_ML_DSA);
    m.sign_init(s, &mut mech, bc).unwrap();
    assert_eq!(m.sign_data(s, b"memo").unwrap_err(), CKR_USER_NOT_LOGGED_IN);
    let mut mech = Mech::new(CKM_ML_DSA);
    m.sign_init(s, &mut mech, bc).unwrap();
    m.login(s, CKU_CONTEXT_SPECIFIC, PIN).unwrap();
    let signature = m.sign_data(s, b"memo").unwrap();
    assert!(pqpiv_soft::mldsa87_verify(
        fx.dual.key(Slot::PqSignature).encoded().unwrap(),
        b"memo",
        &signature
    ));
}

#[test]
fn ml_dsa_87_signatures() {
    let (fx, _turn) = fixture();
    let m = &fx.module;
    let _session = Session::start(m);
    let s = m.open(m.slot_with("DOE.JANE"));
    m.login(s, CKU_USER, PIN).unwrap();
    let ba = m.object(s, CKO_PRIVATE_KEY, Slot::PqAuthentication);
    let public = fx.dual.key(Slot::PqAuthentication).encoded().unwrap().to_vec();

    let signature = m.sign(s, Mech::new(CKM_ML_DSA), ba, b"tls transcript").unwrap();
    assert_eq!(signature.len(), 4627);
    assert!(pqpiv_soft::mldsa87_verify(&public, b"tls transcript", &signature));

    // The optional parameter: an empty context, hedged.
    let mut none = Vec::new();
    for hedge in [CKH_HEDGE_PREFERRED, CKH_HEDGE_REQUIRED] {
        let signature = m.sign(s, sign_context(hedge, &mut none), ba, b"hedged").unwrap();
        assert!(pqpiv_soft::mldsa87_verify(&public, b"hedged", &signature));
    }
    // The card signs with an empty context only, and always hedged.
    let mut context = b"SafeCAC".to_vec();
    assert_eq!(
        m.sign(s, sign_context(CKH_HEDGE_PREFERRED, &mut context), ba, b"x")
            .unwrap_err(),
        CKR_MECHANISM_PARAM_INVALID
    );
    assert_eq!(
        m.sign(s, sign_context(CKH_DETERMINISTIC_REQUIRED, &mut none), ba, b"x")
            .unwrap_err(),
        CKR_MECHANISM_PARAM_INVALID
    );

    // Multi-part pure ML-DSA: the module buffers the message.
    let mut mech = Mech::new(CKM_ML_DSA);
    m.sign_init(s, &mut mech, ba).unwrap();
    m.sign_update(s, b"tls ").unwrap();
    m.sign_update(s, b"transcript").unwrap();
    let signature = m.sign_final(s).unwrap();
    assert!(pqpiv_soft::mldsa87_verify(&public, b"tls transcript", &signature));

    // The card takes messages of up to 4 KiB.
    assert_eq!(
        m.sign(s, Mech::new(CKM_ML_DSA), ba, &[7; 5000]).unwrap_err(),
        CKR_DATA_LEN_RANGE
    );
    let big = vec![7u8; 4096];
    let signature = m.sign(s, Mech::new(CKM_ML_DSA), ba, &big).unwrap();
    assert!(pqpiv_soft::mldsa87_verify(&public, &big, &signature));

    // Verification in software, with C_Verify and with the PKCS #11 3.2
    // C_VerifySignature functions, contexts included.
    let object = m.object(s, CKO_PUBLIC_KEY, Slot::PqAuthentication);
    let signature = m.sign(s, Mech::new(CKM_ML_DSA), ba, b"tls transcript").unwrap();
    m.verify(s, Mech::new(CKM_ML_DSA), object, b"tls transcript", &signature)
        .unwrap();
    m.verify_signature(s, Mech::new(CKM_ML_DSA), object, b"tls transcript", &signature)
        .unwrap();
    assert_eq!(
        m.verify(
            s,
            sign_context(CKH_HEDGE_PREFERRED, &mut context),
            object,
            b"tls transcript",
            &signature
        )
        .unwrap_err(),
        CKR_SIGNATURE_INVALID
    );
    assert_eq!(
        m.verify(s, Mech::new(CKM_ML_DSA), object, b"tls transcript", &signature[1..])
            .unwrap_err(),
        CKR_SIGNATURE_LEN_RANGE
    );
    // A signature with a context, made in software, verifies with it.
    let seed = [42u8; 32];
    let signer = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&seed.into());
    let with_context = signer
        .expanded_key()
        .sign_deterministic(b"message", b"SafeCAC")
        .unwrap();
    let imported = m
        .create(
            s,
            vec![
                (CKA_CLASS, ulong_bytes(CKO_PUBLIC_KEY)),
                (CKA_KEY_TYPE, ulong_bytes(CKK_ML_DSA)),
                (CKA_PARAMETER_SET, ulong_bytes(CKP_ML_DSA_87)),
                (CKA_VALUE, signer.expanded_key().verifying_key().encode().to_vec()),
            ],
        )
        .unwrap();
    let encoded = with_context.encode().to_vec();
    m.verify(
        s,
        sign_context(CKH_HEDGE_PREFERRED, &mut context),
        imported,
        b"message",
        &encoded,
    )
    .unwrap();
    assert_eq!(
        m.verify(s, Mech::new(CKM_ML_DSA), imported, b"message", &encoded)
            .unwrap_err(),
        CKR_SIGNATURE_INVALID
    );

    // Mechanism and key must agree.
    let mut ecdsa = Mech::new(CKM_ECDSA);
    assert_eq!(m.sign_init(s, &mut ecdsa, ba).unwrap_err(), CKR_KEY_TYPE_INCONSISTENT);
    let bd = m.object(s, CKO_PRIVATE_KEY, Slot::PqKeyManagement);
    let mut mldsa = Mech::new(CKM_ML_DSA);
    assert_eq!(m.sign_init(s, &mut mldsa, bd).unwrap_err(), CKR_KEY_TYPE_INCONSISTENT);
}

#[test]
fn ml_kem_1024_decapsulation_matches_encapsulation() {
    let (fx, _turn) = fixture();
    let m = &fx.module;
    let _session = Session::start(m);
    let s = m.open(m.slot_with("DOE.JANE"));
    let value = |key| m.attr(s, key, CKA_VALUE).unwrap();

    // BE needs no PIN: encapsulate to its public key in software, then
    // decapsulate on the card.
    let be_public = m.object(s, CKO_PUBLIC_KEY, Slot::PqCardAuthentication);
    let be_private = m.object(s, CKO_PRIVATE_KEY, Slot::PqCardAuthentication);
    let (ciphertext, _, sender) = m.encapsulate(s, be_public, vec![], Some(2000)).unwrap();
    assert_eq!(ciphertext.len(), 1568);
    let receiver = m.decapsulate(s, be_private, vec![], &ciphertext).unwrap();
    assert_eq!(value(sender).len(), 32);
    assert_eq!(value(sender), value(receiver));
    assert_eq!(
        m.attr(s, receiver, CKA_KEY_TYPE).unwrap(),
        ulong_bytes(CKK_GENERIC_SECRET)
    );
    assert_eq!(m.attr(s, receiver, CKA_CLASS).unwrap(), ulong_bytes(CKO_SECRET_KEY));
    assert!(!m.flag(s, receiver, CKA_LOCAL));

    // BD needs the user.
    let bd_private = m.object_after_login(s, Slot::PqKeyManagement);
    // An encapsulation made outside the module, against the card's key.
    let (ciphertext, shared) =
        pqpiv_soft::mlkem1024_encapsulate(fx.dual.key(Slot::PqKeyManagement).encoded().unwrap()).unwrap();
    let aes = vec![
        (CKA_CLASS, ulong_bytes(CKO_SECRET_KEY)),
        (CKA_KEY_TYPE, ulong_bytes(CKK_AES)),
        (CKA_VALUE_LEN, ulong_bytes(32)),
        (CKA_EXTRACTABLE, vec![CK_TRUE]),
    ];
    let key = m.decapsulate(s, bd_private, aes, &ciphertext).unwrap();
    assert_eq!(value(key), shared);

    // A sensitive result keeps its value to itself.
    let hidden = m
        .decapsulate(s, bd_private, vec![(CKA_SENSITIVE, vec![CK_TRUE])], &ciphertext)
        .unwrap();
    assert_eq!(m.attr(s, hidden, CKA_VALUE).unwrap_err(), CKR_ATTRIBUTE_SENSITIVE);

    // The shared secret is 32 bytes, the ciphertext 1568.
    assert_eq!(
        m.decapsulate(s, bd_private, vec![(CKA_VALUE_LEN, ulong_bytes(16))], &ciphertext)
            .unwrap_err(),
        CKR_TEMPLATE_INCONSISTENT
    );
    assert_eq!(
        m.decapsulate(s, bd_private, vec![], &ciphertext[..1000]).unwrap_err(),
        CKR_WRAPPED_KEY_LEN_RANGE
    );
    assert_eq!(
        m.decapsulate(s, bd_private, vec![(CKA_TOKEN, vec![CK_TRUE])], &ciphertext)
            .unwrap_err(),
        CKR_TEMPLATE_INCONSISTENT
    );
    // ML-KEM implicit rejection: a tampered ciphertext gives another secret.
    let mut tampered = ciphertext.clone();
    tampered[10] ^= 1;
    let other = m.decapsulate(s, bd_private, vec![], &tampered).unwrap();
    assert_ne!(value(other), shared);

    // C_EncapsulateKey's length query creates no key.
    let bd_public = m.object(s, CKO_PUBLIC_KEY, Slot::PqKeyManagement);
    let (_, len, key) = m.encapsulate(s, bd_public, vec![], None).unwrap();
    assert_eq!((len, key), (1568, 0));
    assert_eq!(
        m.encapsulate(s, bd_public, vec![], Some(100)).unwrap_err(),
        CKR_BUFFER_TOO_SMALL
    );
    // Decapsulation is the private key's job, encapsulation the public key's.
    assert_eq!(
        m.decapsulate(s, bd_public, vec![], &ciphertext).unwrap_err(),
        CKR_KEY_FUNCTION_NOT_PERMITTED
    );
    assert_eq!(
        m.encapsulate(s, bd_private, vec![], Some(2000)).unwrap_err(),
        CKR_KEY_FUNCTION_NOT_PERMITTED
    );
}

#[test]
fn ecdh_on_the_key_management_key() {
    let (fx, _turn) = fixture();
    let m = &fx.module;
    let _session = Session::start(m);
    let s = m.open(m.slot_with("DOE.JANE"));
    m.login(s, CKU_USER, PIN).unwrap();
    let km = m.object(s, CKO_PRIVATE_KEY, Slot::KeyManagement);
    let peer = p384::SecretKey::generate_from_rng(&mut rand::rng());
    let mut peer_point = peer.public_key().to_sec1_bytes().to_vec();
    let card_point = p384::PublicKey::from_sec1_bytes(&ec_point(fx.dual.key(Slot::KeyManagement))).unwrap();
    let expected = p384::ecdh::diffie_hellman(peer.to_nonzero_scalar(), card_point.as_affine());
    let expected = expected.raw_secret_bytes().to_vec();

    let ecdh = |kdf, shared: &mut Vec<u8>, public: &mut Vec<u8>| {
        Mech::with(
            CKM_ECDH1_DERIVE,
            CK_ECDH1_DERIVE_PARAMS {
                kdf,
                ulSharedDataLen: shared.len() as CK_ULONG,
                pSharedData: if shared.is_empty() {
                    ptr::null_mut()
                } else {
                    shared.as_mut_ptr()
                },
                ulPublicDataLen: public.len() as CK_ULONG,
                pPublicData: public.as_mut_ptr(),
            },
        )
    };
    let readable = vec![
        (CKA_CLASS, ulong_bytes(CKO_SECRET_KEY)),
        (CKA_KEY_TYPE, ulong_bytes(CKK_GENERIC_SECRET)),
        (CKA_SENSITIVE, vec![CK_FALSE]),
        (CKA_EXTRACTABLE, vec![CK_TRUE]),
    ];
    let mut no_shared = Vec::new();
    let key = m
        .derive(s, ecdh(CKD_NULL, &mut no_shared, &mut peer_point), km, readable.clone())
        .unwrap();
    assert_eq!(m.attr(s, key, CKA_VALUE).unwrap(), expected);

    // CKA_VALUE_LEN truncates from the leading end.
    let mut short = readable.clone();
    short.push((CKA_VALUE_LEN, ulong_bytes(32)));
    let key = m
        .derive(s, ecdh(CKD_NULL, &mut no_shared, &mut peer_point), km, short.clone())
        .unwrap();
    assert_eq!(m.attr(s, key, CKA_VALUE).unwrap(), expected[16..]);

    // ANSI X9.63 KDF with SHA-256, and the peer point DER-wrapped.
    let mut info = b"shared info".to_vec();
    let mut wrapped = vec![0x04, peer_point.len() as u8];
    wrapped.extend_from_slice(&peer_point);
    let key = m
        .derive(s, ecdh(CKD_SHA256_KDF, &mut info, &mut wrapped), km, short)
        .unwrap();
    let kdf = sha2::Sha256::digest([&expected[..], &[0, 0, 0, 1], b"shared info"].concat());
    assert_eq!(m.attr(s, key, CKA_VALUE).unwrap(), kdf.to_vec());

    // Key agreement is for the key management key only.
    let auth = m.object(s, CKO_PRIVATE_KEY, Slot::Authentication);
    assert_eq!(
        m.derive(
            s,
            ecdh(CKD_NULL, &mut no_shared, &mut peer_point),
            auth,
            readable.clone()
        )
        .unwrap_err(),
        CKR_KEY_FUNCTION_NOT_PERMITTED
    );
    let mut garbage = vec![4u8; 97];
    assert_eq!(
        m.derive(s, ecdh(CKD_NULL, &mut no_shared, &mut garbage), km, readable)
            .unwrap_err(),
        CKR_MECHANISM_PARAM_INVALID
    );
}

#[test]
fn rsa_on_another_makers_card() {
    let (fx, _turn) = fixture();
    let m = &fx.module;
    let _session = Session::start(m);
    let s = m.open(m.slot_with("ROE.RICHARD"));
    m.login(s, CKU_USER, PIN).unwrap();
    let auth = m.object(s, CKO_PRIVATE_KEY, Slot::Authentication);
    let auth_public = rsa_key(fx.classical.key(Slot::Authentication));
    let digest = sha2::Sha256::digest(b"logon").to_vec();

    // PKCS #1 v1.5 over a DigestInfo, and with hashing in the module.
    let mut info = vec![
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04,
        0x20,
    ];
    info.extend_from_slice(&digest);
    let signature = m.sign(s, Mech::new(CKM_RSA_PKCS), auth, &info).unwrap();
    auth_public
        .verify(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &digest, &signature)
        .unwrap();
    let signature = m.sign(s, Mech::new(CKM_SHA256_RSA_PKCS), auth, b"logon").unwrap();
    auth_public
        .verify(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &digest, &signature)
        .unwrap();
    let public = m.object(s, CKO_PUBLIC_KEY, Slot::Authentication);
    m.verify(s, Mech::new(CKM_SHA256_RSA_PKCS), public, b"logon", &signature)
        .unwrap();

    // PSS, padded on the host around the card's raw RSA.
    let params = pss(CKM_SHA256, CKG_MGF1_SHA256, 32);
    let signature = m.sign(s, Mech::with(CKM_RSA_PKCS_PSS, params), auth, &digest).unwrap();
    auth_public
        .verify(rsa::Pss::<sha2::Sha256>::new(), &digest, &signature)
        .unwrap();
    m.verify(s, Mech::with(CKM_RSA_PKCS_PSS, params), public, &digest, &signature)
        .unwrap();
    assert_eq!(
        m.sign(s, Mech::with(CKM_RSA_PKCS_PSS, params), auth, &digest[1..])
            .unwrap_err(),
        CKR_DATA_LEN_RANGE
    );

    // RSA 3072 in 9C, PIN before each use.
    let sig_key = m.object(s, CKO_PRIVATE_KEY, Slot::Signature);
    let mut mech = Mech::with(CKM_SHA384_RSA_PKCS_PSS, pss(CKM_SHA384, CKG_MGF1_SHA384, 48));
    m.sign_init(s, &mut mech, sig_key).unwrap();
    m.login(s, CKU_CONTEXT_SPECIFIC, PIN).unwrap();
    let signature = m.sign_data(s, b"contract").unwrap();
    assert_eq!(signature.len(), 384);
    rsa_key(fx.classical.key(Slot::Signature))
        .verify(
            rsa::Pss::<sha2::Sha384>::new(),
            &sha2::Sha384::digest(b"contract"),
            &signature,
        )
        .unwrap();

    // Decryption on 9D: OAEP with a label, and PKCS #1 v1.5.
    let km = m.object(s, CKO_PRIVATE_KEY, Slot::KeyManagement);
    let km_public = rsa_key(fx.classical.key(Slot::KeyManagement));
    let ciphertext = km_public
        .encrypt(
            &mut rand::rng(),
            rsa::Oaep::<sha2::Sha256>::new_with_label(b"label".to_vec()),
            b"session key",
        )
        .unwrap();
    let mut label = b"label".to_vec();
    let oaep = |label: &mut Vec<u8>| {
        Mech::with(
            CKM_RSA_PKCS_OAEP,
            CK_RSA_PKCS_OAEP_PARAMS {
                hashAlg: CKM_SHA256,
                mgf: CKG_MGF1_SHA256,
                source: CKZ_DATA_SPECIFIED,
                pSourceData: label.as_mut_ptr() as *mut _,
                ulSourceDataLen: label.len() as CK_ULONG,
            },
        )
    };
    assert_eq!(m.decrypt(s, oaep(&mut label), km, &ciphertext).unwrap(), b"session key");
    let mut wrong = b"other".to_vec();
    assert_eq!(
        m.decrypt(s, oaep(&mut wrong), km, &ciphertext).unwrap_err(),
        CKR_ENCRYPTED_DATA_INVALID
    );
    let ciphertext = km_public
        .encrypt(&mut rand::rng(), rsa::Pkcs1v15Encrypt, b"old school")
        .unwrap();
    // The length query gives the modulus size; a short buffer keeps the
    // result for the next call.
    let mut mech = Mech::new(CKM_RSA_PKCS);
    m.decrypt_init(s, &mut mech, km).unwrap();
    let (_, len) = m.decrypt_into(s, &ciphertext, None);
    assert_eq!(len, 256);
    let (result, len) = m.decrypt_into(s, &ciphertext, Some(4));
    assert_eq!((result.unwrap_err(), len), (CKR_BUFFER_TOO_SMALL, 10));
    let (result, _) = m.decrypt_into(s, &ciphertext, Some(10));
    assert_eq!(result.unwrap(), b"old school");

    // Encryption in software with the public key, decryption on the card.
    let km_object = m.object(s, CKO_PUBLIC_KEY, Slot::KeyManagement);
    let ciphertext = m.encrypt(s, oaep(&mut label), km_object, b"round trip").unwrap();
    assert_eq!(m.decrypt(s, oaep(&mut label), km, &ciphertext).unwrap(), b"round trip");
    // 9A's certificate says digital signature only.
    let mut mech = Mech::new(CKM_RSA_PKCS);
    assert_eq!(
        m.decrypt_init(s, &mut mech, auth).unwrap_err(),
        CKR_KEY_FUNCTION_NOT_PERMITTED
    );
}

impl Module {
    /// Log in if needed and find a private key.
    fn object_after_login(&self, session: CK_SESSION_HANDLE, slot: Slot) -> CK_OBJECT_HANDLE {
        match self.login(session, CKU_USER, PIN) {
            Ok(()) | Err(CKR_USER_ALREADY_LOGGED_IN) => {}
            Err(e) => panic!("login: {e:#x}"),
        }
        self.object(session, CKO_PRIVATE_KEY, slot)
    }
}

#[test]
fn login_logout_and_return_codes() {
    let (fx, _turn) = fixture();
    let m = &fx.module;
    let _session = Session::start(m);
    let slot = m.slot_with("DOE.JANE");
    let s = m.open(slot);
    let state = |session| {
        // SAFETY: a valid out-pointer.
        unsafe {
            let mut info: CK_SESSION_INFO = std::mem::zeroed();
            rv((m.f.C_GetSessionInfo.unwrap())(session, &mut info)).unwrap();
            info.state
        }
    };
    assert_eq!(state(s), CKS_RW_PUBLIC_SESSION);

    assert_eq!(m.login(s, CKU_USER, "654321").unwrap_err(), CKR_PIN_INCORRECT);
    assert_ne!(m.token_info(slot).unwrap().flags & CKF_USER_PIN_COUNT_LOW, 0);
    assert_eq!(m.login(s, CKU_USER, "12").unwrap_err(), CKR_PIN_INCORRECT);
    assert_eq!(m.login(s, CKU_SO, PIN).unwrap_err(), CKR_USER_TYPE_INVALID);
    m.login(s, CKU_USER, PIN).unwrap();
    assert_eq!(m.token_info(slot).unwrap().flags & CKF_USER_PIN_COUNT_LOW, 0);
    assert_eq!(m.login(s, CKU_USER, PIN).unwrap_err(), CKR_USER_ALREADY_LOGGED_IN);
    assert_eq!(state(s), CKS_RW_USER_FUNCTIONS);
    // Login is per application: a new session is logged in too.
    let second = m.open(slot);
    assert_eq!(state(second), CKS_RW_USER_FUNCTIONS);

    let auth = m.object(s, CKO_PRIVATE_KEY, Slot::Authentication);
    m.sign(s, Mech::new(CKM_ECDSA_SHA256), auth, b"one").unwrap();

    // C_Logout drops the PIN status on the card, not only in the module.
    let log = &fx.dual_served.log;
    let before = log.lock().unwrap().len();
    m.logout(s).unwrap();
    assert!(log.lock().unwrap()[before..].contains(&[0x00, 0x20, 0xFF, 0x80]));
    assert_eq!(m.logout(s).unwrap_err(), CKR_USER_NOT_LOGGED_IN);
    assert_eq!(state(s), CKS_RW_PUBLIC_SESSION);
    assert_eq!(m.attr(s, auth, CKA_LABEL).unwrap_err(), CKR_OBJECT_HANDLE_INVALID);
    let mut mech = Mech::new(CKM_ECDSA_SHA256);
    assert_eq!(m.sign_init(s, &mut mech, auth).unwrap_err(), CKR_USER_NOT_LOGGED_IN);

    // Closing the last session also logs out.
    m.login(s, CKU_USER, PIN).unwrap();
    m.close(second).unwrap();
    let before = log.lock().unwrap().len();
    m.close(s).unwrap();
    assert!(log.lock().unwrap()[before..].contains(&[0x00, 0x20, 0xFF, 0x80]));
    assert_eq!(m.close(s).unwrap_err(), CKR_SESSION_HANDLE_INVALID);

    // Assorted return codes.
    let s = m.open(slot);
    // SAFETY: valid pointers, or deliberately null ones the module must refuse.
    unsafe {
        let mut byte = [0u8; 8];
        assert_eq!(
            (m.f.C_GenerateRandom.unwrap())(s, byte.as_mut_ptr(), 8),
            CKR_RANDOM_NO_RNG
        );
        assert_eq!(
            (m.f.C_GenerateRandom.unwrap())(9999, byte.as_mut_ptr(), 8),
            CKR_SESSION_HANDLE_INVALID
        );
        let mut session = 0;
        assert_eq!(
            (m.f.C_OpenSession.unwrap())(slot, CKF_RW_SESSION, ptr::null_mut(), None, &mut session),
            CKR_SESSION_PARALLEL_NOT_SUPPORTED
        );
        assert_eq!(
            (m.f.C_OpenSession.unwrap())(77, CKF_SERIAL_SESSION, ptr::null_mut(), None, &mut session),
            CKR_SLOT_ID_INVALID
        );
        assert_eq!(
            (m.f.C_GetSlotList.unwrap())(CK_TRUE, ptr::null_mut(), ptr::null_mut()),
            CKR_ARGUMENTS_BAD
        );
        assert_eq!(
            (m.f.C_DigestInit.unwrap())(s, ptr::null_mut()),
            CKR_FUNCTION_NOT_SUPPORTED
        );
        assert_eq!((m.f.C_SignInit.unwrap())(s, ptr::null_mut(), 1), CKR_ARGUMENTS_BAD);
        let mut flags = 7;
        rv((m.f.C_GetSessionValidationFlags.unwrap())(
            s,
            CKS_LAST_VALIDATION_OK,
            &mut flags,
        ))
        .unwrap();
        assert_eq!(flags, 0);
    }
    let card_auth = m.object(s, CKO_PRIVATE_KEY, Slot::CardAuthentication);
    let mut sha1 = Mech::new(CKM_SHA_1);
    assert_eq!(m.sign_init(s, &mut sha1, card_auth).unwrap_err(), CKR_MECHANISM_INVALID);
    let mut ecdsa = Mech::new(CKM_ECDSA);
    m.sign_init(s, &mut ecdsa, card_auth).unwrap();
    let mut again = Mech::new(CKM_ECDSA);
    assert_eq!(m.sign_init(s, &mut again, card_auth).unwrap_err(), CKR_OPERATION_ACTIVE);
    // SAFETY: plain values.
    rv(unsafe { (m.f.C_SessionCancel.unwrap())(s, CKF_SIGN) }).unwrap();
    m.sign_init(s, &mut again, card_auth).unwrap();
    assert_eq!(m.attr(s, 12345, CKA_LABEL).unwrap_err(), CKR_OBJECT_HANDLE_INVALID);
    let cert = m.object(s, CKO_CERTIFICATE, Slot::CardAuthentication);
    // SAFETY: plain values.
    assert_eq!(
        unsafe { (m.f.C_DestroyObject.unwrap())(s, cert) },
        CKR_ACTION_PROHIBITED
    );
    let mut pss_bad = Mech::with(CKM_RSA_PKCS_PSS, pss(CKM_SHA256, 99, 32));
    assert_eq!(
        m.sign_init(s, &mut pss_bad, card_auth).unwrap_err(),
        CKR_MECHANISM_PARAM_INVALID
    );
}

#[test]
fn sessions_from_many_threads() {
    let (fx, _turn) = fixture();
    let m = &fx.module;
    let _session = Session::start(m);
    let slot = m.slot_with("DOE.JANE");
    let first = m.open(slot);
    m.login(first, CKU_USER, PIN).unwrap();
    let key = p384_key(fx.dual.key(Slot::Authentication));
    std::thread::scope(|scope| {
        for t in 0..4 {
            let key = &key;
            scope.spawn(move || {
                let s = m.open(slot);
                let auth = m.object(s, CKO_PRIVATE_KEY, Slot::Authentication);
                for i in 0..5 {
                    let message = format!("thread {t} message {i}");
                    let signature = m
                        .sign(s, Mech::new(CKM_ECDSA_SHA384), auth, message.as_bytes())
                        .unwrap();
                    use p384::ecdsa::signature::Verifier;
                    key.verify(
                        message.as_bytes(),
                        &p384::ecdsa::Signature::from_slice(&signature).unwrap(),
                    )
                    .unwrap();
                }
                m.close(s).unwrap();
            });
        }
    });
}

#[test]
fn a_pulled_card_closes_its_sessions() {
    let (fx, _turn) = fixture();
    let m = &fx.module;
    let _session = Session::start(m);
    let slot = m.slot_with("DOE.JANE");
    let s = m.open(slot);
    let card_auth = m.object(s, CKO_PRIVATE_KEY, Slot::CardAuthentication);
    let present = &fx.dual_served.present;
    present.store(false, Ordering::SeqCst);
    let result = m.sign(s, Mech::new(CKM_ECDSA_SHA256), card_auth, b"door");
    assert_eq!(result.unwrap_err(), CKR_DEVICE_REMOVED);
    assert_eq!(m.close(s).unwrap_err(), CKR_SESSION_HANDLE_INVALID);
    assert_eq!(m.token_info(slot).unwrap_err(), CKR_TOKEN_NOT_PRESENT);
    assert_eq!(m.slots(true).len(), 1);
    // Put it back: a new token, new objects.
    present.store(true, Ordering::SeqCst);
    assert_eq!(m.slots(true).len(), 2);
    let s = m.open(slot);
    let again = m.object(s, CKO_PRIVATE_KEY, Slot::CardAuthentication);
    assert_ne!(again, card_auth);
    m.sign(s, Mech::new(CKM_ECDSA_SHA256), again, b"door").unwrap();
}
