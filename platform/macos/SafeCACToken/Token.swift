import CryptoKit
import CryptoTokenKit
import Foundation
import PIVKit
import Security

/// A key the token offers to macOS: where it is on the card and what it is.
struct TokenKey {
    let slot: PIVSlot
    let algorithm: PIVAlgorithm
}

/// The token for one inserted PIV card. It reads the card once, when the card
/// arrives, and publishes the certificates and keys it finds.
///
/// Classical slots (9A, 9C, 9D, 9E) give a certificate and a key each. The
/// post-quantum slots of SafeCAC's profile (BA, BC, BD, BE) give a
/// certificate only: macOS token keys can only be RSA or EC
/// (TKTokenKeychainKey.keyType), so an ML-DSA or ML-KEM key has no keychain
/// form. See docs/macos.md.
final class Token: TKSmartCardToken, TKTokenDelegate {
    /// Extended length APDUs are used only when the card and the reader
    /// allow them. Set this to false to force short APDUs everywhere.
    static let allowExtendedLength = true

    /// The keys macOS may use, by PIV key reference.
    let keys: [UInt8: TokenKey]
    /// How APDUs are framed for this card in this reader.
    let limits: LinkLimits

    init(smartCard: TKSmartCard, aid: Data?, tokenDriver: TKSmartCardTokenDriver) throws {
        let channel = APDUChannel(transport: SmartCardLink(card: smartCard))
        channel.trace = Log.trace
        let card = PIVCard(channel: channel)

        // SELECT again, short, to read the application property template.
        // CryptoTokenKit has selected the AID already; on a PIV card a second
        // SELECT of the same application keeps the security status.
        let properties: ApplicationProperties
        do {
            properties = try card.select()
        } catch {
            Log.token.error("SELECT of the PIV application failed: \(String(describing: error), privacy: .public)")
            throw TKError(.tokenNotFound)
        }
        let historical = [UInt8](smartCard.slot.atr?.historicalBytes ?? Data())
        let profile = CardProfile(historicalBytes: historical, properties: properties)
        channel.limits = LinkLimits.choose(
            cardSupportsExtended: Token.allowExtendedLength && profile.supportsExtendedLength,
            protocolIsT1: smartCard.currentProtocol == .t1,
            readerMaxInput: smartCard.slot.maxInputLength,
            readerMaxOutput: smartCard.slot.maxOutputLength
        )
        Log.token.info("""
            Card \(properties.label ?? "without a label", privacy: .public), \
            SafeCAC \(profile.isSafeCAC, privacy: .public), \
            post-quantum profile \(profile.hasPostQuantumProfile, privacy: .public), \
            extended length \(channel.limits.extendedLength, privacy: .public) \
            (reader in \(smartCard.slot.maxInputLength, privacy: .public), out \(smartCard.slot.maxOutputLength, privacy: .public))
            """)

        let chuid = Token.readCHUID(card)

        var items: [TKTokenKeychainItem] = []
        var keys: [UInt8: TokenKey] = [:]
        var certificates: [[UInt8]] = []
        let slots = PIVSlot.classical + (profile.hasPostQuantumProfile ? PIVSlot.postQuantum : [])
        for slot in slots {
            let stored: StoredCertificate
            do {
                guard let found = try card.readCertificate(slot) else {
                    continue
                }
                stored = found
            } catch PIVError.transport(let reason) {
                Log.token.error("The card stopped answering: \(reason, privacy: .public)")
                throw TKError(.communicationError)
            } catch {
                Log.token.error("Skipping \(slot.displayName, privacy: .public): \(String(describing: error), privacy: .public)")
                continue
            }
            Log.token.info("""
                \(slot.displayName, privacy: .public): certificate of \(stored.der.count, privacy: .public) bytes, \
                \(stored.wasCompressed ? "stored compressed" : "stored plain", privacy: .public)
                """)
            certificates.append(stored.der)
            if let key = Token.publish(stored.der, slot: slot, into: &items) {
                keys[slot.keyReference] = key
            }
        }

        let instanceID = try Token.instanceID(chuid: chuid, certificates: certificates)
        self.keys = keys
        self.limits = channel.limits
        super.init(smartCard: smartCard, aid: aid, instanceID: instanceID, tokenDriver: tokenDriver)
        keychainContents?.fill(with: items)
        Log.token.info("Token \(instanceID, privacy: .public) offers \(items.count, privacy: .public) items")
    }

    func createSession(_ token: TKToken) throws -> TKTokenSession {
        TokenSession(token: self)
    }

    /// Read the CHUID. This is also the first command in the chosen framing:
    /// if an extended APDU fails, the token falls back to short APDUs.
    private static func readCHUID(_ card: PIVCard) -> [UInt8]? {
        do {
            return try card.getData(PIV.chuidTag)
        } catch let error as PIVError where card.channel.limits.extendedLength && isFramingFailure(error) {
            Log.token.info("Extended length failed (\(String(describing: error), privacy: .public)), using short APDUs")
            card.channel.limits = .short
            return try? card.getData(PIV.chuidTag)
        } catch {
            Log.token.info("No CHUID: \(String(describing: error), privacy: .public)")
            return nil
        }
    }

    private static func isFramingFailure(_ error: PIVError) -> Bool {
        switch error {
        case .transport, .malformedResponse, .status(0x6700), .status(0x6E00):
            return true
        default:
            return false
        }
    }

    /// Add a slot's certificate, and for a classical slot its key, to
    /// `items`. Returns the key, if macOS can use it.
    private static func publish(_ der: [UInt8], slot: PIVSlot, into items: inout [TKTokenKeychainItem]) -> TokenKey? {
        guard let certificate = SecCertificateCreateWithData(nil, Data(der) as CFData) else {
            Log.token.error("\(slot.displayName, privacy: .public): macOS cannot parse the certificate")
            return nil
        }
        guard let certificateItem = TKTokenKeychainCertificate(certificate: certificate, objectID: NSNumber(value: slot.certificateTag)) else {
            Log.token.error("\(slot.displayName, privacy: .public): no keychain item for the certificate")
            return nil
        }
        certificateItem.label = label(slot.displayName, certificateItem.label)
        items.append(certificateItem)

        if slot.isPostQuantum {
            Log.token.info("\(slot.displayName, privacy: .public): certificate only, macOS has no key type for its key")
            return nil
        }
        guard let keyItem = TKTokenKeychainKey(certificate: certificate, objectID: NSNumber(value: slot.keyReference)) else {
            Log.token.error("\(slot.displayName, privacy: .public): no keychain item for the key")
            return nil
        }
        guard let algorithm = classicalAlgorithm(of: keyItem) else {
            Log.token.error("\(slot.displayName, privacy: .public): unsupported key, \(keyItem.keyType, privacy: .public) of \(keyItem.keySizeInBits, privacy: .public) bits")
            return nil
        }
        keyItem.label = label(slot.displayName, keyItem.label)
        configure(keyItem, slot: slot, algorithm: algorithm)
        items.append(keyItem)
        return TokenKey(slot: slot, algorithm: algorithm)
    }

    private static func classicalAlgorithm(of key: TKTokenKeychainKey) -> PIVAlgorithm? {
        let family: KeyFamily
        if key.keyType == (kSecAttrKeyTypeRSA as String) {
            family = .rsa
        } else if key.keyType == (kSecAttrKeyTypeECSECPrimeRandom as String) {
            family = .ec
        } else {
            return nil
        }
        return PIVAlgorithm.classical(family: family, bits: key.keySizeInBits)
    }

    /// What macOS may do with a key, and the PIN it must ask for first.
    private static func configure(_ key: TKTokenKeychainKey, slot: PIVSlot, algorithm: PIVAlgorithm) {
        let operation: TKTokenOperation
        if slot.role == .keyManagement {
            // Key management keys decrypt (RSA) or agree keys (EC). They do
            // not sign.
            key.canSign = false
            key.canDecrypt = algorithm.isRSA
            key.canPerformKeyExchange = algorithm.isECC
            operation = algorithm.isRSA ? .decryptData : .performKeyExchange
        } else {
            key.canSign = true
            key.canDecrypt = false
            key.canPerformKeyExchange = false
            operation = .signData
        }
        key.isSuitableForLogin = slot.isSuitableForLogin
        // The digital signature key needs the PIN before every use. Every
        // other key needs it once per session, the card authentication key
        // included: the card would sign with 9E without a PIN, but no app on
        // the Mac should use the card without the user knowing. Apple's
        // PIVToken sample does the same.
        let constraint = slot.pinPolicy == .always ? TokenConstraint.pinAlways : TokenConstraint.pin
        let constraints: [NSNumber: Any] = [NSNumber(value: operation.rawValue): constraint]
        key.constraints = constraints
    }

    private static func label(_ name: String, _ existing: String?) -> String {
        guard let existing = existing, !existing.isEmpty else {
            return name
        }
        return "\(name): \(existing)"
    }

    /// A unique, persistent name for the card: from its CHUID, or a hash of
    /// its certificates for cards without one (as shipped, a YubiKey has no
    /// CHUID).
    private static func instanceID(chuid: [UInt8]?, certificates: [[UInt8]]) throws -> String {
        if let chuid = chuid, let identifier = CardIdentifier.fromCHUID(chuid) {
            return identifier
        }
        guard !certificates.isEmpty else {
            Log.token.info("The card has no CHUID and no certificates, so there is nothing to offer")
            throw TKError(.objectNotFound)
        }
        var hash = SHA256()
        for der in certificates {
            hash.update(data: Data(der))
        }
        return "cert-" + hexString(Array(hash.finalize().prefix(16)))
    }
}
