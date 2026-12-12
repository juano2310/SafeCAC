import CryptoTokenKit
import Foundation
import PIVKit
import Security

/// The constraints token keys carry, one per operation. macOS hands a key's
/// constraint back to beginAuthFor when the key needs the PIN.
enum TokenConstraint {
    static let pin = "PIN"
    static let pinAlways = "PINAlways"
}

/// One client's session with the token.
///
/// The session keeps its own PIN state, so a PIN typed for one app never
/// unlocks the card for another (TKTokenSession: never share the
/// authentication status of a token with other token sessions). A key is
/// used only when this session verified the PIN, no other client has opened
/// the card since (TKSmartCard.context), and, for the digital signature key,
/// the PIN has not been used yet. When the card itself answers 69 82, the
/// session reports authenticationNeeded and macOS asks for the PIN again.
final class TokenSession: TKSmartCardTokenSession, TKTokenSessionDelegate {
    private enum AuthState {
        case unauthorized
        /// The PIN was just verified and has not been used.
        case fresh
        /// The PIN was verified and has been used.
        case used
    }

    private var authState = AuthState.unauthorized

    // MARK: - Authentication

    func tokenSession(_ session: TKTokenSession, beginAuthFor operation: TKTokenOperation, constraint: Any) throws -> TKTokenAuthOperation {
        guard let name = constraint as? String, name == TokenConstraint.pin || name == TokenConstraint.pinAlways else {
            Log.session.error("Asked to satisfy an unknown constraint")
            throw TKError(.badParameter)
        }
        return PINAuthOperation(session: self)
    }

    /// VERIFY the PIN the user typed. On success the card is marked
    /// sensitive, so CryptoTokenKit resets it when the card session ends and
    /// the verified PIN does not outlive the session.
    func verifyPIN(_ pin: String) throws {
        do {
            try makeCard().verify(pin: pin)
        } catch let error as PIVError {
            authState = .unauthorized
            Log.session.info("PIN refused: \(String(describing: error), privacy: .public)")
            throw TokenErrors.map(error)
        }
        smartCard.isSensitive = true
        smartCard.context = NSNumber(value: true)
        authState = .fresh
    }

    // MARK: - Operations

    func tokenSession(_ session: TKTokenSession, supports operation: TKTokenOperation, keyObjectID: TKToken.ObjectID, algorithm: TKTokenKeyAlgorithm) -> Bool {
        guard let key = tokenKey(for: keyObjectID) else {
            return false
        }
        return TokenSession.supports(operation, key: key, algorithm: algorithm)
    }

    func tokenSession(_ session: TKTokenSession, sign dataToSign: Data, keyObjectID: TKToken.ObjectID, algorithm: TKTokenKeyAlgorithm) throws -> Data {
        let key = try requireKey(keyObjectID)
        guard key.slot.role != .keyManagement else {
            throw TKError(.badParameter)
        }
        let input = [UInt8](dataToSign)
        let output = try withKey(key) { card in
            if key.algorithm.isRSA {
                // macOS has already padded the input (PKCS #1 v1.5 or PSS).
                return try card.rsaPrivate(slot: key.slot, algorithm: key.algorithm, block: input)
            }
            return try card.signDigest(slot: key.slot, algorithm: key.algorithm, digest: input)
        }
        return Data(output)
    }

    func tokenSession(_ session: TKTokenSession, decrypt ciphertext: Data, keyObjectID: TKToken.ObjectID, algorithm: TKTokenKeyAlgorithm) throws -> Data {
        let key = try requireKey(keyObjectID)
        guard key.slot.role == .keyManagement, key.algorithm.isRSA else {
            throw TKError(.badParameter)
        }
        let input = [UInt8](ciphertext)
        let output = try withKey(key) { card in
            // The raw RSA result; macOS removes the padding.
            try card.rsaPrivate(slot: key.slot, algorithm: key.algorithm, block: input)
        }
        return Data(output)
    }

    func tokenSession(_ session: TKTokenSession, performKeyExchange otherPartyPublicKeyData: Data, keyObjectID objectID: TKToken.ObjectID, algorithm: TKTokenKeyAlgorithm, parameters: TKTokenKeyExchangeParameters) throws -> Data {
        let key = try requireKey(objectID)
        guard key.slot.role == .keyManagement, key.algorithm.isECC else {
            throw TKError(.badParameter)
        }
        let peer = [UInt8](otherPartyPublicKeyData)
        let output = try withKey(key) { card in
            // The plain shared secret; macOS applies any X9.63 key derivation.
            try card.ecdh(slot: key.slot, algorithm: key.algorithm, peerPoint: peer)
        }
        return Data(output)
    }

    /// Which requests the card can serve. TKTokenKeyAlgorithm names the
    /// algorithm the data is in now (isAlgorithm) and the ones macOS applied
    /// on the way (supportsAlgorithm).
    static func supports(_ operation: TKTokenOperation, key: TokenKey, algorithm: TKTokenKeyAlgorithm) -> Bool {
        switch operation {
        case .signData:
            guard key.slot.role != .keyManagement else {
                return false
            }
            if key.algorithm.isRSA {
                // The card does the raw RSA operation and macOS pads. Accept
                // only input macOS padded, PKCS #1 v1.5 or PSS (which TLS 1.3
                // needs for RSA keys), never a bare raw signature request.
                return algorithm.isAlgorithm(.rsaSignatureRaw)
                    && rsaSignaturePaddings.contains(where: { algorithm.supportsAlgorithm($0) })
            }
            // ECDSA over a digest of any length. The card returns DER (X9.62).
            return key.algorithm.isECC && ecdsaDigestAlgorithms.contains(where: { algorithm.isAlgorithm($0) })
        case .decryptData:
            return key.slot.role == .keyManagement && key.algorithm.isRSA && algorithm.isAlgorithm(.rsaEncryptionRaw)
        case .performKeyExchange:
            // For P-256 and P-384 the cofactor is 1, so both variants are the
            // same computation.
            return key.slot.role == .keyManagement && key.algorithm.isECC
                && (algorithm.isAlgorithm(.ecdhKeyExchangeStandard) || algorithm.isAlgorithm(.ecdhKeyExchangeCofactor))
        default:
            return false
        }
    }

    private static let rsaSignaturePaddings: [SecKeyAlgorithm] = [
        .rsaSignatureDigestPKCS1v15Raw,
        .rsaSignatureDigestPKCS1v15SHA1, .rsaSignatureDigestPKCS1v15SHA224, .rsaSignatureDigestPKCS1v15SHA256,
        .rsaSignatureDigestPKCS1v15SHA384, .rsaSignatureDigestPKCS1v15SHA512,
        .rsaSignatureMessagePKCS1v15SHA1, .rsaSignatureMessagePKCS1v15SHA224, .rsaSignatureMessagePKCS1v15SHA256,
        .rsaSignatureMessagePKCS1v15SHA384, .rsaSignatureMessagePKCS1v15SHA512,
        .rsaSignatureDigestPSSSHA1, .rsaSignatureDigestPSSSHA224, .rsaSignatureDigestPSSSHA256,
        .rsaSignatureDigestPSSSHA384, .rsaSignatureDigestPSSSHA512,
        .rsaSignatureMessagePSSSHA1, .rsaSignatureMessagePSSSHA224, .rsaSignatureMessagePSSSHA256,
        .rsaSignatureMessagePSSSHA384, .rsaSignatureMessagePSSSHA512,
    ]

    private static let ecdsaDigestAlgorithms: [SecKeyAlgorithm] = [
        .ecdsaSignatureDigestX962,
        .ecdsaSignatureDigestX962SHA1, .ecdsaSignatureDigestX962SHA224, .ecdsaSignatureDigestX962SHA256,
        .ecdsaSignatureDigestX962SHA384, .ecdsaSignatureDigestX962SHA512,
    ]

    // MARK: - Helpers

    /// Check this session's PIN state, run one private-key operation, and
    /// turn card errors into the errors CryptoTokenKit expects.
    private func withKey(_ key: TokenKey, _ operation: (PIVCard) throws -> [UInt8]) throws -> [UInt8] {
        try requireAuthentication(for: key)
        do {
            let result = try operation(makeCard())
            authState = .used
            return result
        } catch PIVError.securityStatusNotSatisfied {
            // The card no longer holds the PIN: it was reset, or another
            // client used it.
            authState = .unauthorized
            throw TKError(.authenticationNeeded)
        } catch let error as PIVError {
            Log.session.error("\(key.slot.displayName, privacy: .public) failed: \(String(describing: error), privacy: .public)")
            throw TokenErrors.map(error)
        }
    }

    private func requireAuthentication(for key: TokenKey) throws {
        switch authState {
        case .unauthorized:
            throw TKError(.authenticationNeeded)
        case .used where key.slot.pinPolicy == .always:
            throw TKError(.authenticationNeeded)
        case .fresh, .used:
            // context goes back to nil when another TKSmartCard begins a
            // session with the card, so the PIN state may be gone or foreign.
            guard smartCard.context != nil else {
                authState = .unauthorized
                throw TKError(.authenticationNeeded)
            }
        }
    }

    private func makeCard() -> PIVCard {
        let limits = (token as? Token)?.limits ?? .short
        let channel = APDUChannel(transport: SmartCardLink(card: smartCard), limits: limits)
        channel.trace = Log.trace
        return PIVCard(channel: channel)
    }

    private func tokenKey(for objectID: TKToken.ObjectID) -> TokenKey? {
        guard let token = token as? Token,
              let number = objectID as? NSNumber,
              let reference = UInt8(exactly: number.intValue) else {
            return nil
        }
        return token.keys[reference]
    }

    private func requireKey(_ objectID: TKToken.ObjectID) throws -> TokenKey {
        guard let key = tokenKey(for: objectID) else {
            throw TKError(.objectNotFound)
        }
        return key
    }
}

/// Asks macOS for the PIN and VERIFYs it. The format and APDU template
/// describe a PIV PIN (6 to 8 characters padded with FF to 8 bytes, key
/// reference 80); with the system's PIN dialog, finish() sends VERIFY itself.
final class PINAuthOperation: TKTokenSmartCardPINAuthOperation {
    private let session: TokenSession

    init(session: TokenSession) {
        self.session = session
        super.init()
        let format = TKSmartCardPINFormat()
        format.minPINLength = 6
        format.maxPINLength = 8
        format.pinBlockByteLength = 8
        pinFormat = format
        apduTemplate = Data([0x00, 0x20, 0x00, PIV.pinReference, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        pinByteOffset = 5
        smartCard = session.smartCard
    }

    required init?(coder: NSCoder) {
        return nil
    }

    override func finish() throws {
        guard let pin = pin, !pin.isEmpty else {
            throw NSError(
                domain: TKErrorDomain,
                code: TKError.Code.authenticationFailed.rawValue,
                userInfo: [NSLocalizedDescriptionKey: "No PIN was entered."]
            )
        }
        try session.verifyPIN(pin)
    }
}

/// Card errors as CryptoTokenKit errors.
enum TokenErrors {
    static func map(_ error: PIVError) -> Error {
        switch error {
        case .securityStatusNotSatisfied:
            return TKError(.authenticationNeeded)
        case .wrongPIN(let left):
            return authenticationFailed(left.map { $0 == 1 ? "Wrong PIN. 1 try left." : "Wrong PIN. \($0) tries left." } ?? "Wrong PIN.")
        case .pinBlocked:
            return authenticationFailed("The PIN is blocked.")
        case .invalidPINFormat:
            return authenticationFailed("A PIV PIN is 6 to 8 digits.")
        case .notFound:
            return TKError(.objectNotFound)
        case .transport:
            return TKError(.communicationError)
        case .invalidInput:
            return TKError(.badParameter)
        default:
            return TKError(.corruptedData)
        }
    }

    private static func authenticationFailed(_ message: String) -> Error {
        NSError(domain: TKErrorDomain, code: TKError.Code.authenticationFailed.rawValue, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
