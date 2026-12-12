// The PIV commands the token driver sends (SP 800-73-4 part 2): SELECT,
// GET DATA, VERIFY and GENERAL AUTHENTICATE.

public enum PIV {
    /// The PIV application's AID, right-truncated to nine bytes. Every PIV
    /// card must select on it (SP 800-73-4 part 1, 2.2), SafeCAC included.
    public static let applicationID: [UInt8] = [0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00]
    /// The PIV application PIN.
    public static let pinReference: UInt8 = 0x80
    /// The Card Holder Unique Identifier.
    public static let chuidTag: UInt32 = 0x5FC102
}

/// The VERIFY data field for the application PIN.
public enum PINBlock {
    /// The PIN's ASCII bytes, padded with FF to eight bytes. PIV PINs are 6
    /// to 8 digits; other printable characters are let through for cards
    /// that allow them, and the card judges the rest.
    public static func encode(_ pin: String) throws -> [UInt8] {
        let bytes = Array(pin.utf8)
        guard bytes.count >= 6, bytes.count <= 8, bytes.allSatisfy({ $0 >= 0x20 && $0 <= 0x7E }) else {
            throw PIVError.invalidPINFormat
        }
        return bytes + [UInt8](repeating: 0xFF, count: 8 - bytes.count)
    }
}

/// ECDSA input and output shapes.
public enum ECDSA {
    /// Fit a digest to the curve: keep the leftmost bytes of a longer digest
    /// (FIPS 186-5 uses the leftmost bits of the hash), left-pad a shorter one
    /// with zeros, which leaves its value unchanged.
    public static func fitDigest(_ digest: [UInt8], fieldSize: Int) -> [UInt8] {
        if digest.count >= fieldSize {
            return Array(digest.prefix(fieldSize))
        }
        return [UInt8](repeating: 0, count: fieldSize - digest.count) + digest
    }

    /// A DER Ecdsa-Sig-Value, SEQUENCE { INTEGER r, INTEGER s }, from the raw
    /// r || s form some cards return.
    public static func derSignature(rawRS: [UInt8]) -> [UInt8]? {
        guard !rawRS.isEmpty, rawRS.count % 2 == 0 else {
            return nil
        }
        let half = rawRS.count / 2
        let r = derInteger(Array(rawRS[0..<half]))
        let s = derInteger(Array(rawRS[half..<rawRS.count]))
        return TLV.encode(tag: 0x30, value: r + s)
    }

    /// Whether `bytes` is a DER SEQUENCE of two INTEGERs and nothing more.
    public static func isDERSignature(_ bytes: [UInt8]) -> Bool {
        guard let sequence = try? TLV.readOne(bytes), sequence.tag == 0x30,
              let parts = try? TLV.readAll(sequence.value) else {
            return false
        }
        return parts.count == 2 && parts.allSatisfy({ $0.tag == 0x02 && !$0.value.isEmpty })
    }

    static func derInteger(_ magnitude: [UInt8]) -> [UInt8] {
        var bytes = Array(magnitude.drop(while: { $0 == 0 }))
        if bytes.isEmpty {
            bytes = [0x00]
        }
        if (bytes[0] & 0x80) != 0 {
            bytes.insert(0x00, at: 0)
        }
        return TLV.encode(tag: 0x02, value: bytes)
    }
}

/// A PIV card behind an APDU channel.
public final class PIVCard {
    public let channel: APDUChannel

    public init(channel: APDUChannel) {
        self.channel = channel
    }

    /// SELECT the PIV application and read its property template.
    @discardableResult
    public func select() throws -> ApplicationProperties {
        let reply = try channel.send(ins: 0xA4, p1: 0x04, p2: 0x00, data: PIV.applicationID)
        guard reply.sw == StatusWord.success else {
            throw PIVCard.error(for: reply.sw)
        }
        return ApplicationProperties.parse(reply.data)
    }

    /// GET DATA for one object. Returns the reply's data field (normally one
    /// 53 element), or nil when the card has no such object.
    public func getData(_ tag: UInt32) throws -> [UInt8]? {
        let reply = try channel.send(ins: 0xCB, p1: 0x3F, p2: 0xFF, data: TLV.encode(tag: 0x5C, value: tagBytes(tag)))
        switch reply.sw {
        case StatusWord.success:
            return reply.data
        case StatusWord.fileNotFound, StatusWord.referenceNotFound, StatusWord.wrongData:
            // 6A 80: some cards answer this for a tag they do not define.
            return nil
        default:
            throw PIVCard.error(for: reply.sw)
        }
    }

    /// The certificate in a slot's container, decompressed, or nil when the
    /// slot has none.
    public func readCertificate(_ slot: PIVSlot) throws -> StoredCertificate? {
        guard let reply = try getData(slot.certificateTag) else {
            return nil
        }
        return try CertificateContainer.parse(reply)
    }

    /// VERIFY the application PIN.
    public func verify(pin: String) throws {
        let block = try PINBlock.encode(pin)
        let reply = try channel.send(ins: 0x20, p1: 0x00, p2: PIV.pinReference, data: block, expectsResponse: false)
        try PIVCard.checkVerify(reply.sw)
    }

    /// The PIN tries left, asked with an empty VERIFY that spends none. Nil
    /// when the PIN is already verified.
    public func pinTriesLeft() throws -> Int? {
        let reply = try channel.send(ins: 0x20, p1: 0x00, p2: PIV.pinReference, expectsResponse: false)
        do {
            try PIVCard.checkVerify(reply.sw)
            return nil
        } catch PIVError.wrongPIN(let left) {
            guard let left = left else {
                throw PIVError.status(reply.sw)
            }
            return left
        } catch PIVError.pinBlocked {
            return 0
        }
    }

    /// ECDSA with the key in `slot` over a digest of any length, fitted to the
    /// curve. Returns a DER signature, converting a raw r || s reply.
    public func signDigest(slot: PIVSlot, algorithm: PIVAlgorithm, digest: [UInt8]) throws -> [UInt8] {
        guard algorithm.isECC, !slot.isPostQuantum, !digest.isEmpty else {
            throw PIVError.invalidInput("ECDSA needs an EC key in a classical slot and a digest")
        }
        let input = ECDSA.fitDigest(digest, fieldSize: algorithm.size)
        let result = try generalAuthenticate(algorithm: algorithm, slot: slot, inputTag: 0x81, input: input)
        if ECDSA.isDERSignature(result) {
            return result
        }
        guard result.count == 2 * algorithm.size, let der = ECDSA.derSignature(rawRS: result) else {
            throw PIVError.malformedResponse
        }
        return der
    }

    /// The raw RSA private-key operation on a block the size of the modulus.
    /// macOS pads for signatures and unpads after decryption; the card only
    /// exponentiates. A shorter input is left-padded with zeros, which keeps
    /// its value, and so is a shorter result.
    public func rsaPrivate(slot: PIVSlot, algorithm: PIVAlgorithm, block: [UInt8]) throws -> [UInt8] {
        guard algorithm.isRSA, !slot.isPostQuantum, !block.isEmpty, block.count <= algorithm.size else {
            throw PIVError.invalidInput("RSA needs an RSA key in a classical slot and at most one modulus of input")
        }
        let input = [UInt8](repeating: 0, count: algorithm.size - block.count) + block
        let result = try generalAuthenticate(algorithm: algorithm, slot: slot, inputTag: 0x81, input: input)
        guard result.count <= algorithm.size else {
            throw PIVError.malformedResponse
        }
        return [UInt8](repeating: 0, count: algorithm.size - result.count) + result
    }

    /// ECDH with the key in `slot` and the other party's uncompressed point
    /// (04 || X || Y). Returns the shared secret, the x-coordinate.
    public func ecdh(slot: PIVSlot, algorithm: PIVAlgorithm, peerPoint: [UInt8]) throws -> [UInt8] {
        guard algorithm.isECC, slot.role == .keyManagement, !slot.isPostQuantum,
              peerPoint.count == 1 + 2 * algorithm.size, peerPoint.first == 0x04 else {
            throw PIVError.invalidInput("ECDH needs the key management EC key and an uncompressed point on its curve")
        }
        return try generalAuthenticate(algorithm: algorithm, slot: slot, inputTag: 0x85, input: peerPoint)
    }

    /// A pure ML-DSA-87 signature over `message` (SafeCAC profile, BA or BC).
    /// The card takes the whole message, not a digest, and SafeCAC takes at
    /// most 4 KiB. macOS has no way to ask a token for this today; it is here
    /// for tools and for the day SecKey gains ML-DSA.
    public func signMLDSA(slot: PIVSlot, message: [UInt8]) throws -> [UInt8] {
        guard slot.isPostQuantum, slot.allows(.mlDsa87), !message.isEmpty else {
            throw PIVError.invalidInput("ML-DSA needs a post-quantum signing slot and a message")
        }
        return try generalAuthenticate(algorithm: .mlDsa87, slot: slot, inputTag: 0x81, input: message)
    }

    /// ML-KEM-1024 decapsulation (SafeCAC profile, BD or BE). Returns the
    /// 32-byte shared secret. Like signMLDSA, unused by the token today.
    public func decapsulate(slot: PIVSlot, ciphertext: [UInt8]) throws -> [UInt8] {
        guard slot.isPostQuantum, slot.allows(.mlKem1024), !ciphertext.isEmpty else {
            throw PIVError.invalidInput("ML-KEM needs a post-quantum key management slot and a ciphertext")
        }
        return try generalAuthenticate(algorithm: .mlKem1024, slot: slot, inputTag: 0x85, input: ciphertext)
    }

    /// GENERAL AUTHENTICATE: 7C { 82 (empty, asks for the result), tag input }
    /// to the key in `slot`. Returns the value of 82 in the card's 7C reply.
    func generalAuthenticate(algorithm: PIVAlgorithm, slot: PIVSlot, inputTag: UInt32, input: [UInt8]) throws -> [UInt8] {
        var template = TLV.encode(tag: 0x82, value: [])
        template += TLV.encode(tag: inputTag, value: input)
        let reply = try channel.send(ins: 0x87, p1: algorithm.rawValue, p2: slot.keyReference, data: TLV.encode(tag: 0x7C, value: template))
        guard reply.sw == StatusWord.success else {
            throw PIVCard.error(for: reply.sw)
        }
        guard let outer = TLV.scan(reply.data).first, outer.tag == 0x7C,
              let result = TLV.find(0x82, in: outer.value), !result.isEmpty else {
            throw PIVError.malformedResponse
        }
        return result
    }

    static func checkVerify(_ sw: UInt16) throws {
        if sw == StatusWord.success {
            return
        }
        if sw == StatusWord.authenticationBlocked || sw == 0x63C0 {
            throw PIVError.pinBlocked
        }
        if (sw & 0xFFF0) == 0x63C0 {
            throw PIVError.wrongPIN(retriesLeft: Int(sw & 0x000F))
        }
        if (sw & 0xFF00) == 0x6300 {
            throw PIVError.wrongPIN(retriesLeft: nil)
        }
        if sw == StatusWord.wrongData {
            throw PIVError.invalidPINFormat
        }
        throw PIVCard.error(for: sw)
    }

    /// The error for a status word that is not success.
    public static func error(for sw: UInt16) -> PIVError {
        switch sw {
        case StatusWord.securityStatusNotSatisfied:
            return .securityStatusNotSatisfied
        case StatusWord.authenticationBlocked:
            return .pinBlocked
        case StatusWord.fileNotFound, StatusWord.referenceNotFound:
            return .notFound
        default:
            return .status(sw)
        }
    }
}
