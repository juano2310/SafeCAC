// Key slots and algorithms. The post-quantum values mirror SafeCAC's
// crates/pqpiv-core/src/consts.rs and are PROVISIONAL: NIST's working drafts
// of SP 800-73-6 and SP 800-78-6 leave them TBD.

/// PIV algorithm identifiers (SP 800-78), with the vendor and provisional
/// values this driver meets on cards.
public enum PIVAlgorithm: UInt8, CaseIterable {
    case rsa1024 = 0x06
    case rsa2048 = 0x07
    case rsa3072 = 0x05
    /// Not in SP 800-78. 0x16 is the value YubiKey firmware 5.7 uses.
    case rsa4096 = 0x16
    case eccP256 = 0x11
    case eccP384 = 0x14
    /// ML-DSA-87. Provisional SafeCAC value.
    case mlDsa87 = 0xD5
    /// ML-KEM-1024. Provisional SafeCAC value.
    case mlKem1024 = 0xE5

    public var isRSA: Bool {
        switch self {
        case .rsa1024, .rsa2048, .rsa3072, .rsa4096:
            return true
        default:
            return false
        }
    }

    public var isECC: Bool {
        self == .eccP256 || self == .eccP384
    }

    public var isPostQuantum: Bool {
        self == .mlDsa87 || self == .mlKem1024
    }

    /// Bytes in an RSA modulus or an EC field element: the size of the input
    /// the card takes for RSA and ECDSA, and of an ECDH result. Zero for the
    /// post-quantum algorithms.
    public var size: Int {
        switch self {
        case .rsa1024: return 128
        case .rsa2048: return 256
        case .rsa3072: return 384
        case .rsa4096: return 512
        case .eccP256: return 32
        case .eccP384: return 48
        case .mlDsa87, .mlKem1024: return 0
        }
    }

    public var name: String {
        switch self {
        case .rsa1024: return "RSA 1024"
        case .rsa2048: return "RSA 2048"
        case .rsa3072: return "RSA 3072"
        case .rsa4096: return "RSA 4096"
        case .eccP256: return "ECC P-256"
        case .eccP384: return "ECC P-384"
        case .mlDsa87: return "ML-DSA-87"
        case .mlKem1024: return "ML-KEM-1024"
        }
    }

    /// The algorithm of a classical key, from the key type and size macOS
    /// reads out of its certificate.
    public static func classical(family: KeyFamily, bits: Int) -> PIVAlgorithm? {
        switch (family, bits) {
        case (.rsa, 1024): return .rsa1024
        case (.rsa, 2048): return .rsa2048
        case (.rsa, 3072): return .rsa3072
        case (.rsa, 4096): return .rsa4096
        case (.ec, 256): return .eccP256
        case (.ec, 384): return .eccP384
        default: return nil
        }
    }
}

/// The key families macOS token keys can have.
public enum KeyFamily {
    case rsa
    case ec
}

/// What a key is for. Each role has a classical and a post-quantum slot.
public enum PIVKeyRole {
    case authentication
    case signature
    case keyManagement
    case cardAuthentication
}

/// When the card wants the PIN before using a key.
public enum PINPolicy {
    /// Card authentication keys work without the PIN.
    case never
    /// Once per session.
    case once
    /// Before every use: the digital signature keys.
    case always
}

/// One asymmetric key slot and its certificate container.
public struct PIVSlot: Hashable {
    /// The key reference: P2 of GENERAL AUTHENTICATE.
    public let keyReference: UInt8
    /// The data object that holds the slot's certificate.
    public let certificateTag: UInt32
    public let role: PIVKeyRole
    public let isPostQuantum: Bool

    init(_ keyReference: UInt8, _ certificateTag: UInt32, _ role: PIVKeyRole, postQuantum: Bool) {
        self.keyReference = keyReference
        self.certificateTag = certificateTag
        self.role = role
        self.isPostQuantum = postQuantum
    }

    public static let authentication = PIVSlot(0x9A, 0x5FC105, .authentication, postQuantum: false)
    public static let signature = PIVSlot(0x9C, 0x5FC10A, .signature, postQuantum: false)
    public static let keyManagement = PIVSlot(0x9D, 0x5FC10B, .keyManagement, postQuantum: false)
    public static let cardAuthentication = PIVSlot(0x9E, 0x5FC101, .cardAuthentication, postQuantum: false)
    /// The post-quantum slots and containers. PROVISIONAL: BA, BC, BD and BE
    /// mirror 9A, 9C, 9D and 9E; A5, AA, AB and A1 mirror 05, 0A, 0B and 01.
    public static let pqAuthentication = PIVSlot(0xBA, 0x5FC1A5, .authentication, postQuantum: true)
    public static let pqSignature = PIVSlot(0xBC, 0x5FC1AA, .signature, postQuantum: true)
    public static let pqKeyManagement = PIVSlot(0xBD, 0x5FC1AB, .keyManagement, postQuantum: true)
    public static let pqCardAuthentication = PIVSlot(0xBE, 0x5FC1A1, .cardAuthentication, postQuantum: true)

    /// The four slots every PIV card has.
    public static let classical: [PIVSlot] = [.authentication, .signature, .keyManagement, .cardAuthentication]
    /// SafeCAC's post-quantum profile.
    public static let postQuantum: [PIVSlot] = [.pqAuthentication, .pqSignature, .pqKeyManagement, .pqCardAuthentication]
    public static let all: [PIVSlot] = PIVSlot.classical + PIVSlot.postQuantum

    public static func withKeyReference(_ reference: UInt8) -> PIVSlot? {
        all.first(where: { $0.keyReference == reference })
    }

    public static func withCertificateTag(_ tag: UInt32) -> PIVSlot? {
        all.first(where: { $0.certificateTag == tag })
    }

    public var pinPolicy: PINPolicy {
        switch role {
        case .cardAuthentication:
            return .never
        case .signature:
            return .always
        case .authentication, .keyManagement:
            return .once
        }
    }

    /// The slot with the same role in the other stack.
    public var counterpart: PIVSlot {
        PIVSlot.all.first(where: { $0.role == role && $0.isPostQuantum != isPostQuantum })!
    }

    /// Which algorithms the slot may hold: RSA or ECC in the classical slots
    /// (SP 800-78), ML-DSA or ML-KEM in the post-quantum ones.
    public func allows(_ algorithm: PIVAlgorithm) -> Bool {
        if !isPostQuantum {
            return algorithm.isRSA || algorithm.isECC
        }
        switch role {
        case .authentication, .signature:
            return algorithm == .mlDsa87
        case .keyManagement:
            return algorithm == .mlKem1024
        case .cardAuthentication:
            return algorithm.isPostQuantum
        }
    }

    /// Only the PIV authentication key may sign a user in to macOS.
    public var isSuitableForLogin: Bool {
        self == .authentication
    }

    public var roleName: String {
        switch role {
        case .authentication: return "PIV Authentication"
        case .signature: return "Digital Signature"
        case .keyManagement: return "Key Management"
        case .cardAuthentication: return "Card Authentication"
        }
    }

    /// A label such as "PIV Authentication (9A)" or
    /// "Post-quantum PIV Authentication (BA)".
    public var displayName: String {
        let reference = hexString([keyReference])
        if isPostQuantum {
            return "Post-quantum \(roleName) (\(reference))"
        }
        return "\(roleName) (\(reference))"
    }
}
