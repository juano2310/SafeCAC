// What the driver learns about a card before using it: the ATR's historical
// bytes, the application property template from SELECT, and the CHUID.

/// The ATR historical bytes (ISO 7816-4, section 12.1.1).
public enum HistoricalBytes {
    /// Whether the card capabilities object (compact-TLV tag 7, third byte,
    /// bit 7) announces extended Lc and Le fields.
    public static func announcesExtendedLength(_ historical: [UInt8]) -> Bool {
        guard let category = historical.first else {
            return false
        }
        var objects: ArraySlice<UInt8>
        switch category {
        case 0x80:
            // Compact-TLV objects follow.
            objects = historical.dropFirst()
        case 0x00:
            // Compact-TLV objects, then a three-byte status indicator.
            guard historical.count >= 4 else {
                return false
            }
            objects = historical.dropFirst().dropLast(3)
        default:
            // 10 (a DIR data reference) or a proprietary format.
            return false
        }
        while let header = objects.first {
            let tag = header >> 4
            let length = Int(header & 0x0F)
            objects = objects.dropFirst()
            guard objects.count >= length else {
                return false
            }
            let value = Array(objects.prefix(length))
            objects = objects.dropFirst(length)
            if tag == 0x7 && length >= 3 {
                return (value[2] & 0x40) != 0
            }
        }
        return false
    }

    /// The SafeCAC chip and simulator answer with the historical bytes "PQPIV"
    /// (crates/pqchip-card and crates/pqpiv-sim).
    public static func isSafeCAC(_ historical: [UInt8]) -> Bool {
        historical == Array("PQPIV".utf8)
    }
}

/// The application property template returned by SELECT (SP 800-73-4 part 2,
/// table 3): 61 { 4F, 79, 50 label, AC { 80 algorithm ... } }.
public struct ApplicationProperties: Equatable {
    /// The application label (50), when the card sends one.
    public var label: String?
    /// The algorithm identifiers listed under AC.
    public var algorithms: [UInt8]

    public init(label: String?, algorithms: [UInt8]) {
        self.label = label
        self.algorithms = algorithms
    }

    /// Read a SELECT reply. Anything missing or malformed is left empty.
    public static func parse(_ reply: [UInt8]) -> ApplicationProperties {
        var content = reply
        if let template = TLV.scan(reply).first, template.tag == 0x61 {
            content = template.value
        }
        var label: String?
        var algorithms: [UInt8] = []
        for element in TLV.scan(content) {
            if element.tag == 0x50 {
                label = String(decoding: element.value, as: UTF8.self)
            } else if element.tag == 0xAC {
                for entry in TLV.scan(element.value) where entry.tag == 0x80 {
                    if let algorithm = entry.value.first {
                        algorithms.append(algorithm)
                    }
                }
            }
        }
        return ApplicationProperties(label: label, algorithms: algorithms)
    }

    /// The card lists ML-DSA-87 or ML-KEM-1024 (the provisional D5 and E5).
    public var advertisesPostQuantum: Bool {
        algorithms.contains(PIVAlgorithm.mlDsa87.rawValue) || algorithms.contains(PIVAlgorithm.mlKem1024.rawValue)
    }
}

/// What decides how the driver treats one card.
public struct CardProfile: Equatable {
    public var historicalBytes: [UInt8]
    public var properties: ApplicationProperties

    public init(historicalBytes: [UInt8], properties: ApplicationProperties) {
        self.historicalBytes = historicalBytes
        self.properties = properties
    }

    /// The card is a SafeCAC card: its ATR or its application label says so.
    public var isSafeCAC: Bool {
        HistoricalBytes.isSafeCAC(historicalBytes) || properties.label == "PQ-PIV"
    }

    /// The card takes extended length APDUs: its ATR says so, or it is a
    /// SafeCAC card, which takes both kinds but has a proprietary ATR.
    public var supportsExtendedLength: Bool {
        HistoricalBytes.announcesExtendedLength(historicalBytes) || isSafeCAC
    }

    /// Read the post-quantum containers (BA to BE) only from cards that
    /// list ML-DSA or ML-KEM, or are SafeCAC cards. Other makers' cards are
    /// never asked for objects they do not define.
    public var hasPostQuantumProfile: Bool {
        properties.advertisesPostQuantum || isSafeCAC
    }
}

/// A stable name for one card, for the token's instance ID.
public enum CardIdentifier {
    /// From the CHUID (GET DATA 5FC102): its GUID (34) when present and not
    /// all zero, otherwise its FASC-N (30). Nil when neither is usable.
    public static func fromCHUID(_ reply: [UInt8]) -> String? {
        var content = reply
        if let outer = TLV.scan(reply).first, outer.tag == 0x53 {
            content = outer.value
        }
        let elements = TLV.scan(content)
        if let guid = elements.first(where: { $0.tag == 0x34 })?.value, guid.contains(where: { $0 != 0 }) {
            return "guid-" + hexString(guid)
        }
        if let fascn = elements.first(where: { $0.tag == 0x30 })?.value, fascn.contains(where: { $0 != 0 }) {
            return "fascn-" + hexString(fascn)
        }
        return nil
    }
}
