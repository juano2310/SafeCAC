// PIV certificate containers (SP 800-73-4 part 1, tables 10 to 15 and the
// retired key containers): 53 { 70 certificate, 71 CertInfo, FE error
// detection code }.

/// A certificate as read from a card.
public struct StoredCertificate: Equatable {
    /// The DER certificate, decompressed when the card stored it compressed.
    public var der: [UInt8]
    /// The card stored it compressed (CertInfo bit 0, or gzip data whatever
    /// CertInfo says).
    public var wasCompressed: Bool
    /// The size of the certificate field on the card.
    public var storedSize: Int

    public init(der: [UInt8], wasCompressed: Bool, storedSize: Int) {
        self.der = der
        self.wasCompressed = wasCompressed
        self.storedSize = storedSize
    }
}

public enum CertificateContainer {
    /// The largest certificate accepted after decompression. SafeCAC's
    /// ML-DSA-87 certificates are about 7.7 KB.
    public static let maxCertificateSize = 65_536

    /// Parse the data field of a GET DATA reply for a certificate container.
    /// Returns nil when the container holds no certificate.
    public static func parse(_ reply: [UInt8]) throws -> StoredCertificate? {
        var offset = 0
        let outer = try TLV.read(reply, at: &offset)
        let content: [UInt8]
        switch outer.tag {
        case 0x53:
            content = outer.value
        case 0x70:
            // Some cards leave out the 53 wrapper.
            content = reply
        default:
            throw PIVError.malformedResponse
        }
        let elements = TLV.scan(content)
        guard let stored = elements.first(where: { $0.tag == 0x70 })?.value, !stored.isEmpty else {
            return nil
        }
        let certInfo = elements.first(where: { $0.tag == 0x71 })?.value.first ?? 0x00
        // A DER certificate starts with 30, never with the gzip magic 1F 8B,
        // so the magic settles it when a card sets CertInfo wrongly.
        let gzipMagic = stored.count >= 2 && stored[0] == 0x1F && stored[1] == 0x8B
        guard (certInfo & 0x01) != 0 || gzipMagic else {
            return StoredCertificate(der: stored, wasCompressed: false, storedSize: stored.count)
        }
        let der = try Decompressor.decompressCertificate(stored, maxOutput: maxCertificateSize)
        return StoredCertificate(der: der, wasCompressed: true, storedSize: stored.count)
    }

    /// Build a container the way the SafeCAC host tools write one: the DER
    /// certificate (70), CertInfo (71) and an empty error detection code (FE).
    public static func build(certificate: [UInt8], certInfo: UInt8 = 0x00) -> [UInt8] {
        var content = TLV.encode(tag: 0x70, value: certificate)
        content += TLV.encode(tag: 0x71, value: [certInfo])
        content += TLV.encode(tag: 0xFE, value: [])
        return content
    }
}
