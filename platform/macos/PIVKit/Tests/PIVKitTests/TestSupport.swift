@testable import PIVKit
import XCTest

/// Bytes from hexadecimal text. Spaces and line breaks are ignored.
func hex(_ text: String) -> [UInt8] {
    var bytes: [UInt8] = []
    var high: UInt8?
    for character in text where character != " " && character != "\n" {
        guard let value = character.hexDigitValue else {
            fatalError("not a hexadecimal digit: \(character)")
        }
        if let first = high {
            bytes.append((first << 4) | UInt8(value))
            high = nil
        } else {
            high = UInt8(value)
        }
    }
    precondition(high == nil, "odd number of hexadecimal digits")
    return bytes
}

/// A stand-in for a DER certificate: a SEQUENCE of repetitive text, so that
/// compression finds matches, with a counter byte after each line. The
/// default is 1,644 bytes; 180 lines give 7,384 bytes, close to SafeCAC's
/// ML-DSA-87 certificates. The test vectors in Vectors.swift were made from
/// the same bytes with Python's zlib (see the comments there).
func sampleCertificate(lines: Int = 40) -> [UInt8] {
    var body: [UInt8] = []
    for line in 0..<lines {
        body += Array("CN=SAFECAC.TEST.\(100_000 + line % 7),OU=PKI,O=Example;".utf8)
        body.append(UInt8(line & 0xFF))
    }
    return TLV.encode(tag: 0x30, value: body)
}

/// Whether a raw command APDU uses extended length fields.
func isExtended(_ apdu: [UInt8]) -> Bool {
    apdu.count >= 7 && apdu[4] == 0x00
}

/// Four bytes, least significant first.
func littleEndian(_ value: UInt32) -> [UInt8] {
    [UInt8(value & 0xFF), UInt8((value >> 8) & 0xFF), UInt8((value >> 16) & 0xFF), UInt8(value >> 24)]
}

/// A transport that expects exact APDUs in order and gives scripted replies.
final class ScriptedTransport: CardTransport {
    private var script: [([UInt8], [UInt8])]
    private(set) var sent: [[UInt8]] = []

    init(_ script: [([UInt8], [UInt8])]) {
        self.script = script
    }

    var finished: Bool {
        script.isEmpty
    }

    func transmit(_ apdu: [UInt8]) throws -> [UInt8] {
        sent.append(apdu)
        guard !script.isEmpty else {
            XCTFail("unexpected APDU \(hexString(apdu, separator: " "))")
            throw PIVError.transport("script exhausted")
        }
        let (expected, reply) = script.removeFirst()
        XCTAssertEqual(hexString(apdu, separator: " "), hexString(expected, separator: " "))
        return reply
    }
}
