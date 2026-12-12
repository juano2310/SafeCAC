@testable import PIVKit
import XCTest

final class CardProfileTests: XCTestCase {
    func testCardCapabilitiesAnnounceExtendedLength() {
        // Category 80, then 73: card capabilities with three bytes. The third
        // byte C0 sets command chaining (80) and extended Lc and Le (40).
        XCTAssertTrue(HistoricalBytes.announcesExtendedLength(hex("80 73 C0 21 C0 57 59 75 62 69 4B 65 79")))
        // Command chaining only.
        XCTAssertFalse(HistoricalBytes.announcesExtendedLength(hex("80 73 00 00 80")))
        // Category 00: the status indicator in the last three bytes is skipped.
        XCTAssertTrue(HistoricalBytes.announcesExtendedLength(hex("00 73 00 00 40 00 90 00")))
        XCTAssertFalse(HistoricalBytes.announcesExtendedLength(hex("00 31 80 90 00")))
        // A length running past the end, a proprietary format, nothing.
        XCTAssertFalse(HistoricalBytes.announcesExtendedLength(hex("80 73 C0 21")))
        XCTAssertFalse(HistoricalBytes.announcesExtendedLength(Array("PQPIV".utf8)))
        XCTAssertFalse(HistoricalBytes.announcesExtendedLength([]))
    }

    func testSafeCACIsRecognisedByItsATR() {
        // crates/pqpiv-sim: 3B 85 80 01 "PQPIV" TCK.
        XCTAssertTrue(HistoricalBytes.isSafeCAC(hex("50 51 50 49 56")))
        XCTAssertFalse(HistoricalBytes.isSafeCAC(hex("80 73 C0 21 C0")))
    }

    func testApplicationPropertiesFromSelect() {
        // The template crates/pqpiv-core/src/app.rs builds for SELECT.
        var algorithms: [UInt8] = []
        for id: UInt8 in [0x0C, 0x07, 0x05, 0x11, 0x14, 0xD5, 0xE5] {
            algorithms += TLV.encode(tag: 0x80, value: [id])
        }
        algorithms += TLV.encode(tag: 0x06, value: [0x00])
        var template = TLV.encode(tag: 0x4F, value: hex("00 00 10 00 01 00"))
        template += TLV.encode(tag: 0x79, value: TLV.encode(tag: 0x4F, value: hex("A0 00 00 03 08")))
        template += TLV.encode(tag: 0x50, value: Array("PQ-PIV".utf8))
        template += TLV.encode(tag: 0xAC, value: algorithms)
        let properties = ApplicationProperties.parse(TLV.encode(tag: 0x61, value: template))
        XCTAssertEqual(properties.label, "PQ-PIV")
        XCTAssertEqual(properties.algorithms, [0x0C, 0x07, 0x05, 0x11, 0x14, 0xD5, 0xE5])
        XCTAssertTrue(properties.advertisesPostQuantum)

        let empty = ApplicationProperties.parse([])
        XCTAssertNil(empty.label)
        XCTAssertEqual(empty.algorithms, [])
        XCTAssertFalse(empty.advertisesPostQuantum)
    }

    func testProfilesDecideFramingAndPostQuantumSlots() {
        let safeCAC = CardProfile(historicalBytes: Array("PQPIV".utf8), properties: ApplicationProperties(label: "PQ-PIV", algorithms: [0xD5, 0xE5]))
        XCTAssertTrue(safeCAC.isSafeCAC)
        XCTAssertTrue(safeCAC.supportsExtendedLength)
        XCTAssertTrue(safeCAC.hasPostQuantumProfile)

        let otherMaker = CardProfile(historicalBytes: hex("80 73 00 00 80"), properties: ApplicationProperties(label: nil, algorithms: [0x07, 0x11]))
        XCTAssertFalse(otherMaker.isSafeCAC)
        XCTAssertFalse(otherMaker.supportsExtendedLength)
        XCTAssertFalse(otherMaker.hasPostQuantumProfile)

        let extendedMaker = CardProfile(historicalBytes: hex("80 73 C0 21 C0"), properties: ApplicationProperties(label: nil, algorithms: []))
        XCTAssertTrue(extendedMaker.supportsExtendedLength)
        XCTAssertFalse(extendedMaker.hasPostQuantumProfile)

        let postQuantumMaker = CardProfile(historicalBytes: [], properties: ApplicationProperties(label: "Other", algorithms: [0xD5]))
        XCTAssertTrue(postQuantumMaker.hasPostQuantumProfile)
        XCTAssertFalse(postQuantumMaker.supportsExtendedLength)
    }

    func testCardIdentifierFromTheCHUID() {
        let fascn = [UInt8](repeating: 0xD4, count: 25)
        let guid = (0..<16).map { UInt8($0) }
        var chuid = TLV.encode(tag: 0x30, value: fascn)
        chuid += TLV.encode(tag: 0x34, value: guid)
        chuid += TLV.encode(tag: 0x35, value: Array("20301231".utf8))
        chuid += TLV.encode(tag: 0x3E, value: [])
        chuid += TLV.encode(tag: 0xFE, value: [])
        XCTAssertEqual(CardIdentifier.fromCHUID(TLV.encode(tag: 0x53, value: chuid)), "guid-000102030405060708090A0B0C0D0E0F")

        var zeroGUID = TLV.encode(tag: 0x30, value: fascn)
        zeroGUID += TLV.encode(tag: 0x34, value: [UInt8](repeating: 0, count: 16))
        XCTAssertEqual(CardIdentifier.fromCHUID(TLV.encode(tag: 0x53, value: zeroGUID)), "fascn-" + String(repeating: "D4", count: 25))

        XCTAssertNil(CardIdentifier.fromCHUID(TLV.encode(tag: 0x53, value: TLV.encode(tag: 0x35, value: [0x31]))))
        XCTAssertNil(CardIdentifier.fromCHUID([]))
    }

    func testPINBlock() throws {
        XCTAssertEqual(try PINBlock.encode("123456"), hex("31 32 33 34 35 36 FF FF"))
        XCTAssertEqual(try PINBlock.encode("12345678"), hex("31 32 33 34 35 36 37 38"))
        for bad in ["12345", "123456789", "", "12345\u{E9}", "1234\n6"] {
            XCTAssertThrowsError(try PINBlock.encode(bad), bad) {
                XCTAssertEqual($0 as? PIVError, .invalidPINFormat)
            }
        }
    }

    func testECDSAShapes() throws {
        XCTAssertEqual(ECDSA.fitDigest(hex("01 02"), fieldSize: 4), hex("00 00 01 02"))
        XCTAssertEqual(ECDSA.fitDigest(hex("01 02 03 04 05"), fieldSize: 4), hex("01 02 03 04"))
        XCTAssertEqual(ECDSA.fitDigest(hex("01 02 03 04"), fieldSize: 4), hex("01 02 03 04"))

        let der = try XCTUnwrap(ECDSA.derSignature(rawRS: hex("80 01 00 7F")))
        XCTAssertEqual(der, hex("30 08 02 03 00 80 01 02 01 7F"))
        XCTAssertTrue(ECDSA.isDERSignature(der))
        XCTAssertEqual(ECDSA.derSignature(rawRS: hex("00 00 00 00")), hex("30 06 02 01 00 02 01 00"))
        XCTAssertNil(ECDSA.derSignature(rawRS: hex("01 02 03")))
        XCTAssertFalse(ECDSA.isDERSignature(hex("80 01 00 7F")))
        XCTAssertFalse(ECDSA.isDERSignature(hex("30 03 02 01 01")))
    }
}
