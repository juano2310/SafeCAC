@testable import PIVKit
import XCTest

final class TLVTests: XCTestCase {
    func testEncodesEveryLengthForm() {
        XCTAssertEqual(TLV.encode(tag: 0x30, value: []), hex("30 00"))
        XCTAssertEqual(Array(TLV.encode(tag: 0x30, value: [UInt8](repeating: 0, count: 127)).prefix(2)), hex("30 7F"))
        XCTAssertEqual(Array(TLV.encode(tag: 0x30, value: [UInt8](repeating: 0, count: 128)).prefix(3)), hex("30 81 80"))
        XCTAssertEqual(Array(TLV.encode(tag: 0x30, value: [UInt8](repeating: 0, count: 255)).prefix(3)), hex("30 81 FF"))
        XCTAssertEqual(Array(TLV.encode(tag: 0x30, value: [UInt8](repeating: 0, count: 256)).prefix(4)), hex("30 82 01 00"))
        XCTAssertEqual(Array(TLV.encode(tag: 0x30, value: [UInt8](repeating: 0, count: 65536)).prefix(5)), hex("30 83 01 00 00"))
    }

    func testEncodesTagsWithoutLeadingZeros() {
        XCTAssertEqual(TLV.encode(tag: 0x7C, value: [0x01]), hex("7C 01 01"))
        XCTAssertEqual(TLV.encode(tag: 0x7F49, value: [0x01]), hex("7F 49 01 01"))
        XCTAssertEqual(TLV.encode(tag: 0x5FC105, value: [0x01]), hex("5F C1 05 01 01"))
    }

    func testRoundTripsAllLengthsAndTags() throws {
        for length in [0, 1, 127, 128, 255, 256, 4627, 65535, 70000] {
            for tag: UInt32 in [0x53, 0x7F49, 0x5FC105] {
                let value = [UInt8](repeating: 0xA5, count: length)
                let encoded = TLV.encode(tag: tag, value: value)
                let element = try TLV.readOne(encoded)
                XCTAssertEqual(element.tag, tag)
                XCTAssertEqual(element.value.count, length)
            }
        }
    }

    func testReadsASequenceAndMovesTheOffset() throws {
        let bytes = hex("82 00 81 03 61 62 63")
        var offset = 0
        let first = try TLV.read(bytes, at: &offset)
        XCTAssertEqual(first, TLV(tag: 0x82, value: []))
        XCTAssertEqual(offset, 2)
        let second = try TLV.read(bytes, at: &offset)
        XCTAssertEqual(second, TLV(tag: 0x81, value: hex("61 62 63")))
        XCTAssertEqual(offset, bytes.count)
        XCTAssertEqual(try TLV.readAll(bytes).map { $0.tag }, [0x82, 0x81])
        XCTAssertEqual(TLV.find(0x81, in: bytes), hex("61 62 63"))
        XCTAssertNil(TLV.find(0x85, in: bytes))
    }

    func testRejectsMalformedElements() {
        let malformed = [
            hex("30 80 00 00"),        // indefinite length
            hex("30 84 00 00 00 01 00"), // four length bytes
            hex("30 05 01 02"),        // value cut short
            hex("30 82 01"),           // length cut short
            hex("5F"),                 // tag cut short
            hex("5F C1 85 01 01 00"),  // a four-byte tag
            [],
        ]
        for bytes in malformed {
            var offset = 0
            do {
                _ = try TLV.read(bytes, at: &offset)
                XCTFail("accepted \(hexString(bytes))")
            } catch {
                XCTAssertEqual(error as? PIVError, .malformedTLV, hexString(bytes))
            }
            XCTAssertEqual(offset, 0)
        }
        XCTAssertThrowsError(try TLV.readOne(hex("01 00 02")))
    }

    func testScanStopsAtPadding() {
        let content = hex("70 02 30 00 71 01 00 FE 00") + hex("00 FF FF FF")
        XCTAssertEqual(TLV.scan(content).map { $0.tag }, [0x70, 0x71, 0xFE])
        XCTAssertThrowsError(try TLV.readAll(content))
    }
}
