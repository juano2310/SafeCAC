@testable import PIVKit
import XCTest

final class APDUTests: XCTestCase {
    func testShortEncodingCoversTheFourCases() throws {
        XCTAssertEqual(try CommandAPDU(ins: 0x20, p1: 0x00, p2: 0x80).encodedShort(), hex("00 20 00 80"))
        XCTAssertEqual(try CommandAPDU(ins: 0xC0, p1: 0x00, p2: 0x00, le: 256).encodedShort(), hex("00 C0 00 00 00"))
        XCTAssertEqual(try CommandAPDU(ins: 0xC0, p1: 0x00, p2: 0x00, le: 16).encodedShort(), hex("00 C0 00 00 10"))
        XCTAssertEqual(try CommandAPDU(ins: 0x20, p1: 0x00, p2: 0x80, data: hex("31 32")).encodedShort(), hex("00 20 00 80 02 31 32"))
        XCTAssertEqual(
            try CommandAPDU(ins: 0xCB, p1: 0x3F, p2: 0xFF, data: hex("5C 01 7E"), le: 256).encodedShort(),
            hex("00 CB 3F FF 03 5C 01 7E 00")
        )
    }

    func testShortEncodingRejectsWhatItCannotCarry() {
        XCTAssertThrowsError(try CommandAPDU(ins: 0xDB, p1: 0x3F, p2: 0xFF, data: [UInt8](repeating: 0, count: 256)).encodedShort()) {
            XCTAssertEqual($0 as? PIVError, .commandTooLong)
        }
        XCTAssertThrowsError(try CommandAPDU(ins: 0xC0, p1: 0x00, p2: 0x00, le: 257).encodedShort()) {
            XCTAssertEqual($0 as? PIVError, .invalidLe)
        }
        XCTAssertThrowsError(try CommandAPDU(ins: 0xC0, p1: 0x00, p2: 0x00, le: 0).encodedShort()) {
            XCTAssertEqual($0 as? PIVError, .invalidLe)
        }
        XCTAssertNoThrow(try CommandAPDU(ins: 0xDB, p1: 0x3F, p2: 0xFF, data: [UInt8](repeating: 0, count: 255)).encodedShort())
    }

    func testExtendedEncodingCoversCases2Eto4E() throws {
        XCTAssertEqual(try CommandAPDU(ins: 0x20, p1: 0x00, p2: 0x80).encodedExtended(), hex("00 20 00 80"))
        XCTAssertEqual(try CommandAPDU(ins: 0xCB, p1: 0x3F, p2: 0xFF, le: 65536).encodedExtended(), hex("00 CB 3F FF 00 00 00"))
        XCTAssertEqual(try CommandAPDU(ins: 0xCB, p1: 0x3F, p2: 0xFF, le: 256).encodedExtended(), hex("00 CB 3F FF 00 01 00"))
        let data = [UInt8](repeating: 0xEE, count: 300)
        XCTAssertEqual(try CommandAPDU(ins: 0xDB, p1: 0x3F, p2: 0xFF, data: data).encodedExtended(), hex("00 DB 3F FF 00 01 2C") + data)
        XCTAssertEqual(
            try CommandAPDU(ins: 0x87, p1: 0xD5, p2: 0xBA, data: data, le: 0x1234).encodedExtended(),
            hex("00 87 D5 BA 00 01 2C") + data + hex("12 34")
        )
        XCTAssertThrowsError(try CommandAPDU(ins: 0xDB, p1: 0x3F, p2: 0xFF, data: [UInt8](repeating: 0, count: 65536)).encodedExtended())
        XCTAssertThrowsError(try CommandAPDU(ins: 0xCB, p1: 0x3F, p2: 0xFF, le: 65537).encodedExtended())
    }

    func testResponseSplitsDataAndStatus() throws {
        let reply = try ResponseAPDU(raw: hex("01 02 03 61 10"))
        XCTAssertEqual(reply.data, hex("01 02 03"))
        XCTAssertEqual(reply.sw, 0x6110)
        XCTAssertEqual(reply.sw1, 0x61)
        XCTAssertEqual(reply.sw2, 0x10)
        XCTAssertEqual(try ResponseAPDU(raw: hex("90 00")), ResponseAPDU(data: [], sw: 0x9000))
        XCTAssertThrowsError(try ResponseAPDU(raw: hex("90"))) {
            XCTAssertEqual($0 as? PIVError, .malformedResponse)
        }
    }

    func testSummaryNeverShowsTheData() {
        let verify = CommandAPDU(ins: 0x20, p1: 0x00, p2: 0x80, data: Array("123456".utf8) + [0xFF, 0xFF])
        XCTAssertEqual(verify.summary, "00 20 00 80 Lc=8")
        XCTAssertEqual(CommandAPDU(ins: 0xC0, p1: 0x00, p2: 0x00, le: 256).summary, "00 C0 00 00 Le=256")
    }
}
