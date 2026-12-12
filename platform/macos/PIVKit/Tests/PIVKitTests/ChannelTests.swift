@testable import PIVKit
import XCTest

final class ChannelTests: XCTestCase {
    private let extended = LinkLimits(extendedLength: true, maxCommandData: 65535, maxResponseData: 65536)

    func testGathersAReplyWithGetResponse() throws {
        let transport = ScriptedTransport([
            (hex("00 CB 3F FF 03 5C 01 7E 00"), [UInt8](repeating: 0xAA, count: 256) + hex("61 00")),
            (hex("00 C0 00 00 00"), [UInt8](repeating: 0xBB, count: 256) + hex("61 10")),
            (hex("00 C0 00 00 10"), [UInt8](repeating: 0xCC, count: 16) + hex("90 00")),
        ])
        let reply = try APDUChannel(transport: transport).send(ins: 0xCB, p1: 0x3F, p2: 0xFF, data: hex("5C 01 7E"))
        XCTAssertEqual(reply.sw, 0x9000)
        XCTAssertEqual(
            reply.data,
            [UInt8](repeating: 0xAA, count: 256) + [UInt8](repeating: 0xBB, count: 256) + [UInt8](repeating: 0xCC, count: 16)
        )
        XCTAssertTrue(transport.finished)
    }

    func testChainsLongCommandData() throws {
        let data = (0..<300).map { UInt8($0 & 0xFF) }
        let transport = ScriptedTransport([
            (hex("10 DB 3F FF FF") + Array(data[0..<255]), hex("90 00")),
            (hex("00 DB 3F FF 2D") + Array(data[255..<300]), hex("90 00")),
        ])
        let reply = try APDUChannel(transport: transport).send(ins: 0xDB, p1: 0x3F, p2: 0xFF, data: data, expectsResponse: false)
        XCTAssertEqual(reply, ResponseAPDU(data: [], sw: 0x9000))
        XCTAssertTrue(transport.finished)
    }

    func testChainingAndGetResponseTogether() throws {
        // Like an RSA 2048 GENERAL AUTHENTICATE: 266 bytes in, 262 bytes out.
        let data = [UInt8](repeating: 0x42, count: 266)
        let transport = ScriptedTransport([
            (hex("10 87 07 9A FF") + Array(data[0..<255]), hex("90 00")),
            (hex("00 87 07 9A 0B") + Array(data[255..<266]) + hex("00"), [UInt8](repeating: 0x01, count: 256) + hex("61 06")),
            (hex("00 C0 00 00 06"), [UInt8](repeating: 0x02, count: 6) + hex("90 00")),
        ])
        let reply = try APDUChannel(transport: transport).send(ins: 0x87, p1: 0x07, p2: 0x9A, data: data)
        XCTAssertEqual(reply.data.count, 262)
        XCTAssertEqual(reply.sw, 0x9000)
        XCTAssertTrue(transport.finished)
    }

    func testStopsTheChainWhenTheCardRefusesABlock() throws {
        let data = [UInt8](repeating: 0x00, count: 600)
        let transport = ScriptedTransport([
            (hex("10 DB 3F FF FF") + Array(data[0..<255]), hex("68 84")),
        ])
        let reply = try APDUChannel(transport: transport).send(ins: 0xDB, p1: 0x3F, p2: 0xFF, data: data, expectsResponse: false)
        XCTAssertEqual(reply.sw, 0x6884)
        XCTAssertEqual(transport.sent.count, 1)
    }

    func testResendsWithTheLengthA6CReplyGives() throws {
        let transport = ScriptedTransport([
            (hex("00 CB 3F FF 03 5C 01 7E 00"), hex("6C 12")),
            (hex("00 CB 3F FF 03 5C 01 7E 12"), [UInt8](repeating: 0x7E, count: 18) + hex("90 00")),
        ])
        let reply = try APDUChannel(transport: transport).send(ins: 0xCB, p1: 0x3F, p2: 0xFF, data: hex("5C 01 7E"))
        XCTAssertEqual(reply.data, [UInt8](repeating: 0x7E, count: 18))
        XCTAssertEqual(reply.sw, 0x9000)
    }

    func testA6CReplyToAChainIsNotRepeated() throws {
        let data = [UInt8](repeating: 0x00, count: 300)
        let transport = ScriptedTransport([
            (hex("10 87 07 9A FF") + Array(data[0..<255]), hex("90 00")),
            (hex("00 87 07 9A 2D") + Array(data[255..<300]) + hex("00"), hex("6C 10")),
        ])
        let reply = try APDUChannel(transport: transport).send(ins: 0x87, p1: 0x07, p2: 0x9A, data: data)
        XCTAssertEqual(reply.sw, 0x6C10)
        XCTAssertTrue(transport.finished)
    }

    func testExtendedLengthSendsOneAPDU() throws {
        let data = [UInt8](repeating: 0x5A, count: 300)
        let transport = ScriptedTransport([
            (hex("00 DB 3F FF 00 01 2C") + data, hex("90 00")),
            (hex("00 CB 3F FF 00 00 03 5C 01 7E 00 00"), [UInt8](repeating: 0x33, count: 600) + hex("90 00")),
        ])
        let channel = APDUChannel(transport: transport, limits: extended)
        XCTAssertEqual(try channel.send(ins: 0xDB, p1: 0x3F, p2: 0xFF, data: data, expectsResponse: false).sw, 0x9000)
        let reply = try channel.send(ins: 0xCB, p1: 0x3F, p2: 0xFF, data: hex("5C 01 7E"))
        XCTAssertEqual(reply.data.count, 600)
        XCTAssertTrue(transport.finished)
    }

    func testGetResponseIsShortEvenOnAnExtendedLink() throws {
        let transport = ScriptedTransport([
            (hex("00 CB 3F FF 00 00 03 5C 01 7E 00 00"), [UInt8](repeating: 0x01, count: 256) + hex("61 00")),
            (hex("00 C0 00 00 00"), [UInt8](repeating: 0x02, count: 10) + hex("90 00")),
        ])
        let reply = try APDUChannel(transport: transport, limits: extended).send(ins: 0xCB, p1: 0x3F, p2: 0xFF, data: hex("5C 01 7E"))
        XCTAssertEqual(reply.data.count, 266)
    }

    func testCommandsWithoutDataOrLeAreCase1() throws {
        let transport = ScriptedTransport([
            (hex("00 20 00 80"), hex("63 C3")),
        ])
        let reply = try APDUChannel(transport: transport).send(ins: 0x20, p1: 0x00, p2: 0x80, expectsResponse: false)
        XCTAssertEqual(reply.sw, 0x63C3)
    }

    func testARunawayReplyIsCut() {
        let piece = [UInt8](repeating: 0x00, count: 256) + hex("61 00")
        let transport = ScriptedTransport([
            (hex("00 CB 3F FF 03 5C 01 7E 00"), piece),
            (hex("00 C0 00 00 00"), piece),
            (hex("00 C0 00 00 00"), piece),
        ])
        let channel = APDUChannel(transport: transport)
        channel.maxResponseSize = 600
        XCTAssertThrowsError(try channel.send(ins: 0xCB, p1: 0x3F, p2: 0xFF, data: hex("5C 01 7E"))) {
            XCTAssertEqual($0 as? PIVError, .responseTooLarge)
        }
    }

    func testAReplyWithoutAStatusWordIsRejected() {
        let transport = ScriptedTransport([
            (hex("00 CB 3F FF 03 5C 01 7E 00"), hex("90")),
        ])
        XCTAssertThrowsError(try APDUChannel(transport: transport).send(ins: 0xCB, p1: 0x3F, p2: 0xFF, data: hex("5C 01 7E"))) {
            XCTAssertEqual($0 as? PIVError, .malformedResponse)
        }
    }

    func testTraceShowsHeadersAndStatusButNoData() throws {
        let transport = ScriptedTransport([
            (hex("00 20 00 80 08 31 32 33 34 35 36 FF FF"), hex("90 00")),
        ])
        let channel = APDUChannel(transport: transport)
        var lines: [String] = []
        channel.trace = { lines.append($0) }
        _ = try channel.send(ins: 0x20, p1: 0x00, p2: 0x80, data: Array("123456".utf8) + [0xFF, 0xFF], expectsResponse: false)
        XCTAssertEqual(lines, ["00 20 00 80 Lc=8 -> 9000, 0 bytes"])
    }

    func testLinkLimitsChooseExtendedOnlyWhenEverythingAllows() {
        XCTAssertEqual(LinkLimits.choose(cardSupportsExtended: false, protocolIsT1: true, readerMaxInput: 65544, readerMaxOutput: 65544), .short)
        XCTAssertEqual(LinkLimits.choose(cardSupportsExtended: true, protocolIsT1: false, readerMaxInput: 65544, readerMaxOutput: 65544), .short)
        XCTAssertEqual(LinkLimits.choose(cardSupportsExtended: true, protocolIsT1: true, readerMaxInput: 261, readerMaxOutput: 65544), .short)
        XCTAssertEqual(LinkLimits.choose(cardSupportsExtended: true, protocolIsT1: true, readerMaxInput: 65544, readerMaxOutput: 258), .short)
        XCTAssertEqual(
            LinkLimits.choose(cardSupportsExtended: true, protocolIsT1: true, readerMaxInput: 65544, readerMaxOutput: 65544),
            LinkLimits(extendedLength: true, maxCommandData: 65535, maxResponseData: 65536)
        )
        XCTAssertEqual(
            LinkLimits.choose(cardSupportsExtended: true, protocolIsT1: true, readerMaxInput: 4105, readerMaxOutput: 4098),
            LinkLimits(extendedLength: true, maxCommandData: 4096, maxResponseData: 4096)
        )
    }
}
