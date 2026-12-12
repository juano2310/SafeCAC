@testable import PIVKit

/// A small PIV card that behaves like SafeCAC's card application
/// (crates/pqpiv-core/src/app.rs): short and extended APDUs, command chaining
/// in, the reply whole for an extended command that fits its Le and in
/// 256-byte pieces with 61 xx otherwise, a PIN with three tries that SELECT
/// clears, and digital signature keys that use up the PIN.
final class MockPIVCard: CardTransport {
    struct Command {
        var cla: UInt8
        var ins: UInt8
        var p1: UInt8
        var p2: UInt8
        var data: [UInt8]
        var le: Int?
        var extended: Bool
    }

    /// Data objects by tag, without their 53 wrapper.
    var objects: [UInt32: [UInt8]] = [:]
    var label = "PQ-PIV"
    var algorithms: [UInt8] = [0x0C, 0x07, 0x05, 0x11, 0x14, 0xD5, 0xE5]
    var acceptsExtended = true
    /// What GENERAL AUTHENTICATE answers inside 7C { 82 ... }.
    var authenticateResult: [UInt8] = [0x01]

    private(set) var received: [[UInt8]] = []
    private(set) var authenticateCalls: [(algorithm: UInt8, key: UInt8, data: [UInt8])] = []
    private(set) var pinVerified = false
    private(set) var retries = 3

    private let pin: [UInt8] = Array("123456".utf8) + [0xFF, 0xFF]
    private var selected = false
    private var chain: (UInt8, UInt8, UInt8)?
    private var chainData: [UInt8] = []
    private var pending: [UInt8] = []

    func transmit(_ apdu: [UInt8]) throws -> [UInt8] {
        received.append(apdu)
        guard let command = MockPIVCard.parse(apdu) else {
            return [0x67, 0x00]
        }
        if command.extended && !acceptsExtended {
            return [0x67, 0x00]
        }
        if (command.cla & 0xEF) != 0 {
            return [0x6E, 0x00]
        }
        if command.ins == 0xC0 {
            return nextChunk(command.le ?? 256)
        }
        pending = []

        // Command chaining: gather data until the block without bit 0x10.
        let header = (command.ins, command.p1, command.p2)
        if let current = chain, current != header {
            chain = nil
            chainData = []
            return [0x69, 0x85]
        }
        var data = command.data
        if (command.cla & 0x10) != 0 || chain != nil {
            chainData += command.data
            if (command.cla & 0x10) != 0 {
                chain = header
                return [0x90, 0x00]
            }
            data = chainData
            chainData = []
            chain = nil
        }

        let (body, status) = dispatch(command, data)
        guard status == 0x9000 else {
            return [UInt8(status >> 8), UInt8(status & 0xFF)]
        }
        if command.extended && body.count <= (command.le ?? 65536) {
            return body + [0x90, 0x00]
        }
        pending = body
        return nextChunk(256)
    }

    private func nextChunk(_ le: Int) -> [UInt8] {
        let take = min(max(le, 1), 256, pending.count)
        let chunk = Array(pending.prefix(take))
        pending.removeFirst(take)
        if pending.isEmpty {
            return chunk + [0x90, 0x00]
        }
        let remaining: UInt8 = pending.count >= 256 ? 0x00 : UInt8(pending.count)
        return chunk + [0x61, remaining]
    }

    private func dispatch(_ command: Command, _ data: [UInt8]) -> ([UInt8], UInt16) {
        if command.ins == 0xA4 {
            guard command.p1 == 0x04 else {
                return ([], 0x6A86)
            }
            let fullAID = PIV.applicationID + [0x01, 0x00]
            selected = data.count >= 9 && fullAID.starts(with: data)
            pinVerified = false
            if selected {
                return (applicationTemplate(), 0x9000)
            }
            return ([], 0x6A82)
        }
        guard selected else {
            return ([], 0x6985)
        }
        switch command.ins {
        case 0x20:
            return verify(command, data)
        case 0xCB:
            return getData(command, data)
        case 0x87:
            return authenticate(command, data)
        default:
            return ([], 0x6D00)
        }
    }

    private func applicationTemplate() -> [UInt8] {
        var list: [UInt8] = []
        for algorithm in algorithms {
            list += TLV.encode(tag: 0x80, value: [algorithm])
        }
        list += TLV.encode(tag: 0x06, value: [0x00])
        var template = TLV.encode(tag: 0x4F, value: [0x00, 0x00, 0x10, 0x00, 0x01, 0x00])
        template += TLV.encode(tag: 0x79, value: TLV.encode(tag: 0x4F, value: [0xA0, 0x00, 0x00, 0x03, 0x08]))
        template += TLV.encode(tag: 0x50, value: Array(label.utf8))
        template += TLV.encode(tag: 0xAC, value: list)
        return TLV.encode(tag: 0x61, value: template)
    }

    private func pinStatus() -> UInt16 {
        retries == 0 ? 0x6983 : 0x63C0 | UInt16(retries)
    }

    private func verify(_ command: Command, _ data: [UInt8]) -> ([UInt8], UInt16) {
        guard command.p2 == 0x80 else {
            return ([], 0x6A88)
        }
        if command.p1 == 0xFF && data.isEmpty {
            pinVerified = false
            return ([], 0x9000)
        }
        guard command.p1 == 0x00 else {
            return ([], 0x6A86)
        }
        if data.isEmpty {
            return ([], pinVerified ? 0x9000 : pinStatus())
        }
        guard data.count == 8 else {
            return ([], 0x6A80)
        }
        // Malformed PINs cost no try (SP 800-73-4 part 2, 3.2.1).
        let digits = data.prefix(while: { $0 >= 0x30 && $0 <= 0x39 }).count
        guard digits >= 6, data[digits...].allSatisfy({ $0 == 0xFF }) else {
            return ([], 0x6A80)
        }
        guard retries > 0 else {
            return ([], 0x6983)
        }
        retries -= 1
        guard data == pin else {
            pinVerified = false
            return ([], pinStatus())
        }
        retries = 3
        pinVerified = true
        return ([], 0x9000)
    }

    private func getData(_ command: Command, _ data: [UInt8]) -> ([UInt8], UInt16) {
        guard command.p1 == 0x3F, command.p2 == 0xFF else {
            return ([], 0x6A86)
        }
        guard let list = try? TLV.readOne(data), list.tag == 0x5C, !list.value.isEmpty, list.value.count <= 3 else {
            return ([], 0x6A80)
        }
        let tag = list.value.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard let value = objects[tag] else {
            return ([], 0x6A82)
        }
        return (TLV.encode(tag: 0x53, value: value), 0x9000)
    }

    private func authenticate(_ command: Command, _ data: [UInt8]) -> ([UInt8], UInt16) {
        authenticateCalls.append((algorithm: command.p1, key: command.p2, data: data))
        guard let template = try? TLV.readOne(data), template.tag == 0x7C,
              let placeholder = TLV.find(0x82, in: template.value), placeholder.isEmpty else {
            return ([], 0x6A80)
        }
        let cardAuthentication = command.p2 == 0x9E || command.p2 == 0xBE
        guard cardAuthentication || pinVerified else {
            return ([], 0x6982)
        }
        if command.p2 == 0x9C || command.p2 == 0xBC {
            pinVerified = false
        }
        return (TLV.encode(tag: 0x7C, value: TLV.encode(tag: 0x82, value: authenticateResult)), 0x9000)
    }

    /// Parse a command APDU the way crates/pqpiv-core/src/apdu.rs does.
    static func parse(_ raw: [UInt8]) -> Command? {
        guard raw.count >= 4 else {
            return nil
        }
        let body = Array(raw[4..<raw.count])
        func command(_ data: [UInt8], _ le: Int?, _ extended: Bool) -> Command {
            Command(cla: raw[0], ins: raw[1], p1: raw[2], p2: raw[3], data: data, le: le, extended: extended)
        }
        if body.isEmpty {
            return command([], nil, false)
        }
        if body.count == 1 {
            return command([], body[0] == 0 ? 256 : Int(body[0]), false)
        }
        if body[0] != 0 {
            let lc = Int(body[0])
            let rest = Array(body[1..<body.count])
            if rest.count == lc {
                return command(rest, nil, false)
            }
            if rest.count == lc + 1 {
                return command(Array(rest[0..<lc]), rest[lc] == 0 ? 256 : Int(rest[lc]), false)
            }
            return nil
        }
        if body.count == 3 {
            let le = (Int(body[1]) << 8) | Int(body[2])
            return command([], le == 0 ? 65536 : le, true)
        }
        guard body.count > 3 else {
            return nil
        }
        let lc = (Int(body[1]) << 8) | Int(body[2])
        guard lc > 0 else {
            return nil
        }
        let rest = Array(body[3..<body.count])
        if rest.count == lc {
            return command(rest, nil, true)
        }
        if rest.count == lc + 2 {
            let le = (Int(rest[lc]) << 8) | Int(rest[lc + 1])
            return command(Array(rest[0..<lc]), le == 0 ? 65536 : le, true)
        }
        return nil
    }
}
