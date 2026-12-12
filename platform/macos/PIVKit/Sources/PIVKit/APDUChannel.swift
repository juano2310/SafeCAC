// Sending one logical command to a card: command chaining on the way in,
// 61 xx GET RESPONSE and 6C xx retries on the way out.

/// Carries raw APDUs to a card and back. The token extension implements it
/// over CryptoTokenKit's TKSmartCard; the tests use fakes.
public protocol CardTransport: AnyObject {
    /// Send one command APDU and return the card's reply: data, then SW1 SW2.
    func transmit(_ apdu: [UInt8]) throws -> [UInt8]
}

/// How commands are framed for one card in one reader.
public struct LinkLimits: Equatable {
    /// Use extended length APDUs.
    public var extendedLength: Bool
    /// The most command data sent in one APDU: 255 for short APDUs.
    public var maxCommandData: Int
    /// The Le asked for: 256 for short APDUs.
    public var maxResponseData: Int

    public init(extendedLength: Bool, maxCommandData: Int, maxResponseData: Int) {
        self.extendedLength = extendedLength
        self.maxCommandData = maxCommandData
        self.maxResponseData = maxResponseData
    }

    /// Short APDUs: command chaining for long data, GET RESPONSE for long
    /// replies. Every PIV card and every reader handles these.
    public static let short = LinkLimits(extendedLength: false, maxCommandData: 255, maxResponseData: 256)

    /// Extended length only when the card says it supports it, the link runs
    /// T=1 and the reader can carry more than a short APDU each way.
    /// Otherwise short APDUs.
    public static func choose(cardSupportsExtended: Bool, protocolIsT1: Bool, readerMaxInput: Int, readerMaxOutput: Int) -> LinkLimits {
        // An extended command adds 4 header bytes, 3 Lc bytes and 2 Le bytes
        // to its data. A reply adds the 2 status bytes.
        guard cardSupportsExtended, protocolIsT1, readerMaxInput >= 4 + 3 + 256 + 2, readerMaxOutput >= 257 + 2 else {
            return .short
        }
        return LinkLimits(
            extendedLength: true,
            maxCommandData: min(65535, readerMaxInput - 9),
            maxResponseData: min(65536, readerMaxOutput - 2)
        )
    }
}

/// Sends commands over a transport, chaining and collecting as needed.
public final class APDUChannel {
    public let transport: CardTransport
    public var limits: LinkLimits
    /// Called with one line per APDU exchanged: the header, the lengths and
    /// the status word. Never any data.
    public var trace: ((String) -> Void)?
    /// The largest reply accepted, so a faulty card cannot loop forever. The
    /// largest PIV object SafeCAC stores is 12 KiB.
    public var maxResponseSize = 70_000

    public init(transport: CardTransport, limits: LinkLimits = .short) {
        self.transport = transport
        self.limits = limits
    }

    /// Send one command and return the whole reply.
    ///
    /// Data longer than one APDU goes out with command chaining: every block
    /// but the last has CLA bit 0x10 set and no Le. The reply is gathered
    /// with GET RESPONSE while the card answers 61 xx.
    ///
    /// - Parameter expectsResponse: false for commands that return no data,
    ///   such as VERIFY, which then carry no Le field.
    public func send(cla: UInt8 = 0x00, ins: UInt8, p1: UInt8, p2: UInt8, data: [UInt8] = [], expectsResponse: Bool = true) throws -> ResponseAPDU {
        let blockSize = limits.extendedLength ? limits.maxCommandData : 255
        let le: Int? = expectsResponse ? (limits.extendedLength ? limits.maxResponseData : 256) : nil
        var offset = 0
        var chained = false
        while true {
            let end = min(offset + blockSize, data.count)
            let last = end == data.count
            let block = CommandAPDU(
                cla: last ? cla : cla | 0x10,
                ins: ins,
                p1: p1,
                p2: p2,
                data: Array(data[offset..<end]),
                le: last ? le : nil
            )
            let reply = try exchange(block, extended: limits.extendedLength)
            if last {
                return try collect(reply, after: block, chained: chained)
            }
            guard reply.sw == StatusWord.success else {
                // The card refused part of the chain. Stop and report it.
                return reply
            }
            chained = true
            offset = end
        }
    }

    /// Follow 61 xx with GET RESPONSE and 6C xx with a resend, and join the
    /// pieces.
    private func collect(_ first: ResponseAPDU, after command: CommandAPDU, chained: Bool) throws -> ResponseAPDU {
        var reply = first
        var body: [UInt8] = []
        var lastSent = command
        var lastWasCommand = true
        var resends = 0
        while true {
            switch reply.sw1 {
            case 0x61:
                // SW2 more bytes are waiting (00 means 256 or more).
                body += reply.data
                guard body.count <= maxResponseSize else {
                    throw PIVError.responseTooLarge
                }
                let next = CommandAPDU(cla: command.cla & 0xEF, ins: 0xC0, p1: 0x00, p2: 0x00, le: reply.sw2 == 0 ? 256 : Int(reply.sw2))
                reply = try exchange(next, extended: false)
                lastSent = next
                lastWasCommand = false
                resends = 0
            case 0x6C:
                // Wrong Le: SW2 is the exact length. Send the same APDU again
                // with it, unless that APDU ended a chain, which cannot be
                // repeated on its own.
                guard resends < 2, !(lastWasCommand && chained) else {
                    return ResponseAPDU(data: body, sw: reply.sw)
                }
                resends += 1
                lastSent.le = reply.sw2 == 0 ? 256 : Int(reply.sw2)
                reply = try exchange(lastSent, extended: lastWasCommand && limits.extendedLength)
            default:
                body += reply.data
                guard body.count <= maxResponseSize else {
                    throw PIVError.responseTooLarge
                }
                return ResponseAPDU(data: body, sw: reply.sw)
            }
        }
    }

    private func exchange(_ command: CommandAPDU, extended: Bool) throws -> ResponseAPDU {
        let raw: [UInt8]
        if extended {
            raw = try command.encodedExtended()
        } else {
            raw = try command.encodedShort()
        }
        let reply = try ResponseAPDU(raw: transport.transmit(raw))
        trace?("\(command.summary)\(extended ? " (extended)" : "") -> \(statusText(reply.sw)), \(reply.data.count) bytes")
        return reply
    }
}
