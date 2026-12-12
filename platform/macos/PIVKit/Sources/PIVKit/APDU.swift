// ISO 7816-4 command and response APDUs, short and extended length.

/// Status words the PIV code acts on.
public enum StatusWord {
    public static let success: UInt16 = 0x9000
    public static let securityStatusNotSatisfied: UInt16 = 0x6982
    public static let authenticationBlocked: UInt16 = 0x6983
    public static let wrongData: UInt16 = 0x6A80
    public static let fileNotFound: UInt16 = 0x6A82
    public static let referenceNotFound: UInt16 = 0x6A88
}

/// A command APDU before encoding.
public struct CommandAPDU: Equatable {
    public var cla: UInt8
    public var ins: UInt8
    public var p1: UInt8
    public var p2: UInt8
    public var data: [UInt8]
    /// The most response bytes expected, or nil for no Le field. A short
    /// APDU carries 1 to 256 (256 is sent as 00), an extended one 1 to 65536
    /// (65536 is sent as 00 00).
    public var le: Int?

    public init(cla: UInt8 = 0x00, ins: UInt8, p1: UInt8, p2: UInt8, data: [UInt8] = [], le: Int? = nil) {
        self.cla = cla
        self.ins = ins
        self.p1 = p1
        self.p2 = p2
        self.data = data
        self.le = le
    }

    /// The short encoding: cases 1, 2S, 3S and 4S.
    public func encodedShort() throws -> [UInt8] {
        guard data.count <= 255 else {
            throw PIVError.commandTooLong
        }
        var out: [UInt8] = [cla, ins, p1, p2]
        if !data.isEmpty {
            out.append(UInt8(data.count))
            out += data
        }
        if let le = le {
            guard le >= 1 && le <= 256 else {
                throw PIVError.invalidLe
            }
            out.append(UInt8(le & 0xFF))
        }
        return out
    }

    /// The extended encoding: cases 2E, 3E and 4E. A command with neither
    /// data nor Le has only one form, case 1.
    public func encodedExtended() throws -> [UInt8] {
        guard data.count <= 65535 else {
            throw PIVError.commandTooLong
        }
        var out: [UInt8] = [cla, ins, p1, p2]
        if data.isEmpty && le == nil {
            return out
        }
        out.append(0x00)
        if !data.isEmpty {
            out.append(UInt8(data.count >> 8))
            out.append(UInt8(data.count & 0xFF))
            out += data
        }
        if let le = le {
            guard le >= 1 && le <= 65536 else {
                throw PIVError.invalidLe
            }
            out.append(UInt8((le >> 8) & 0xFF))
            out.append(UInt8(le & 0xFF))
        }
        return out
    }

    /// One line for logs: the header, the data length and Le. Never the data
    /// itself, which may hold a PIN.
    public var summary: String {
        var text = hexString([cla, ins, p1, p2], separator: " ")
        if !data.isEmpty {
            text += " Lc=\(data.count)"
        }
        if let le = le {
            text += " Le=\(le)"
        }
        return text
    }
}

/// A response APDU: data, then the status word SW1 SW2.
public struct ResponseAPDU: Equatable {
    public var data: [UInt8]
    public var sw: UInt16

    public init(data: [UInt8], sw: UInt16) {
        self.data = data
        self.sw = sw
    }

    /// Split a raw reply into data and status word.
    public init(raw: [UInt8]) throws {
        guard raw.count >= 2 else {
            throw PIVError.malformedResponse
        }
        data = Array(raw[0..<(raw.count - 2)])
        sw = (UInt16(raw[raw.count - 2]) << 8) | UInt16(raw[raw.count - 1])
    }

    public var sw1: UInt8 { UInt8(sw >> 8) }
    public var sw2: UInt8 { UInt8(sw & 0xFF) }
}
