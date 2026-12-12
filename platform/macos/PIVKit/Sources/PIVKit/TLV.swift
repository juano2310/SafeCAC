// BER-TLV as PIV uses it: tags of one to three bytes and definite lengths
// of up to three length bytes.

/// One BER-TLV element.
public struct TLV: Equatable {
    public var tag: UInt32
    public var value: [UInt8]

    public init(tag: UInt32, value: [UInt8]) {
        self.tag = tag
        self.value = value
    }

    /// This element's encoding.
    public var encoded: [UInt8] {
        TLV.encode(tag: tag, value: value)
    }

    /// Encode one element. Tags are written big-endian without leading zero
    /// bytes, so 0x7C is one byte and 0x5FC105 three.
    public static func encode(tag: UInt32, value: [UInt8]) -> [UInt8] {
        var out = tagBytes(tag)
        let length = value.count
        if length < 0x80 {
            out.append(UInt8(length))
        } else if length <= 0xFF {
            out += [0x81, UInt8(length)]
        } else if length <= 0xFFFF {
            out += [0x82, UInt8(length >> 8), UInt8(length & 0xFF)]
        } else {
            out += [0x83, UInt8((length >> 16) & 0xFF), UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)]
        }
        out += value
        return out
    }

    /// Read one element at `offset`. On success `offset` moves past it; on
    /// failure it stays where it was.
    public static func read(_ bytes: [UInt8], at offset: inout Int) throws -> TLV {
        var index = offset
        guard index < bytes.count else {
            throw PIVError.malformedTLV
        }
        let first = bytes[index]
        index += 1
        var tag = UInt32(first)
        if (first & 0x1F) == 0x1F {
            // More tag bytes follow while bit 8 is set: at most two here.
            var extra = 0
            while true {
                guard index < bytes.count, extra < 2 else {
                    throw PIVError.malformedTLV
                }
                let byte = bytes[index]
                index += 1
                extra += 1
                tag = (tag << 8) | UInt32(byte)
                if (byte & 0x80) == 0 {
                    break
                }
            }
        }
        guard index < bytes.count else {
            throw PIVError.malformedTLV
        }
        let lengthByte = bytes[index]
        index += 1
        var length = 0
        if lengthByte < 0x80 {
            length = Int(lengthByte)
        } else {
            // 81, 82 or 83 and that many length bytes. 80 (indefinite) is
            // not allowed.
            let count = Int(lengthByte & 0x7F)
            guard count >= 1, count <= 3, bytes.count - index >= count else {
                throw PIVError.malformedTLV
            }
            for _ in 0..<count {
                length = (length << 8) | Int(bytes[index])
                index += 1
            }
        }
        guard bytes.count - index >= length else {
            throw PIVError.malformedTLV
        }
        let value = Array(bytes[index..<(index + length)])
        offset = index + length
        return TLV(tag: tag, value: value)
    }

    /// Read exactly one element that fills all of `bytes`.
    public static func readOne(_ bytes: [UInt8]) throws -> TLV {
        var offset = 0
        let element = try read(bytes, at: &offset)
        guard offset == bytes.count else {
            throw PIVError.malformedTLV
        }
        return element
    }

    /// Every element in `bytes`, which must hold nothing else.
    public static func readAll(_ bytes: [UInt8]) throws -> [TLV] {
        var elements: [TLV] = []
        var offset = 0
        while offset < bytes.count {
            elements.append(try read(bytes, at: &offset))
        }
        return elements
    }

    /// The elements in `bytes`, in order, stopping quietly at the first one
    /// that does not parse. Cards from some makers leave zero or FF padding
    /// after the last element of a data object.
    public static func scan(_ bytes: [UInt8]) -> [TLV] {
        var elements: [TLV] = []
        var offset = 0
        while offset < bytes.count {
            guard let element = try? read(bytes, at: &offset) else {
                break
            }
            elements.append(element)
        }
        return elements
    }

    /// The value of the first element with `tag` in `bytes`, scanned as by
    /// `scan(_:)`.
    public static func find(_ tag: UInt32, in bytes: [UInt8]) -> [UInt8]? {
        scan(bytes).first(where: { $0.tag == tag })?.value
    }
}
