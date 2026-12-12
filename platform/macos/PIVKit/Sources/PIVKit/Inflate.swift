// Decompression for certificates that cards store gzip-compressed
// (CertInfo bit 0, SP 800-73-4 part 1). A small DEFLATE decoder (RFC 1951)
// with gzip (RFC 1952) and zlib (RFC 1950) framing. It favours clarity over
// speed: certificates are a few kilobytes.

public enum Decompressor {
    /// Decompress a stored certificate: gzip as PIV specifies, or zlib framing,
    /// which some cards write instead.
    public static func decompressCertificate(_ data: [UInt8], maxOutput: Int) throws -> [UInt8] {
        if data.count >= 2 && data[0] == 0x1F && data[1] == 0x8B {
            return try gunzip(data, maxOutput: maxOutput)
        }
        return try zlibInflate(data, maxOutput: maxOutput)
    }

    /// Decompress one gzip member and check its CRC-32 and length. Bytes after
    /// the member are ignored.
    public static func gunzip(_ input: [UInt8], maxOutput: Int) throws -> [UInt8] {
        guard input.count >= 18, input[0] == 0x1F, input[1] == 0x8B, input[2] == 8 else {
            throw PIVError.compressedDataInvalid
        }
        let flags = input[3]
        guard (flags & 0xE0) == 0 else {
            throw PIVError.compressedDataInvalid
        }
        // Fixed header: ID1 ID2 CM FLG MTIME(4) XFL OS.
        var position = 10
        if (flags & 0x04) != 0 {
            // FEXTRA: a two-byte little-endian length, then that many bytes.
            guard input.count - position >= 2 else {
                throw PIVError.compressedDataInvalid
            }
            let extraLength = Int(input[position]) | (Int(input[position + 1]) << 8)
            position += 2 + extraLength
        }
        if (flags & 0x08) != 0 {
            // FNAME: a zero-terminated file name.
            position = try skipZeroTerminated(input, from: position)
        }
        if (flags & 0x10) != 0 {
            // FCOMMENT: a zero-terminated comment.
            position = try skipZeroTerminated(input, from: position)
        }
        if (flags & 0x02) != 0 {
            // FHCRC: a CRC-16 of the header, not checked.
            position += 2
        }
        guard position < input.count else {
            throw PIVError.compressedDataInvalid
        }
        let (output, end) = try inflate(input, from: position, maxOutput: maxOutput)
        guard input.count - end >= 8 else {
            throw PIVError.compressedDataInvalid
        }
        let crc = littleEndian32(input, at: end)
        let size = littleEndian32(input, at: end + 4)
        guard crc == crc32(output), size == UInt32(truncatingIfNeeded: output.count) else {
            throw PIVError.compressedDataInvalid
        }
        return output
    }

    /// Decompress a zlib stream and check its Adler-32.
    public static func zlibInflate(_ input: [UInt8], maxOutput: Int) throws -> [UInt8] {
        guard input.count >= 6 else {
            throw PIVError.compressedDataInvalid
        }
        let cmf = input[0]
        let flg = input[1]
        // Method 8 (deflate), a window of at most 32 KiB, a valid header
        // check, and no preset dictionary.
        let check = (UInt16(cmf) << 8) | UInt16(flg)
        guard (cmf & 0x0F) == 8, (cmf >> 4) <= 7, check % 31 == 0, (flg & 0x20) == 0 else {
            throw PIVError.compressedDataInvalid
        }
        let (output, end) = try inflate(input, from: 2, maxOutput: maxOutput)
        guard input.count - end >= 4 else {
            throw PIVError.compressedDataInvalid
        }
        let expected = (UInt32(input[end]) << 24) | (UInt32(input[end + 1]) << 16)
            | (UInt32(input[end + 2]) << 8) | UInt32(input[end + 3])
        guard expected == adler32(output) else {
            throw PIVError.compressedDataInvalid
        }
        return output
    }

    /// Decode a raw DEFLATE stream that starts at `start`. Returns the output
    /// and the index of the first byte after the stream.
    public static func inflate(_ input: [UInt8], from start: Int, maxOutput: Int) throws -> (output: [UInt8], end: Int) {
        var reader = BitReader(input: input, position: start)
        var output: [UInt8] = []
        var isLast = false
        repeat {
            let finalBit = try reader.bits(1)
            isLast = finalBit == 1
            let type = try reader.bits(2)
            switch type {
            case 0:
                try copyStored(&reader, into: &output, maxOutput: maxOutput)
            case 1:
                try decodeBlock(&reader, into: &output, maxOutput: maxOutput, literals: fixedLiterals, distances: fixedDistances)
            case 2:
                let tables = try readDynamicTables(&reader)
                try decodeBlock(&reader, into: &output, maxOutput: maxOutput, literals: tables.literals, distances: tables.distances)
            default:
                throw PIVError.compressedDataInvalid
            }
        } while !isLast
        return (output, reader.position)
    }

    /// CRC-32 as gzip uses it (IEEE 802.3, reflected).
    public static func crc32(_ bytes: [UInt8]) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in bytes {
            crc = crcTable[Int((crc ^ UInt32(byte)) & 0xFF)] ^ (crc >> 8)
        }
        return crc ^ 0xFFFF_FFFF
    }

    /// Adler-32 as zlib uses it.
    public static func adler32(_ bytes: [UInt8]) -> UInt32 {
        var a: UInt32 = 1
        var b: UInt32 = 0
        for byte in bytes {
            a = (a + UInt32(byte)) % 65521
            b = (b + a) % 65521
        }
        return (b << 16) | a
    }

    // MARK: - DEFLATE internals

    private static let crcTable: [UInt32] = (0..<256).map { index -> UInt32 in
        var value = UInt32(index)
        for _ in 0..<8 {
            value = (value & 1) != 0 ? 0xEDB8_8320 ^ (value >> 1) : value >> 1
        }
        return value
    }

    /// Base lengths and extra bits for length symbols 257 to 285.
    private static let lengthBase = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
                                     35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258]
    private static let lengthExtra = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
                                      3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0]
    /// Base distances and extra bits for distance symbols 0 to 29.
    private static let distanceBase = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
                                       257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
                                       8193, 12289, 16385, 24577]
    private static let distanceExtra = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
                                        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13]
    /// The order in which code length code lengths are sent.
    private static let codeLengthOrder = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]

    /// The fixed literal and length code (RFC 1951, 3.2.6).
    private static let fixedLiterals: HuffmanTable = {
        var lengths = [Int](repeating: 8, count: 288)
        for symbol in 144..<256 {
            lengths[symbol] = 9
        }
        for symbol in 256..<280 {
            lengths[symbol] = 7
        }
        // These lengths form a complete code, so building cannot fail.
        return try! HuffmanTable.build(lengths).table
    }()

    /// The fixed distance code: 30 symbols of 5 bits.
    private static let fixedDistances: HuffmanTable = {
        try! HuffmanTable.build([Int](repeating: 5, count: 30)).table
    }()

    private static func copyStored(_ reader: inout BitReader, into output: inout [UInt8], maxOutput: Int) throws {
        // A stored block starts on a byte boundary: drop the rest of this byte.
        reader.alignToByte()
        let input = reader.input
        var position = reader.position
        guard input.count - position >= 4 else {
            throw PIVError.compressedDataInvalid
        }
        let length = Int(input[position]) | (Int(input[position + 1]) << 8)
        let complement = Int(input[position + 2]) | (Int(input[position + 3]) << 8)
        guard length == (~complement & 0xFFFF) else {
            throw PIVError.compressedDataInvalid
        }
        position += 4
        guard input.count - position >= length else {
            throw PIVError.compressedDataInvalid
        }
        guard output.count + length <= maxOutput else {
            throw PIVError.decompressedTooLarge
        }
        output += input[position..<(position + length)]
        reader.position = position + length
    }

    private static func decodeBlock(_ reader: inout BitReader, into output: inout [UInt8], maxOutput: Int, literals: HuffmanTable, distances: HuffmanTable) throws {
        while true {
            let symbol = try literals.decode(&reader)
            if symbol < 256 {
                guard output.count < maxOutput else {
                    throw PIVError.decompressedTooLarge
                }
                output.append(UInt8(symbol))
            } else if symbol == 256 {
                return
            } else {
                let lengthIndex = symbol - 257
                guard lengthIndex < lengthBase.count else {
                    throw PIVError.compressedDataInvalid
                }
                let lengthBits = try reader.bits(lengthExtra[lengthIndex])
                let length = lengthBase[lengthIndex] + lengthBits
                let distanceIndex = try distances.decode(&reader)
                guard distanceIndex < distanceBase.count else {
                    throw PIVError.compressedDataInvalid
                }
                let distanceBits = try reader.bits(distanceExtra[distanceIndex])
                let distance = distanceBase[distanceIndex] + distanceBits
                guard distance <= output.count else {
                    throw PIVError.compressedDataInvalid
                }
                guard output.count + length <= maxOutput else {
                    throw PIVError.decompressedTooLarge
                }
                // Byte by byte, because the copy may overlap what it writes.
                var from = output.count - distance
                for _ in 0..<length {
                    let byte = output[from]
                    output.append(byte)
                    from += 1
                }
            }
        }
    }

    private static func readDynamicTables(_ reader: inout BitReader) throws -> (literals: HuffmanTable, distances: HuffmanTable) {
        let literalCount = try reader.bits(5) + 257
        let distanceCount = try reader.bits(5) + 1
        let codeLengthCount = try reader.bits(4) + 4
        guard literalCount <= 286, distanceCount <= 30 else {
            throw PIVError.compressedDataInvalid
        }

        var codeLengthLengths = [Int](repeating: 0, count: 19)
        for index in 0..<codeLengthCount {
            codeLengthLengths[codeLengthOrder[index]] = try reader.bits(3)
        }
        let codeLengthCode = try HuffmanTable.build(codeLengthLengths)
        guard codeLengthCode.unused == 0 else {
            // The code length code must be complete.
            throw PIVError.compressedDataInvalid
        }

        let total = literalCount + distanceCount
        var lengths: [Int] = []
        lengths.reserveCapacity(total)
        while lengths.count < total {
            let symbol = try codeLengthCode.table.decode(&reader)
            if symbol < 16 {
                lengths.append(symbol)
                continue
            }
            var value = 0
            var times = 0
            if symbol == 16 {
                // Repeat the previous length 3 to 6 times.
                guard let previous = lengths.last else {
                    throw PIVError.compressedDataInvalid
                }
                value = previous
                let extra = try reader.bits(2)
                times = 3 + extra
            } else if symbol == 17 {
                // Repeat zero 3 to 10 times.
                let extra = try reader.bits(3)
                times = 3 + extra
            } else {
                // Symbol 18: repeat zero 11 to 138 times.
                let extra = try reader.bits(7)
                times = 11 + extra
            }
            guard lengths.count + times <= total else {
                throw PIVError.compressedDataInvalid
            }
            lengths += [Int](repeating: value, count: times)
        }
        guard lengths[256] != 0 else {
            // No end-of-block code.
            throw PIVError.compressedDataInvalid
        }

        // An incomplete code is allowed only when it has a single code of one
        // bit (RFC 1951 permits one distance code, and encoders also emit one
        // literal code this way).
        let literalLengths = Array(lengths[0..<literalCount])
        let literals = try HuffmanTable.build(literalLengths)
        if literals.unused != 0 && literalCount != literals.table.counts[0] + literals.table.counts[1] {
            throw PIVError.compressedDataInvalid
        }
        let distanceLengths = Array(lengths[literalCount..<total])
        let distances = try HuffmanTable.build(distanceLengths)
        if distances.unused != 0 && distanceCount != distances.table.counts[0] + distances.table.counts[1] {
            throw PIVError.compressedDataInvalid
        }
        return (literals.table, distances.table)
    }

    private static func skipZeroTerminated(_ input: [UInt8], from start: Int) throws -> Int {
        var position = start
        while position < input.count {
            if input[position] == 0 {
                return position + 1
            }
            position += 1
        }
        throw PIVError.compressedDataInvalid
    }

    private static func littleEndian32(_ bytes: [UInt8], at index: Int) -> UInt32 {
        UInt32(bytes[index]) | (UInt32(bytes[index + 1]) << 8) | (UInt32(bytes[index + 2]) << 16) | (UInt32(bytes[index + 3]) << 24)
    }
}

/// Reads DEFLATE's bit stream: least significant bit of each byte first.
struct BitReader {
    let input: [UInt8]
    var position: Int
    private var buffer: UInt32 = 0
    private var count = 0

    init(input: [UInt8], position: Int) {
        self.input = input
        self.position = position
    }

    /// The next `n` bits (0 to 16), first bit in the lowest place. Loads
    /// whole bytes only as needed, so fewer than 8 bits are ever left over.
    mutating func bits(_ n: Int) throws -> Int {
        while count < n {
            guard position < input.count else {
                throw PIVError.compressedDataInvalid
            }
            buffer |= UInt32(input[position]) << UInt32(count)
            position += 1
            count += 8
        }
        let mask: UInt32 = (1 << UInt32(n)) - 1
        let value = Int(buffer & mask)
        buffer >>= UInt32(n)
        count -= n
        return value
    }

    /// Drop the bits left over from the current byte.
    mutating func alignToByte() {
        buffer = 0
        count = 0
    }
}

/// A canonical Huffman code, stored as the number of codes of each length
/// and the symbols in code order. Decoding walks one bit at a time.
struct HuffmanTable {
    /// counts[n]: how many codes are n bits long, for n from 0 to 15.
    var counts: [Int]
    /// The symbols, ordered by code length and then by symbol value.
    var symbols: [Int]

    /// Build a code from one length per symbol (zero means unused). Throws
    /// when the lengths ask for more codes than exist. `unused` is the number
    /// of codes left over: zero for a complete code.
    static func build(_ lengths: [Int]) throws -> (table: HuffmanTable, unused: Int) {
        var counts = [Int](repeating: 0, count: 16)
        for length in lengths {
            guard length >= 0 && length <= 15 else {
                throw PIVError.compressedDataInvalid
            }
            counts[length] += 1
        }
        var symbols = [Int](repeating: 0, count: lengths.count)
        if counts[0] == lengths.count {
            // No codes at all. Decoding with this table always fails.
            return (HuffmanTable(counts: counts, symbols: symbols), 0)
        }
        var left = 1
        for length in 1...15 {
            left <<= 1
            left -= counts[length]
            if left < 0 {
                throw PIVError.compressedDataInvalid
            }
        }
        var offsets = [Int](repeating: 0, count: 16)
        for length in 1..<15 {
            offsets[length + 1] = offsets[length] + counts[length]
        }
        for (symbol, length) in lengths.enumerated() where length != 0 {
            symbols[offsets[length]] = symbol
            offsets[length] += 1
        }
        return (HuffmanTable(counts: counts, symbols: symbols), left)
    }

    /// Decode one symbol.
    func decode(_ reader: inout BitReader) throws -> Int {
        var code = 0
        var first = 0
        var index = 0
        for length in 1...15 {
            let bit = try reader.bits(1)
            code |= bit
            let count = counts[length]
            if code - count < first {
                return symbols[index + (code - first)]
            }
            index += count
            first += count
            first <<= 1
            code <<= 1
        }
        throw PIVError.compressedDataInvalid
    }
}
