// Byte helpers for the PIV code. PIVKit imports nothing beyond the Swift
// standard library, so it builds and tests anywhere Swift runs.

/// Uppercase hexadecimal text, such as "A0000003" or, with a separator,
/// "A0 00 00 03".
public func hexString(_ bytes: [UInt8], separator: String = "") -> String {
    let digits = Array("0123456789ABCDEF")
    var text = ""
    for (index, byte) in bytes.enumerated() {
        if index > 0 {
            text += separator
        }
        text.append(digits[Int(byte >> 4)])
        text.append(digits[Int(byte & 0x0F)])
    }
    return text
}

/// A status word as four hexadecimal digits, such as "6982".
public func statusText(_ sw: UInt16) -> String {
    hexString([UInt8(sw >> 8), UInt8(sw & 0xFF)])
}

/// The bytes of a tag number without leading zero bytes: 0x5FC105 gives
/// 5F C1 05 and 0x7E gives 7E.
func tagBytes(_ tag: UInt32) -> [UInt8] {
    var bytes: [UInt8] = []
    for shift in stride(from: 24, through: 0, by: -8) {
        let byte = UInt8((tag >> UInt32(shift)) & 0xFF)
        if byte != 0 || !bytes.isEmpty || shift == 0 {
            bytes.append(byte)
        }
    }
    return bytes
}
