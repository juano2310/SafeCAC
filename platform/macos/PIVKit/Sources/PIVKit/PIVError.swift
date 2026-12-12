/// Everything that can go wrong between the driver and a PIV card.
public enum PIVError: Error, Equatable {
    /// The reader or the card stopped answering.
    case transport(String)
    /// A reply was shorter than a status word, or not shaped as PIV says.
    case malformedResponse
    /// BER-TLV data did not parse.
    case malformedTLV
    /// Command data too long for one APDU of the chosen kind.
    case commandTooLong
    /// An Le value outside what the APDU kind can carry.
    case invalidLe
    /// The card kept sending more than any PIV object can hold.
    case responseTooLarge
    /// A compressed certificate did not decompress.
    case compressedDataInvalid
    /// A compressed certificate grew past the size limit.
    case decompressedTooLarge
    /// 69 82: the key needs the PIN first.
    case securityStatusNotSatisfied
    /// 63 Cx or 63 00: wrong PIN. The tries left, when the card says.
    case wrongPIN(retriesLeft: Int?)
    /// 69 83, or 63 C0: no tries left.
    case pinBlocked
    /// The PIN is not 6 to 8 printable ASCII characters, or the card said
    /// its format is wrong (6A 80 to VERIFY).
    case invalidPINFormat
    /// 6A 82 or 6A 88: no such object or key.
    case notFound
    /// The caller passed input the operation cannot take.
    case invalidInput(String)
    /// Any other status word.
    case status(UInt16)
}
