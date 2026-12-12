import os

/// The token's log. Read it with
/// log stream --level debug --predicate 'subsystem == "com.safecac.TokenApp.PIVToken"'
/// Nothing logged here holds a PIN or command data.
enum Log {
    static let subsystem = "com.safecac.TokenApp.PIVToken"
    static let token = Logger(subsystem: Log.subsystem, category: "token")
    static let session = Logger(subsystem: Log.subsystem, category: "session")
    static let apdu = Logger(subsystem: Log.subsystem, category: "apdu")

    /// One APDU: header, lengths and status word (APDUChannel.trace).
    static func trace(_ line: String) {
        Log.apdu.debug("\(line, privacy: .public)")
    }
}
