import CryptoTokenKit
import Foundation
import PIVKit

/// Carries raw APDUs to the card through CryptoTokenKit. Each call blocks
/// until the card answers. CryptoTokenKit holds the card session while it
/// runs the driver's callbacks, as Apple's PIVToken sample relies on.
final class SmartCardLink: CardTransport {
    private let card: TKSmartCard
    private let timeout: DispatchTimeInterval

    init(card: TKSmartCard, timeout: DispatchTimeInterval = .seconds(60)) {
        self.card = card
        self.timeout = timeout
    }

    func transmit(_ apdu: [UInt8]) throws -> [UInt8] {
        let done = DispatchSemaphore(value: 0)
        let reply = Reply()
        card.transmit(Data(apdu)) { response, error in
            reply.response = response
            reply.error = error
            done.signal()
        }
        guard done.wait(timeout: .now() + timeout) == .success else {
            throw PIVError.transport("the card did not answer in time")
        }
        if let error = reply.error {
            throw PIVError.transport(error.localizedDescription)
        }
        guard let response = reply.response else {
            throw PIVError.transport("the reader returned nothing")
        }
        return [UInt8](response)
    }
}

/// Where the reply callback leaves its result for the waiting thread.
private final class Reply {
    var response: Data?
    var error: Error?
}
