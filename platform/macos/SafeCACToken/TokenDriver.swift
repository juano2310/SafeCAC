import CryptoTokenKit

/// The extension's entry point, named by com.apple.ctk.driver-class in
/// Info.plist. CryptoTokenKit calls it for each card that answers SELECT with
/// the PIV AID listed under com.apple.ctk.aid.
final class TokenDriver: TKSmartCardTokenDriver, TKSmartCardTokenDriverDelegate {
    func tokenDriver(_ driver: TKSmartCardTokenDriver, createTokenFor smartCard: TKSmartCard, aid AID: Data?) throws -> TKSmartCardToken {
        Log.token.info("PIV card in \(smartCard.slot.name, privacy: .public)")
        return try Token(smartCard: smartCard, aid: AID, tokenDriver: self)
    }
}
