import SwiftUI

/// The host app exists to carry the token extension. Launching it once
/// registers the extension with macOS; after that the driver works without
/// the app running.
@main
struct SafeCACApp: App {
    var body: some Scene {
        WindowGroup("SafeCAC Token") {
            StatusView()
        }
    }
}

private struct Hint: Identifiable {
    let title: String
    let command: String

    var id: String {
        command
    }
}

struct StatusView: View {
    private let hints = [
        Hint(title: "Check that macOS has the driver", command: "pluginkit -m -v -p com.apple.ctk-tokens"),
        Hint(title: "Use it instead of the built-in PIV driver",
             command: "sudo defaults write /Library/Preferences/com.apple.security.smartcard DisabledTokens -array com.apple.CryptoTokenKit.pivtoken"),
        Hint(title: "List the card's identities", command: "sc_auth identities"),
        Hint(title: "Watch the driver's log",
             command: "log stream --level debug --predicate 'subsystem == \"com.safecac.TokenApp.PIVToken\"'"),
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("SafeCAC Token")
                .font(.title)
            Text("This app carries the SafeCAC PIV token driver for macOS. It works with any maker's PIV card and reads the post-quantum certificates of SafeCAC cards. Launching the app once registers the driver; you can quit it now.")
                .fixedSize(horizontal: false, vertical: true)
            ForEach(hints) { hint in
                VStack(alignment: .leading, spacing: 4) {
                    Text(hint.title)
                        .font(.headline)
                    Text(hint.command)
                        .font(.system(.body, design: .monospaced))
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Text("See docs/macos.md in the SafeCAC repository for the details.")
                .foregroundStyle(.secondary)
        }
        .padding(24)
        .frame(minWidth: 620, alignment: .leading)
    }
}
