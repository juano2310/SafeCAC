// swift-tools-version:5.9
//
// PIVKit: the PIV logic of the SafeCAC macOS token driver (APDU framing,
// chaining, BER-TLV, certificate containers, gzip and slot tables). It
// imports nothing beyond the Swift standard library, so `swift test` runs it
// on any Mac, and on Linux too.

import PackageDescription

let package = Package(
    name: "PIVKit",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "PIVKit", targets: ["PIVKit"]),
    ],
    targets: [
        .target(name: "PIVKit"),
        .testTarget(name: "PIVKitTests", dependencies: ["PIVKit"]),
    ]
)
