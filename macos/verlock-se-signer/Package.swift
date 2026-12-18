// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "verlock-se-signer",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .executable(name: "verlock-se-signer", targets: ["verlock-se-signer"]),
    ],
    targets: [
        .executableTarget(name: "verlock-se-signer"),
    ]
)
