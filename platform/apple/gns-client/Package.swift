// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "GNUnetGNSClient",
    platforms: [.macOS(.v12), .iOS(.v15), .macCatalyst(.v15), .tvOS(.v17), .visionOS(.v2), .watchOS(.v9)],
    products: [.library(name: "GNUnetGNSClient", targets: ["GNUnetGNSClient"])],
    targets: [
        .target(name: "GNUnetGNSClient"),
        .testTarget(name: "GNUnetGNSClientTests", dependencies: ["GNUnetGNSClient"]),
    ]
)
