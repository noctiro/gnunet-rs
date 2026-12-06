// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "GNUnetNode",
    platforms: [.macOS(.v12), .iOS(.v15), .macCatalyst(.v15), .tvOS(.v17), .visionOS(.v2), .watchOS(.v9)],
    products: [
        .library(name: "GNUnetNode", targets: ["GNUnetNode"]),
        .library(name: "GNUnetGNSClient", targets: ["GNUnetGNSClient"]),
    ],
    targets: [
        .binaryTarget(name: "GNUnetNodeNative", path: "GNUnetNodeNative.xcframework"),
        .target(name: "GNUnetNode", dependencies: ["GNUnetNodeNative"], resources: [.copy("Resources")]),
        .target(name: "GNUnetGNSClient", path: "gns-client/Sources/GNUnetGNSClient"),
        .testTarget(
            name: "GNUnetGNSClientTests",
            dependencies: ["GNUnetGNSClient"],
            path: "gns-client/Tests/GNUnetGNSClientTests"
        ),
    ]
)
