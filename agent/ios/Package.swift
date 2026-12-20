// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "CommandCoreAgentIOS",
    platforms: [
        .iOS(.v15),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "CommandCoreAgentCore",
            targets: ["CommandCoreAgentCore"]
        ),
    ],
    targets: [
        .target(
            name: "CommandCoreAgentCore",
            path: "Sources/CommandCoreAgentCore"
        ),
        .testTarget(
            name: "CommandCoreAgentCoreTests",
            dependencies: ["CommandCoreAgentCore"],
            path: "Tests/CommandCoreAgentCoreTests"
        ),
    ]
)
