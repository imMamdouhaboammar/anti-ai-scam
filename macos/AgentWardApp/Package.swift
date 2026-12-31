// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AgentWardApp",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "AgentWardApp", targets: ["AgentWardApp"])
    ],
    targets: [
        .executableTarget(
            name: "AgentWardApp",
            path: "Sources/AgentWardApp"
        )
    ]
)
