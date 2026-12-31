// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AntiAIScamApp",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "AntiAIScamApp", targets: ["AntiAIScamApp"])
    ],
    targets: [
        .executableTarget(
            name: "AntiAIScamApp",
            path: "Sources/AntiAIScamApp"
        )
    ]
)
