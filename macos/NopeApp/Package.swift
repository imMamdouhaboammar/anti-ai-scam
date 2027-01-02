// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "NopeApp",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "NopeApp", targets: ["NopeApp"])
    ],
    targets: [
        .executableTarget(
            name: "NopeApp",
            path: "Sources/NopeApp"
        )
    ]
)
