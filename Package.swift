// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "ans-sdk-swift",
    platforms: [
        .macOS(.v26),
        .iOS(.v26),
        .tvOS(.v26),
        .watchOS(.v26),
        .visionOS(.v26),
    ],
    products: [
        .library(name: "ANS", targets: ["ANS"]),
    ],
    dependencies: [
        .package(
            url: "https://github.com/1amageek/swift-crypto.git",
            revision: "c53a8300fa9251dd5a9182f80c34d9badc871041"
        ),
    ],
    targets: [
        .target(
            name: "ANS",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            swiftSettings: [
                .enableUpcomingFeature("MemberImportVisibility"),
            ]
        ),
        .target(
            name: "ANSValidationSupport",
            dependencies: [
                "ANS",
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            swiftSettings: [
                .enableUpcomingFeature("MemberImportVisibility"),
            ]
        ),
        .executableTarget(
            name: "ANSPlatformValidation",
            dependencies: ["ANSValidationSupport"],
            swiftSettings: [
                .enableUpcomingFeature("MemberImportVisibility"),
            ]
        ),
        .executableTarget(
            name: "ANSEmbeddedPlatformValidation",
            dependencies: ["ANSValidationSupport"],
            swiftSettings: [
                .enableUpcomingFeature("MemberImportVisibility"),
            ],
            linkerSettings: [
                .linkedLibrary(
                    "swiftUnicodeDataTables",
                    .when(platforms: [.wasi])
                ),
            ]
        ),
        .testTarget(
            name: "ANSTests",
            dependencies: ["ANS"]
        ),
    ]
)
