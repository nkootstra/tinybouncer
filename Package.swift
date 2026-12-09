// swift-tools-version: 6.2
import PackageDescription

let settings: [SwiftSetting] = [
  .treatAllWarnings(as: .error)
]

let package = Package(
  name: "TinyBouncer",
  platforms: [.macOS(.v15)],
  products: [
    .library(name: "TinyBouncerCore", targets: ["TinyBouncerCore"]),
    .library(name: "ControlAPI", targets: ["ControlAPI"]),
    .library(name: "TinyBouncerService", targets: ["TinyBouncerService"]),
    .library(name: "TinyBouncerClient", targets: ["TinyBouncerClient"]),
    .executable(name: "tinybouncer", targets: ["tinybouncer"]),
    .executable(name: "tinybouncer-mcp", targets: ["tinybouncer-mcp"]),
  ],
  dependencies: [
    .package(url: "https://github.com/apple/swift-argument-parser.git", exact: "1.8.2"),
    .package(url: "https://github.com/modelcontextprotocol/swift-sdk.git", exact: "0.12.1"),
  ],
  targets: [
    .target(name: "TinyBouncerCore", swiftSettings: settings),
    .target(name: "ControlAPI", dependencies: ["TinyBouncerCore"], swiftSettings: settings),
    // Kept apart from ControlAPI so the system extension links the wire types without it.
    .target(
      name: "ControlAPISchema",
      dependencies: ["ControlAPI", "TinyBouncerCore"],
      swiftSettings: settings
    ),
    .target(
      name: "TinyBouncerService",
      dependencies: ["ControlAPI", "TinyBouncerCore"],
      swiftSettings: settings
    ),
    .target(
      name: "TinyBouncerClient",
      dependencies: ["ControlAPI", "TinyBouncerService", "TinyBouncerCore"],
      swiftSettings: settings
    ),
    .target(name: "UntrustedText", swiftSettings: settings),
    .target(
      name: "TinyBouncerCLI",
      dependencies: [
        "ControlAPI", "ControlAPISchema", "TinyBouncerClient", "TinyBouncerCore", "UntrustedText",
        .product(name: "ArgumentParser", package: "swift-argument-parser"),
      ],
      swiftSettings: settings
    ),
    .executableTarget(
      name: "tinybouncer",
      dependencies: ["TinyBouncerClient", "TinyBouncerCLI", "TinyBouncerMCP"],
      swiftSettings: settings
    ),
    // The only target that imports the MCP SDK, and only in MCPServer.swift.
    .target(
      name: "TinyBouncerMCP",
      dependencies: [
        "ControlAPI", "ControlAPISchema", "TinyBouncerClient", "UntrustedText",
        .product(name: "MCP", package: "swift-sdk"),
      ],
      swiftSettings: settings
    ),
    .executableTarget(
      name: "tinybouncer-mcp",
      dependencies: ["TinyBouncerClient", "TinyBouncerMCP"],
      swiftSettings: settings
    ),
    .testTarget(
      name: "TinyBouncerCoreTests",
      dependencies: ["TinyBouncerCore"],
      swiftSettings: settings
    ),
    .testTarget(
      name: "ControlAPITests",
      dependencies: ["ControlAPI", "ControlAPISchema", "TinyBouncerCore"],
      swiftSettings: settings
    ),
    .testTarget(
      name: "TinyBouncerServiceTests",
      dependencies: ["TinyBouncerService", "ControlAPI", "TinyBouncerCore"],
      swiftSettings: settings
    ),
    .testTarget(
      name: "TinyBouncerClientTests",
      dependencies: ["TinyBouncerClient", "TinyBouncerService", "ControlAPI", "TinyBouncerCore"],
      swiftSettings: settings
    ),
    .testTarget(
      name: "TinyBouncerCLITests",
      dependencies: [
        "TinyBouncerCLI", "TinyBouncerClient", "ControlAPI", "TinyBouncerCore",
      ],
      swiftSettings: settings
    ),
    .testTarget(
      name: "MCPContractTests",
      dependencies: [
        "TinyBouncerMCP", "TinyBouncerClient", "ControlAPI", "TinyBouncerService",
        .product(name: "MCP", package: "swift-sdk"),
      ],
      exclude: ["Golden"],
      swiftSettings: settings
    ),
    .testTarget(
      name: "NameClashTests",
      dependencies: [
        "ControlAPI", "TinyBouncerCore",
        .product(name: "ArgumentParser", package: "swift-argument-parser"),
        .product(name: "MCP", package: "swift-sdk"),
      ],
      swiftSettings: settings
    ),
  ]
)
