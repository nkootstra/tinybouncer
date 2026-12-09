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
    .library(name: "PolicyService", targets: ["PolicyService"]),
    .library(name: "ControlClient", targets: ["ControlClient"]),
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
    .target(
      name: "PolicyService",
      dependencies: ["ControlAPI", "TinyBouncerCore"],
      swiftSettings: settings
    ),
    .target(
      name: "ControlClient",
      dependencies: ["ControlAPI", "PolicyService", "TinyBouncerCore"],
      swiftSettings: settings
    ),
    .target(name: "UntrustedText", swiftSettings: settings),
    .target(
      name: "TinyBouncerCLI",
      dependencies: [
        "ControlAPI", "ControlClient", "TinyBouncerCore", "UntrustedText",
        .product(name: "ArgumentParser", package: "swift-argument-parser"),
      ],
      swiftSettings: settings
    ),
    .executableTarget(
      name: "tinybouncer",
      dependencies: ["ControlClient", "TinyBouncerCLI", "TinyBouncerMCP"],
      swiftSettings: settings
    ),
    // The only target that imports the MCP SDK, and only in MCPServer.swift.
    .target(
      name: "TinyBouncerMCP",
      dependencies: [
        "ControlAPI", "ControlClient", "UntrustedText",
        .product(name: "MCP", package: "swift-sdk"),
      ],
      swiftSettings: settings
    ),
    .executableTarget(
      name: "tinybouncer-mcp",
      dependencies: ["ControlClient", "TinyBouncerMCP"],
      swiftSettings: settings
    ),
    .testTarget(
      name: "TinyBouncerCoreTests",
      dependencies: ["TinyBouncerCore"],
      swiftSettings: settings
    ),
    .testTarget(
      name: "ControlAPITests",
      dependencies: ["ControlAPI", "TinyBouncerCore"],
      swiftSettings: settings
    ),
    .testTarget(
      name: "PolicyServiceTests",
      dependencies: ["PolicyService", "ControlAPI", "TinyBouncerCore"],
      swiftSettings: settings
    ),
    .testTarget(
      name: "ControlClientTests",
      dependencies: ["ControlClient", "PolicyService", "ControlAPI", "TinyBouncerCore"],
      swiftSettings: settings
    ),
    .testTarget(
      name: "TinyBouncerCLITests",
      dependencies: [
        "TinyBouncerCLI", "ControlClient", "ControlAPI", "TinyBouncerCore",
      ],
      swiftSettings: settings
    ),
    .testTarget(
      name: "MCPContractTests",
      dependencies: [
        "TinyBouncerMCP", "ControlClient", "ControlAPI", "PolicyService",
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
