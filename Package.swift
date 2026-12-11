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
    .library(name: "TinyBouncerStore", targets: ["TinyBouncerStore"]),
    // Linked statically by the Xcode targets in Apps/; a system extension cannot load frameworks
    // from its container app.
    .library(name: "ExtensionLogic", targets: ["ExtensionLogic"]),
    .library(name: "AppLogic", targets: ["AppLogic"]),
    .library(name: "IdentityResolver", targets: ["IdentityResolver"]),
    // Linked by the copies of `tinybouncer` and `tinybouncer-mcp` the Xcode project builds from
    // the same sources and embeds in the app, signed by the app's team.
    .library(name: "TinyBouncerCLI", targets: ["TinyBouncerCLI"]),
    .library(name: "TinyBouncerMCP", targets: ["TinyBouncerMCP"]),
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
      dependencies: ["ControlAPI", "TinyBouncerCore"],
      swiftSettings: settings
    ),
    // The fake system extension, for tests and tinybouncer-demo only. `make check` fails when a
    // shipping executable depends on it or on TinyBouncerService.
    .target(
      name: "FakeExtension",
      dependencies: ["ControlAPI", "TinyBouncerClient", "TinyBouncerCore", "TinyBouncerService"],
      swiftSettings: settings
    ),
    .target(name: "UntrustedText", swiftSettings: settings),
    // The pure part of mapping a process to its code identity. Builds on Linux. Gives code the
    // `CodeID` that TinyBouncerCore's rules match by.
    .target(name: "Identity", dependencies: ["TinyBouncerCore"], swiftSettings: settings),
    // The macOS lookup from an audit token to a code identity, with the Security framework. Its
    // sources are inside `#if os(macOS)`, so on Linux it builds to an empty module.
    .target(
      name: "IdentityResolver",
      dependencies: ["Identity", "TinyBouncerCore"],
      swiftSettings: settings,
      linkerSettings: [.linkedLibrary("bsm", .when(platforms: [.macOS]))]
    ),
    // The system extension's decisions and the record of recent flows it keeps, which the app
    // links to read them; kept out of the Xcode targets so they build and are tested on Linux too.
    .target(
      name: "ExtensionLogic",
      dependencies: [
        "ControlAPI", "Identity", "TinyBouncerCore", "TinyBouncerService", "UntrustedText",
      ],
      swiftSettings: settings
    ),
    // The container app's decisions, such as the countdown that removes an unconfirmed filter,
    // and the rows it shows of ExtensionLogic's flow records, escaped with UntrustedText; and what
    // it shows and asks of the Control API, through TinyBouncerClient like every other client.
    .target(
      name: "AppLogic",
      dependencies: [
        "ControlAPI", "ExtensionLogic", "TinyBouncerClient", "TinyBouncerCore", "UntrustedText",
      ],
      swiftSettings: settings),
    // The operating system's SQLite, never vendored. Linux needs libsqlite3-dev.
    .systemLibrary(name: "CSQLite", providers: [.apt(["libsqlite3-dev"])]),
    // sqlite3_db_config is variadic, which Swift cannot call.
    .target(name: "CSQLiteShim", dependencies: ["CSQLite"]),
    // For the system extension only. `make check` fails when a client executable depends on it.
    .target(
      name: "TinyBouncerStore",
      dependencies: [
        "CSQLite", "CSQLiteShim", "ControlAPI", "TinyBouncerCore", "TinyBouncerService",
        "UntrustedText",
      ],
      swiftSettings: settings
    ),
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
        "ControlAPI", "ControlAPISchema", "TinyBouncerClient", "TinyBouncerCore", "UntrustedText",
        .product(name: "MCP", package: "swift-sdk"),
      ],
      swiftSettings: settings
    ),
    .executableTarget(
      name: "tinybouncer-mcp",
      dependencies: ["TinyBouncerClient", "TinyBouncerMCP"],
      swiftSettings: settings
    ),
    // Not a product: `swift run tinybouncer-demo` from a checkout only, never packaged.
    .executableTarget(
      name: "tinybouncer-demo",
      dependencies: ["FakeExtension", "TinyBouncerClient", "TinyBouncerCLI", "TinyBouncerMCP"],
      swiftSettings: settings
    ),
    // Not a product: IdentityResolverTests run it under `sandbox-exec`. Empty except on macOS.
    .executableTarget(
      name: "identity-probe",
      dependencies: ["Identity", "IdentityResolver"],
      swiftSettings: settings
    ),
    // The JSON Schema validator the tests check the Control API schema and the MCP tools' schemas
    // with. Tests only.
    .target(name: "SchemaValidation", path: "Tests/SchemaValidation", swiftSettings: settings),
    .testTarget(
      name: "TinyBouncerCoreTests",
      dependencies: ["TinyBouncerCore"],
      swiftSettings: settings
    ),
    .testTarget(
      name: "ControlAPITests",
      dependencies: ["ControlAPI", "ControlAPISchema", "SchemaValidation", "TinyBouncerCore"],
      swiftSettings: settings
    ),
    .testTarget(
      name: "TinyBouncerServiceTests",
      dependencies: ["TinyBouncerService", "ControlAPI", "TinyBouncerCore"],
      swiftSettings: settings
    ),
    .testTarget(
      name: "TinyBouncerClientTests",
      dependencies: [
        "TinyBouncerClient", "FakeExtension", "TinyBouncerService", "ControlAPI", "TinyBouncerCore",
        "ExtensionLogic",
      ],
      swiftSettings: settings
    ),
    .testTarget(
      name: "TinyBouncerCLITests",
      dependencies: [
        "TinyBouncerCLI", "TinyBouncerClient", "FakeExtension", "ControlAPI", "TinyBouncerCore",
        "TinyBouncerService",
      ],
      swiftSettings: settings
    ),
    .testTarget(
      name: "MCPContractTests",
      dependencies: [
        "TinyBouncerMCP", "TinyBouncerClient", "FakeExtension", "ControlAPI", "TinyBouncerService",
        "TinyBouncerCore", "SchemaValidation",
        .product(name: "MCP", package: "swift-sdk"),
      ],
      exclude: ["Golden"],
      swiftSettings: settings
    ),
    .testTarget(
      name: "TinyBouncerStoreTests",
      dependencies: [
        "TinyBouncerStore", "CSQLite", "TinyBouncerService", "ControlAPI", "TinyBouncerCore",
      ],
      swiftSettings: settings
    ),
    .testTarget(
      name: "IdentityTests", dependencies: ["Identity", "TinyBouncerCore"], swiftSettings: settings
    ),
    .testTarget(
      name: "IdentityResolverTests",
      dependencies: ["IdentityResolver", "Identity", "TinyBouncerCore", "identity-probe"],
      swiftSettings: settings),
    .testTarget(
      name: "ExtensionLogicTests",
      dependencies: [
        "ControlAPI", "ExtensionLogic", "Identity", "TinyBouncerClient", "TinyBouncerCore",
        "TinyBouncerService",
      ],
      swiftSettings: settings),
    .testTarget(
      name: "AppLogicTests",
      dependencies: [
        "AppLogic", "ControlAPI", "ExtensionLogic", "FakeExtension", "TinyBouncerClient",
        "TinyBouncerCore", "TinyBouncerService",
      ],
      swiftSettings: settings),
    .testTarget(
      name: "UntrustedTextTests", dependencies: ["UntrustedText"], swiftSettings: settings),
    .testTarget(
      name: "NameClashTests",
      dependencies: [
        "AppLogic", "ControlAPI", "ExtensionLogic", "Identity", "IdentityResolver",
        "TinyBouncerCore",
        "TinyBouncerService",
        "TinyBouncerStore",
        .product(name: "ArgumentParser", package: "swift-argument-parser"),
        .product(name: "MCP", package: "swift-sdk"),
      ],
      swiftSettings: settings
    ),
  ]
)
