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
  ],
  targets: [
    .target(name: "TinyBouncerCore", swiftSettings: settings),
    .target(name: "ControlAPI", dependencies: ["TinyBouncerCore"], swiftSettings: settings),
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
  ]
)
