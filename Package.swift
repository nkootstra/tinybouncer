// swift-tools-version: 6.2
import PackageDescription

let settings: [SwiftSetting] = [
  .treatAllWarnings(as: .error)
]

let package = Package(
  name: "TinyBouncer",
  platforms: [.macOS(.v15)],
  products: [
    .library(name: "TinyBouncerCore", targets: ["TinyBouncerCore"])
  ],
  targets: [
    .target(name: "TinyBouncerCore", swiftSettings: settings),
    .testTarget(
      name: "TinyBouncerCoreTests",
      dependencies: ["TinyBouncerCore"],
      swiftSettings: settings
    ),
  ]
)
