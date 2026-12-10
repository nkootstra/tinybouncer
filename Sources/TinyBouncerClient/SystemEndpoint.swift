import ControlAPI
import Foundation
import TinyBouncerCore

/// Where `ControlClient.system(_:)` and `ControlClient.app(reachFailed:)` reach the system
/// extension, decided from what the running code can tell of itself, and what it asks to be served
/// as.
///
/// Only the `tinybouncer` and `tinybouncer-mcp` the app embeds connect as tools, signed by a team,
/// with one of `signingIdentifiers`, in an app bundle's `Contents/MacOS`; and only the app itself,
/// signed by a team with `appIdentifier`, connects as the app. The extension's Mach service
/// is `<team id>.com.tinybouncer.extension`, the app group with `.extension`, so the team comes
/// from the tool's own signature at run time and is never written into the source. A SwiftPM
/// build is signed ad hoc, with no team, and the test runner is not either tool, so neither ever
/// connects: they keep answering `unavailable`.
package enum SystemEndpoint {
  /// What follows the team id and a dot in the extension's Mach service name.
  package static let machServiceSuffix = "com.tinybouncer.extension"
  /// The signing identifiers of the tools the app embeds, which the extension's requirement names.
  package static let signingIdentifiers: Set<String> = [
    "com.tinybouncer.cli", "com.tinybouncer.mcp",
  ]
  /// The app's signing identifier, the only one `ControlClient.app(reachFailed:)` connects with.
  package static let appIdentifier = "com.tinybouncer.app"
  /// What the app asks the extension to serve it as. The extension serves it only to the app's
  /// identifier, as `admin`: the role is the extension's decision, never the app's.
  package static let appAccess = "app"
  /// The extension's own signing identifier, which the tools and the app require of it.
  package static let extensionIdentifier = "com.tinybouncer.app.extension"
  /// What the tool asks the extension to serve it as: `command` for a command of `tinybouncer`,
  /// `mcp` for an MCP server, `tinybouncer mcp` included. The extension gives each signing
  /// identifier only the accesses it may have, so a tool can ask for less than its signature
  /// allows, never more: the MCP server `tinybouncer mcp` serves is an agent, never the command
  /// line's role.
  package static func access(for kind: CallerKind) -> String {
    switch kind {
    case .cli: "command"
    case .mcp: "mcp"
    }
  }

  /// The Mach service name, or nil unless `teamID` is a valid team id, `signingIdentifier` is
  /// one of `allowed`, the tools' `signingIdentifiers` unless given, and `executablePath`,
  /// resolved, is a file in an app bundle's `Contents/MacOS`.
  package static func machServiceName(
    teamID: String?, signingIdentifier: String?, executablePath: String?,
    allowed: Set<String> = signingIdentifiers
  ) -> String? {
    guard let teamID, CodeID.isValidTeamID(teamID), let signingIdentifier,
      allowed.contains(signingIdentifier), let executablePath,
      isInAppBundle(executablePath)
    else { return nil }
    return teamID + "." + machServiceSuffix
  }

  /// The code-signing requirement the extension must meet before the tool sends it anything:
  /// signed through Apple's developer program by `teamID`, as the extension. Nil unless `teamID`
  /// is valid, which also keeps quotes out of the requirement.
  package static func extensionRequirement(teamID: String) -> String? {
    guard CodeID.isValidTeamID(teamID) else { return nil }
    return "anchor apple generic and identifier \"\(extensionIdentifier)\""
      + " and certificate leaf[subject.OU] = \"\(teamID)\""
  }

  /// Whether `path` is `/…/<name>.app/Contents/MacOS/<file>`.
  static func isInAppBundle(_ path: String) -> Bool {
    let components = path.split(separator: "/", omittingEmptySubsequences: false)
    guard path.hasPrefix("/"), components.count >= 5 else { return false }
    let tail = components.suffix(4)
    let bundle = tail[tail.startIndex]
    return bundle.count > ".app".count && bundle.hasSuffix(".app")
      && tail[tail.startIndex + 1] == "Contents" && tail[tail.startIndex + 2] == "MacOS"
      && !tail[tail.startIndex + 3].isEmpty
  }
}
