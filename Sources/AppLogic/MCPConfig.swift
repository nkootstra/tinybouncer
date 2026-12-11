import Foundation

/// The MCP server entry an agent needs to use Tiny Bouncer, ready to paste into a project's
/// `.mcp.json`: the `tinybouncer-mcp` embedded in this copy of the app, by its absolute path,
/// found from where the app runs, never a fixed path.
public enum MCPConfig {
  /// The server's name in the entry.
  public static let serverName = "tinybouncer"

  /// Where the app bundle at `appBundlePath` keeps `tinybouncer-mcp`.
  public static func serverPath(appBundlePath: String) -> String {
    URL(fileURLWithPath: appBundlePath).appendingPathComponent("Contents/MacOS/tinybouncer-mcp")
      .path
  }

  /// `{"mcpServers": {"tinybouncer": {"command": "<path>"}}}`, pretty-printed, the path
  /// JSON-escaped.
  public static func json(serverPath: String) -> String {
    let entry = ["mcpServers": [serverName: ["command": serverPath]]]
    let data = try! JSONSerialization.data(
      withJSONObject: entry, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
    return String(decoding: data, as: UTF8.self)
  }
}
