import AppLogic
import Foundation
import Testing

/// The server sits in the bundle's MacOS folder, wherever the bundle is.
@Test(arguments: [
  (
    "/Applications/Tiny Bouncer.app",
    "/Applications/Tiny Bouncer.app/Contents/MacOS/tinybouncer-mcp"
  ),
  ("/tmp/build/Tiny Bouncer.app/", "/tmp/build/Tiny Bouncer.app/Contents/MacOS/tinybouncer-mcp"),
])
func theServerIsFoundInTheBundle(bundle: String, server: String) {
  #expect(MCPConfig.serverPath(appBundlePath: bundle) == server)
}

/// The entry has the shape the README documents, and any path, quotes and backslashes included,
/// comes back whole when the JSON is read.
@Test(arguments: [
  "/Applications/Tiny Bouncer.app/Contents/MacOS/tinybouncer-mcp",
  #"/Users/a "quoted" \ name/Tiny Bouncer.app/Contents/MacOS/tinybouncer-mcp"#,
])
func theEntryReadsBackWhole(path: String) throws {
  let json = MCPConfig.json(serverPath: path)
  let object = try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any]
  let servers = try #require(object?["mcpServers"] as? [String: Any])
  let server = try #require(servers["tinybouncer"] as? [String: Any])
  #expect(server["command"] as? String == path)
  #expect(server.count == 1)
}

@Test func theEntryIsReadyToPaste() {
  #expect(
    MCPConfig.json(serverPath: "/Applications/Tiny Bouncer.app/Contents/MacOS/tinybouncer-mcp")
      == """
      {
        "mcpServers" : {
          "tinybouncer" : {
            "command" : "/Applications/Tiny Bouncer.app/Contents/MacOS/tinybouncer-mcp"
          }
        }
      }
      """)
}
