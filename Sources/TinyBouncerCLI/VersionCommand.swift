import ArgumentParser
import ControlAPI
import TinyBouncerClient
import UntrustedText

/// The service's versions, as opposed to `--version`, which is this tool's own and needs no
/// extension.
struct VersionCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "version",
    abstract: "Show the Tiny Bouncer release the extension is and the Control API it speaks.",
    discussion: "Calls getVersion. `tinybouncer --version` shows this tool's own version instead.")

  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let version = try await client.version()
    try output.show(
      .version(version),
      text: TerminalText.table([
        ["Product version", version.productVersion],
        ["API version", "\(version.apiVersion)"],
      ]))
    return ExitStatus.success
  }
}
