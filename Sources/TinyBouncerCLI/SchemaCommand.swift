import ArgumentParser
import ControlAPI
import ControlAPISchema
import Foundation
import TinyBouncerClient

struct SchemaCommand: ClientCommand {
  static let configuration = CommandConfiguration(
    commandName: "schema",
    abstract: "Print the Control API's JSON Schema.",
    discussion: """
      The same bytes as Schemas/control-api.schema.json in the source, or with --rules-file as \
      Schemas/tinybouncer-rules.schema.json. Works without the extension.
      """)

  @Flag(help: "Print the JSON Schema of .tinybouncer-rules files instead.")
  var rulesFile = false

  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) -> Int32 {
    let schema = rulesFile ? rulesFileSchema() : controlAPISchema()
    output.write(String(decoding: schema, as: UTF8.self))
    return ExitStatus.success
  }
}
