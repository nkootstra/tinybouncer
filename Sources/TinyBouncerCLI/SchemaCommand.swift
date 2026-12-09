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
      The same bytes as Schemas/control-api.schema.json in the source. Works without the \
      extension.
      """)

  @OptionGroup var format: FormatOptions

  func run(client: ControlClient, output: Output) async throws(ControlError) {
    output.write(String(decoding: controlAPISchema(), as: UTF8.self))
  }
}
