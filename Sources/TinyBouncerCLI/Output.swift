import ControlAPI
import Foundation
import UntrustedText

/// Writes a command's answer and errors in the format the caller asked for: JSON for scripts and
/// agents, aligned text for people. Errors always go to standard error.
struct Output {
  let console: Console
  let json: Bool

  /// Prints `response` as JSON, or `text` for a person.
  func show(_ response: ControlResponse, text: @autoclosure () -> String) throws(ControlError) {
    if json {
      guard let encoded = Self.encode(response) else {
        throw .invalidRequest(reason: "The answer could not be encoded as JSON")
      }
      console.standardOutput(encoded)
    } else {
      console.standardOutput(text())
    }
  }

  /// Prints text that is the same in every format, such as the JSON Schema.
  func write(_ text: String) {
    console.standardOutput(text)
  }

  func report(_ error: ControlError) {
    if json, let encoded = Self.encode(error) {
      console.standardError(encoded)
    } else {
      console.standardError(Self.sentence(for: error) + "\n")
    }
  }

  /// One JSON document: sorted keys so the same answer always prints the same text, and no raw
  /// characters that a terminal would act on.
  private static func encode(_ value: some Encodable) -> String? {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    guard let data = try? encoder.encode(value) else { return nil }
    return TerminalText.escapingJSON(String(decoding: data, as: UTF8.self)) + "\n"
  }

  /// What went wrong and what to do about it, for a person.
  private static func sentence(for error: ControlError) -> String {
    switch error {
    case .notPermitted(let role):
      "Not permitted: this needs the \(role.rawValue) role and tinybouncer runs as an agent, "
        + "so ask a person to make the change in Tiny Bouncer."
    case .needsApproval(let proposalID):
      "Filed as proposal \(proposalID.uuidString): a person must approve it in Tiny Bouncer "
        + "before it takes effect."
    case .notFound:
      "Not found: nothing has that id, so check it with `tinybouncer rules list`."
    case .invalidRequest(let reason):
      "Invalid request (\(TerminalText.sanitized(reason))), so check the command with --help."
    case .unavailable:
      "The Tiny Bouncer extension is not running: start Tiny Bouncer, or set "
        + "TINYBOUNCER_FAKE=1 to try the command against demo data."
    case .unsupportedVersion:
      "This tool and the Tiny Bouncer extension speak different Control API versions: "
        + "install matching releases."
    }
  }
}
