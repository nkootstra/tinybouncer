import ControlAPI
import Foundation
import TinyBouncerClient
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

  /// Prints `response` as JSON, or `text` for a person, for an answer the command still fails on,
  /// such as an outcome this version does not know: the answer goes to standard output in JSON,
  /// where a script can read it, and the text to standard error.
  func showFailing(_ response: ControlResponse, text: @autoclosure () -> String)
    throws(ControlError)
  {
    if json {
      try show(response, text: "")
    } else {
      console.standardError(text())
    }
  }

  /// Reports a refusal the tool makes itself, before calling the service: `sentence` for a person,
  /// or in JSON an `invalidRequest` error with it as the reason.
  func refuse(_ sentence: String) {
    if json, let encoded = Self.encode(ControlError.invalidRequest(reason: sentence)) {
      console.standardError(encoded)
    } else {
      console.standardError(sentence + "\n")
    }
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
      "Not permitted: this needs the \(TerminalText.sanitized(role.shown(\.rawValue))) role, "
        + "which the Tiny Bouncer extension did not give this tool, so ask a person to make the "
        + "change in Tiny Bouncer."
    case .notFound:
      "Not found: nothing has that id, so check it with `tinybouncer rules list` or "
        + "`tinybouncer proposals list`."
    case .alreadyExists(let ruleID):
      "Already exists: rule \(ruleID.uuidString) has the same definition, so nothing was added."
    case .revisionConflict(let current):
      "Changed meanwhile: the rule is at revision \(current) now, so read it again and decide anew."
    case .tooManyProposals:
      "Too many proposals are waiting: ask a person to approve or reject some in Tiny Bouncer."
    case .notPending(let status):
      "Not pending: the proposal is \(TerminalText.sanitized(status.shown(\.rawValue))) already, "
        + "so nothing was changed."
    case .invalidRequest(let reason):
      // Room for a place in a rules file and the code ID forms after it.
      "Invalid request (\(TerminalText.sanitized(reason, limit: 300))), so check the command "
        + "with --help."
    case .unavailable:
      "The Tiny Bouncer extension is not running: start Tiny Bouncer."
    case .storeUnavailable:
      "Tiny Bouncer is running but cannot save changes, so nothing was changed: reads still work."
    case .agentAccessOff:
      "Agent access is off: a person turned it off in Tiny Bouncer, so AI agents may not use it "
        + "until a person turns it on again."
    case .rateLimited(let retryAt, let retryAfter):
      "Too many changes in a minute: Tiny Bouncer refused this one and changed nothing, so wait "
        + "and try again at \(retryAt.formatted(.iso8601)), in \(retryAfter) seconds."
    case .unsupportedVersion:
      "This tool and the Tiny Bouncer extension speak different Control API versions: "
        + "install matching releases."
    case .unsupportedCall(let call):
      "The Tiny Bouncer extension does not know the call \(TerminalText.sanitized(call)): "
        + "install matching releases."
    case .unrecognized(let code):
      "The Tiny Bouncer extension answered with an error this tool does not know "
        + "(\(TerminalText.sanitized(code))): install matching releases."
    case .undecodableAnswer:
      "This tool could not read the Tiny Bouncer extension's answer, which may come from a newer "
        + "release: install matching releases."
    }
  }
}
