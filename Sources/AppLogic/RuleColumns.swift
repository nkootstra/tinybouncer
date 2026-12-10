import ControlAPI
import Foundation
import TinyBouncerCore

/// A rule as one row of the read-only Rules table: what it does, to which program, where, which
/// traffic, how long, and whether it is on. Every cell a caller could have chosen, such as a path,
/// a hostname or a note, is escaped and capped, as in `RuleWords`.
public struct RuleColumns: Identifiable, Hashable, Sendable {
  public let id: UUID
  public let action: String
  public let program: String
  public let remote: String
  public let traffic: String
  public let lasts: String
  public let state: String
  public let notes: String

  public init(_ rule: Rule) {
    id = rule.id
    let definition = rule.definition
    action =
      RuleWords.action(definition.action) + (definition.priority == .high ? " (high)" : "")
    var program = RuleWords.process(definition.process)
    if let via = definition.via { program += " through " + RuleWords.process(via) }
    self.program = shown(program, limit: RuleWords.identifyingLimit)
    remote = shown(RuleWords.remote(definition.remote), limit: RuleWords.identifyingLimit)
    traffic = RuleWords.traffic(definition)
    lasts = RuleWords.lifetime(rule.lifetime)
    state =
      if !rule.enabled { "Off" } else if let profile = rule.profile {
        "On in " + shown(profile)
      } else { "On" }
    notes = shown(rule.notes, limit: RuleWords.notesLimit)
  }
}

extension ControlSession {
  /// The rules, oldest first, as the service lists them: one call, `listRules`.
  public func ruleRows() async -> Result<[RuleColumns], ControlError> {
    await call { client in try await client.rules().map(RuleColumns.init) }
  }
}
