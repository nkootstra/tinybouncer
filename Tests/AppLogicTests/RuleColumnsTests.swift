import AppLogic
import ControlAPI
import FakeExtension
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

/// The demo's rules as the Rules tab lists them, read in one call.
@Test func theRulesAreListedInPlainWords() async throws {
  let session = ControlSession { _ in appClient() }
  let rows = try await session.ruleList().get().yours
  #expect(rows.map(\.id) == PolicyState.demo.rules.map(\.id))
  let browser = rows[0]
  #expect(browser.action == "Allow")
  #expect(browser.program == "EXAMPLE123/com.example.browser")
  #expect(browser.remote == "anywhere")
  #expect(browser.traffic == "TCP, outgoing, port 80, 443")
  #expect(browser.lasts == "until removed")
  #expect(browser.notes == "Web browsing")
  #expect(rows[1].action == "Deny (high)")
  #expect(rows[1].remote == "domain and subdomains: tracking.example.net")
  #expect(rows[2].state == "On in Work")
  #expect(rows[4].state == "Off")
}

/// A rule's path, host and notes are a caller's text: escaped and capped.
@Test func ruleCellsAreEscaped() throws {
  var rule = try #require(PolicyState.demo.rules.first)
  rule.definition.process = .path("/tmp/\u{202E}txt.app")
  rule.notes = "line\nbreak" + String(repeating: "n", count: 500)
  let row = RuleColumns(rule)
  #expect(row.program == #"/tmp/\u{202E}txt.app"#)
  #expect(row.notes.hasPrefix(#"line\u{A}break"#))
  #expect(row.notes.unicodeScalars.count <= RuleWords.notesLimit + 1)
}
