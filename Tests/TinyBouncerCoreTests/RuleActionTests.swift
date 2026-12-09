import Foundation
import Testing
import TinyBouncerCore

@Test func ruleActionKeepsItsRulesFileSpelling() throws {
  let encoded = try JSONEncoder().encode(RuleAction.allCases)
  #expect(String(decoding: encoded, as: UTF8.self) == #"["allow","deny","ask"]"#)
}
