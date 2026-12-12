import AppLogic
import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService

private func status(
  filter: FilterState = .running, mode: OperationMode = .alert, storeIssue: StoreIssue? = nil,
  auditIssue: AuditIssue? = nil, health: ExtensionHealth = .healthy, profile: String? = nil
) -> FirewallStatus {
  FirewallStatus(
    filter: filter, mode: mode, activeProfile: profile, extensionHealth: health,
    storeIssue: storeIssue, agentAccess: storeIssue == nil ? .on : .off, auditIssue: auditIssue,
    productVersion: "0.1.0")
}

/// The filter and the mode in plain words.
@Test(arguments: [
  (status(), "Running", "Alert: asks you"),
  (status(mode: .alertOnRisk), "Running", "Quiet (recommended): apps you can trust connect"),
  (status(filter: .off, mode: .silentAllow), "Off", "Allow unknown: allows"),
  (
    status(filter: .paused(until: Date(timeIntervalSince1970: 1_800_000_000)), mode: .silentDeny),
    "Paused until", "Deny unknown: denies"
  ),
])
func theFilterAndModeAreWorded(status: FirewallStatus, filter: String, mode: String) {
  let summary = StatusSummary(status)
  #expect(summary.fields[0].label == "Filter")
  #expect(summary.fields[0].value.hasPrefix(filter))
  #expect(summary.fields[1].label == "Mode")
  #expect(summary.fields[1].value.hasPrefix(mode))
  #expect(summary.fields[2].label == "In this build")
  #expect(summary.fields[2].value.contains("allows and logs"))
  #expect(summary.problems.isEmpty)
  #expect(!summary.isDegraded)
}

/// A degraded service says what it means and that nothing in the app can change it, with what the
/// person can do for each reason.
@Test(arguments: [
  (StoreIssue.newer, "newer release"), (.notOurs, "another program"), (.unreadable, "damaged"),
])
func aDegradedServiceSaysWhatItMeans(issue: StoreIssue, remedy: String) throws {
  let summary = StatusSummary(status(storeIssue: issue, health: .degraded))
  #expect(summary.isDegraded)
  let problem = try #require(summary.problems.first)
  #expect(problem.title == "The saved policy could not be read")
  for words in ["no saved rules", "alert mode", "agent access off", "refuses every change"] {
    #expect(problem.meaning.contains(words))
  }
  #expect(problem.remedy.contains(remedy))
}

@Test func aDamagedAuditLogIsNotADegradedPolicy() throws {
  let summary = StatusSummary(status(auditIssue: .unreadableEntries))
  #expect(!summary.isDegraded)
  #expect(summary.problems.map(\.title) == ["Some audit log entries cannot be read"])
}

/// The profile and release are the service's text, so they are escaped like any caller's.
@Test func theProfileIsEscaped() throws {
  let summary = StatusSummary(status(profile: "Work\u{202E}\nHome"))
  let profile = try #require(summary.fields.first { $0.label == "Profile" })
  #expect(profile.value == #"Work\u{202E}\u{A}Home"#)
}
