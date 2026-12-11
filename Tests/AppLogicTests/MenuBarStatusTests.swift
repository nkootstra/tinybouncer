import AppLogic
import ControlAPI
import Foundation
import Testing
import TinyBouncerCore

private func status(_ filter: FilterState) -> FirewallStatus {
  FirewallStatus(
    filter: filter, mode: .alert, extensionHealth: .healthy, agentAccess: .off,
    productVersion: "0.1.0")
}

private let paused = FilterState.paused(until: Date(timeIntervalSince1970: 1_800_000_000))

/// Filtering is said only when the system reports the filter on and the extension that it runs;
/// everything else says what is known, in a few words.
@Test(
  arguments: [
    (
      SetupProgress.Filter.on, ConnectionState.connected, status(.running),
      "Connected and filtering",
      MenuBarStatus.Tone.good, true
    ),
    (.on, .connected, status(paused), "Filter paused", .attention, false),
    (.on, .connected, status(.off), "Filter off", .attention, false),
    (.on, .connected, nil, "Connected", .neutral, false),
    (.on, .checking, status(.running), "Connecting…", .neutral, false),
    (.on, .notReached, status(.running), "Cannot connect", .attention, false),
    (.on, .notThisBuild, nil, "Cannot connect", .attention, false),
    (.on, .refused, nil, "Cannot connect", .attention, false),
    (.off, .connected, status(.running), "Filter off", .attention, false),
    (.notInstalled, .notReached, nil, "Filter off", .attention, false),
    (.unknown, .connected, status(.running), "Connecting…", .neutral, false),
  ] as [(SetupProgress.Filter, ConnectionState, FirewallStatus?, String, MenuBarStatus.Tone, Bool)])
func theStateIsSaidInAFewWords(
  filter: SetupProgress.Filter, connection: ConnectionState, reported: FirewallStatus?,
  words: String, tone: MenuBarStatus.Tone, filtering: Bool
) {
  let glance = MenuBarStatus(filter: filter, connection: connection, status: reported)
  #expect(glance.words == words)
  #expect(glance.tone == tone)
  #expect(glance.isFiltering == filtering)
}

/// VoiceOver hears the name, the state and the number waiting.
@Test(arguments: [
  (0, "Tiny Bouncer: Connected and filtering"),
  (1, "Tiny Bouncer: Connected and filtering, 1 proposal waiting"),
  (4, "Tiny Bouncer: Connected and filtering, 4 proposals waiting"),
])
func theItemIsLabelled(waiting: Int, label: String) {
  let glance = MenuBarStatus(filter: .on, connection: .connected, status: status(.running))
  #expect(glance.accessibilityLabel(waiting: waiting) == label)
}
