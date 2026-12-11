import AppLogic
import Testing

private let serving = SetupProgress(extensionState: .enabled(version: "0.1.0 (3)"), filter: .on)
private let updating = SetupProgress(
  extensionState: .enabled(version: "1"), filter: .on, update: .updating(from: "1", to: "2"))
private let restartNeeded = SetupProgress(
  extensionState: .enabled(version: "1"), filter: .on, update: .restartNeeded)
private let filterOff = SetupProgress(extensionState: .enabled(version: "1"), filter: .off)
private let notInstalled = SetupProgress(extensionState: .notInstalled, filter: .notInstalled)

private let connecting = "Connecting to the extension…"
private let notRunning = "Extension not running"

/// The headline from the connection and the setup together. While Setup shows the extension
/// serving, no connection yet is "connecting", never "not running", and only after the retries
/// failed "cannot connect"; the states in which the extension answered keep their own words.
@Test(arguments: [
  (ConnectionState.notReached, serving, false, connecting, true),
  (.notReached, serving, true, ConnectionWords.cannotConnect, false),
  (.notReached, updating, false, connecting, true),
  (.notReached, updating, true, connecting, true),
  (.notReached, restartNeeded, false, connecting, true),
  (.notReached, restartNeeded, true, ConnectionWords.cannotConnect, false),
  (.notReached, filterOff, false, notRunning, false),
  (.notReached, filterOff, true, notRunning, false),
  (.notReached, notInstalled, true, notRunning, false),
  (.notReached, SetupProgress(), false, notRunning, false),
  (.checking, serving, false, connecting, true),
  (.checking, notInstalled, false, connecting, true),
  (.connected, serving, false, "Connected to the extension", false),
  (.connected, notInstalled, true, "Connected to the extension", false),
  (.notThisBuild, serving, true, "This copy cannot reach the extension", false),
  (.refused, serving, true, "The extension refused this app", false),
  (.otherRelease, serving, false, "The extension is from another release", false),
])
func theHeaderNeverContradictsTheSteps(
  state: ConnectionState, setup: SetupProgress, gaveUp: Bool, headline: String, connecting: Bool
) {
  let words = ConnectionWords(state, setup: setup, gaveUp: gaveUp)
  #expect(words.headline == headline)
  #expect(words.isConnecting == connecting)
  #expect((words.detail == nil) == [.checking, .connected].contains(state))
  if setup.extensionServes { #expect(words.detail?.contains("not running") != true) }
}

/// The bug seen on a real install: every step green, the first check failed while the extension
/// was replaced. The header says connecting, then cannot connect only after five failures in a
/// row, and connected as soon as one check gets through.
@Test func aReplacedExtensionReadsAsConnectingUntilTheRetriesFail() {
  var retry = ConnectionRetry()
  for _ in 0..<4 {
    retry.checked(.notReached)
    let words = ConnectionWords(.notReached, setup: serving, gaveUp: retry.hasGivenUp)
    #expect(words.headline == connecting)
  }
  retry.checked(.notReached)
  #expect(
    ConnectionWords(.notReached, setup: serving, gaveUp: retry.hasGivenUp).headline
      == ConnectionWords.cannotConnect)
  retry.checked(.connected)
  #expect(
    ConnectionWords(.connected, setup: serving, gaveUp: retry.hasGivenUp).headline
      == "Connected to the extension")
}
