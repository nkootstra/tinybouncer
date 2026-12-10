import AppLogic
import Testing

/// What happens during an uninstall, in the words of the app's shell.
enum UninstallEvent: Sendable {
  case start, filterRemoved, filterRemovalFailed, deactivated, deactivatedAfterRestart
  case deactivationFailed, notFound
}

extension UninstallFlow {
  mutating func apply(_ event: UninstallEvent) -> Command? {
    switch event {
    case .start: return start()
    case .filterRemoved: return filterRemoved()
    case .filterRemovalFailed: filterRemovalFailed()
    case .deactivated: extensionDeactivated(afterRestart: false)
    case .deactivatedAfterRestart: extensionDeactivated(afterRestart: true)
    case .deactivationFailed:
      deactivationFailed(.other(description: "x"))
    case .notFound:
      deactivationFailed(
        ExtensionRequestFailure(domain: ExtensionRequestFailure.domain, code: 4, description: "x"))
    }
    return nil
  }
}

private let uninstalls: [([UninstallEvent], [UninstallFlow.Command], UninstallFlow.Phase)] = [
  ([], [], .idle),
  (
    [.start, .filterRemoved, .deactivated], [.removeFilter, .deactivateExtension],
    .done(restartNeeded: false)
  ),
  (
    [.start, .filterRemoved, .deactivatedAfterRestart], [.removeFilter, .deactivateExtension],
    .done(restartNeeded: true)
  ),
  // The filter stays: the extension is not touched.
  ([.start, .filterRemovalFailed], [.removeFilter], .stopped(.removeFilter)),
  (
    [.start, .filterRemoved, .deactivationFailed], [.removeFilter, .deactivateExtension],
    .stopped(.deactivateExtension)
  ),
  // Already gone counts as done.
  (
    [.start, .filterRemoved, .notFound], [.removeFilter, .deactivateExtension],
    .done(restartNeeded: false)
  ),
  // A second click while one runs starts nothing.
  (
    [.start, .start, .filterRemoved, .start], [.removeFilter, .deactivateExtension], .deactivating
  ),
  // After a stop, Uninstall starts over.
  ([.start, .filterRemovalFailed, .start], [.removeFilter, .removeFilter], .removingFilter),
  // Reports out of turn change nothing.
  ([.filterRemoved, .deactivated], [], .idle),
]

@Test(arguments: uninstalls)
func uninstallRemovesTheFilterThenTheExtension(
  events: [UninstallEvent], commands: [UninstallFlow.Command], phase: UninstallFlow.Phase
) {
  var flow = UninstallFlow()
  #expect(events.compactMap { flow.apply($0) } == commands)
  #expect(flow.phase == phase)
}

@Test func theLastSentenceSaysWhenTheAppMayGoToTheTrash() {
  var flow = UninstallFlow()
  #expect(flow.sentence == nil)
  _ = flow.apply(.start)
  _ = flow.apply(.filterRemoved)
  _ = flow.apply(.deactivatedAfterRestart)
  #expect(flow.sentence?.contains("Restart the Mac") == true)
  #expect(flow.sentence?.contains("Trash") == true)
  var stopped = UninstallFlow()
  _ = stopped.apply(.start)
  _ = stopped.apply(.filterRemovalFailed)
  #expect(stopped.sentence?.contains("System Settings > Network > Filters") == true)
}

@Test(arguments: [
  ("OSSystemExtensionErrorDomain", 4, ExtensionRequestFailure.notFound),
  ("OSSystemExtensionErrorDomain", 1, .other(description: "x")),
  ("NEFilterErrorDomain", 4, .other(description: "x")),
])
func onlyTheExtensionDomainsCodeFourIsNotFound(
  domain: String, code: Int, failure: ExtensionRequestFailure
) {
  #expect(ExtensionRequestFailure(domain: domain, code: code, description: "x") == failure)
}
