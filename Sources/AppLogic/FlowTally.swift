import ExtensionLogic

/// The counters the menu-bar item shows in one row: connections allowed and dropped since the
/// extension started, from its recent-flows counters, and the number of rules, from `listRules`.
/// A counter that was not read is left out, never shown as zero. The extension counts no
/// would-drop (shadow) verdicts yet, so there is none.
public struct FlowTally: Hashable, Sendable {
  public struct Item: Hashable, Sendable {
    /// The app's word, such as "Allowed".
    public let label: String
    public let value: Int
  }

  public let items: [Item]

  /// - Parameters:
  ///   - counters: The extension's flow counters, nil when they were not read.
  ///   - rules: How many rules the extension holds, nil when they were not read.
  public init(counters: FlowCounters?, rules: Int?) {
    var items: [Item] = []
    if let counters {
      // Every flow is allowed or dropped (`FlowVerdict`).
      items.append(
        Item(label: "Allowed", value: max(0, counters.flowsSeen - counters.flowsDropped)))
      items.append(Item(label: "Dropped", value: counters.flowsDropped))
    }
    if let rules { items.append(Item(label: "Rules", value: rules)) }
    self.items = items
  }
}
