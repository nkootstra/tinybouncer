import Foundation

/// What a page says when it has nothing to list: a title, one sentence that confirms what is true,
/// a symbol and the actions that lead on. Pure; the view draws it as a `ContentUnavailableView`
/// and maps each `Action` onto what the window already does.
public struct EmptyState: Equatable, Sendable {
  /// A button an empty page offers.
  public enum Action: Hashable, Sendable {
    case openActivity
    case openOverview
    case openSetup
    case copyMCPSetup
    case clearFilter
    case showHidden
    case refresh

    public var title: String {
      switch self {
      case .openActivity: "Open Activity"
      case .openOverview: "Open Overview"
      case .openSetup: "Open Setup"
      case .copyMCPSetup: "Copy MCP Setup"
      case .clearFilter: "Clear Filter"
      case .showHidden: "Show Hidden"
      case .refresh: "Refresh"
      }
    }
  }

  public let title: String
  public let sentence: String
  public let symbol: String
  public let actions: [Action]
  /// A date the view shows after the sentence, such as when the last request was settled.
  public let date: Date?

  init(
    _ title: String, _ sentence: String, symbol: String, actions: [Action] = [], date: Date? = nil
  ) {
    self.title = title
    self.sentence = sentence
    self.symbol = symbol
    self.actions = actions
    self.date = date
  }

  /// Requests with none waiting. `agentAccessOn` is nil while the status is not read.
  public static func requests(
    agentAccessOn: Bool?, lastResolved: ProposalCard?, mcpAvailable: Bool
  ) -> EmptyState {
    var sentence = "No agent or tool is waiting for a decision."
    var date: Date?
    if let last = lastResolved {
      sentence += " The last one was \(last.status)"
      if let at = last.resolvedAt {
        sentence += " on"
        date = at
      } else {
        sentence += "."
      }
    }
    if agentAccessOn == false {
      let tail = mcpAvailable ? " or copy the MCP setup for an agent" : ""
      return EmptyState(
        "No requests waiting",
        sentence + (date == nil ? " " : ". ")
          + "Agent access is off, so no agent can ask. Turn it on in Overview\(tail).",
        symbol: "tray", actions: [.openOverview] + (mcpAvailable ? [.copyMCPSetup] : []),
        date: date)
    }
    return EmptyState(
      "No requests waiting", sentence, symbol: "tray", actions: [.openActivity], date: date)
  }

  /// Activity when no row shows; nil when `visible` is more than zero. `total` is every flow read,
  /// `hidden` the programs hidden, `filtering` whether the search field has words.
  public static func activity(total: Int, visible: Int, filtering: Bool, hidden: Int) -> EmptyState?
  {
    guard visible == 0 else { return nil }
    if total == 0 {
      return EmptyState(
        "No flows to show",
        "The extension has not reported a connection yet. They show here as programs connect;"
          + " Refresh asks again.",
        symbol: "list.bullet.rectangle", actions: [.refresh])
    }
    switch (filtering, hidden > 0) {
    case (true, true):
      return EmptyState(
        "Nothing matches",
        "The filter and \(hidden) hidden \(hidden == 1 ? "app" : "apps") leave no flow to show.",
        symbol: "line.3.horizontal.decrease.circle", actions: [.clearFilter, .showHidden])
    case (true, false):
      return EmptyState(
        "No flow matches the filter",
        "\(total) \(total == 1 ? "flow is" : "flows are") read, and"
          + " none matches what you typed.",
        symbol: "magnifyingglass", actions: [.clearFilter])
    default:
      return EmptyState(
        "Every flow is from a hidden app",
        "\(hidden) hidden \(hidden == 1 ? "app is" : "apps are") left out of the table.",
        symbol: "eye.slash", actions: [.showHidden])
    }
  }

  /// Rules when the person has none of their own; nil when they have. `builtIn` is the built-in
  /// rules the extension holds.
  public static func rules(own: Int, builtIn: Int) -> EmptyState? {
    guard own == 0 else { return nil }
    let applying =
      builtIn == 0
      ? "No rule applies yet."
      : "\(builtIn) built-in \(builtIn == 1 ? "rule" : "rules") still apply, shown below."
    return EmptyState(
      "No rules of your own",
      applying + " To make one, right-click a flow in Activity and choose Block or Allow.",
      symbol: "list.bullet", actions: [.openActivity])
  }

  /// Overview when the app cannot reach the extension: the reason as `ConnectionWords` give it,
  /// and the way to fix it. Nil while connected or still connecting.
  public static func overview(
    _ words: ConnectionWords, state: ConnectionState, showingSetup: Bool
  ) -> EmptyState? {
    guard !state.isConnected, !words.isConnecting else { return nil }
    let fixing: [Action] =
      switch state {
      case .notThisBuild: []
      default:
        words.headline == StaleDoor.headline
          ? [] : (showingSetup ? [.openSetup] : []) + [.refresh]
      }
    return EmptyState(
      words.headline, words.detail ?? "", symbol: "bolt.horizontal.circle", actions: fixing)
  }
}
