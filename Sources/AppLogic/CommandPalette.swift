import ControlAPI
import Foundation
import TinyBouncerCore

/// What the command palette can do, each case one thing the window already does elsewhere: the
/// view maps it onto that existing action (a sidebar row, a `PersonChange`, the agent switches,
/// the toolbar menu), so the palette decides nothing about policy.
public enum PaletteAction: Hashable, Sendable {
  case go(SidebarItem)
  case pause(minutes: Int)
  case resume
  case setMode(OperationMode)
  case setAgentAccess(on: Bool)
  case setNarrowAllow(on: Bool)
  case copyMCPSetup
  /// Go to Activity with its search field set to `search`, such as `app:safari`.
  case showActivity(search: String)
  case installFilter
  case removeFilter
  /// Opens the confirmation; nothing is removed until the person confirms it there.
  case uninstall
}

/// One line of the palette.
public struct PaletteItem: Hashable, Sendable, Identifiable {
  public let action: PaletteAction
  public let title: String
  /// The SF Symbol.
  public let symbol: String
  /// Other words that find it.
  public let keywords: [String]

  public var id: PaletteAction { action }
}

/// The command palette: which actions exist for the state the window is in, and which of them a
/// typed query finds, best first. Pure; it reads no clock and calls nothing.
public struct CommandPalette: Sendable {
  /// What decides which actions exist.
  public struct Context: Sendable {
    public var status: FirewallStatus?
    public var showingSetup: Bool
    /// Whether the app may install the filter from where it runs (the toolbar's Install Filter).
    public var canInstall: Bool
    public var uninstalling: Bool
    /// Whether this copy of the app has a `tinybouncer-mcp` to copy the entry for.
    public var mcpAvailable: Bool

    public init(
      status: FirewallStatus?, showingSetup: Bool, canInstall: Bool, uninstalling: Bool,
      mcpAvailable: Bool
    ) {
      self.status = status
      self.showingSetup = showingSetup
      self.canInstall = canInstall
      self.uninstalling = uninstalling
      self.mcpAvailable = mcpAvailable
    }
  }

  public let context: Context

  public init(_ context: Context) {
    self.context = context
  }

  /// The longest value of an `app:` or `host:` query that is offered, so what the person typed
  /// stays a line.
  public static let longestSearchValue = 80

  /// Every action that exists now, in the order an empty query lists them.
  public var items: [PaletteItem] {
    var items = SidebarItem.rows(showingSetup: context.showingSetup).map { item in
      PaletteItem(
        action: .go(item), title: "Go to \(item.title)", symbol: item.symbol,
        keywords: [item.title, "open", "show", "page"])
    }
    if let status = context.status {
      items += filterItems(status) + modeItems(status) + agentItems(status)
    }
    if context.mcpAvailable {
      items.append(
        PaletteItem(
          action: .copyMCPSetup, title: "Copy MCP setup", symbol: "doc.on.clipboard",
          keywords: ["agent", "claude", "server", "json", "config"]))
    }
    if context.canInstall {
      items.append(
        PaletteItem(
          action: .installFilter, title: "Install filter", symbol: "arrow.down.circle",
          keywords: ["update", "activate", "extension", "add"]))
    }
    items.append(
      PaletteItem(
        action: .removeFilter, title: "Remove filter", symbol: "minus.circle",
        keywords: ["uninstall", "stop", "extension", "network"]))
    if !context.uninstalling {
      items.append(
        PaletteItem(
          action: .uninstall, title: "Uninstall Tiny Bouncer…", symbol: "trash",
          keywords: ["remove", "delete", "extension"]))
    }
    return items
  }

  private func filterItems(_ status: FirewallStatus) -> [PaletteItem] {
    if FilterWords.pausedUntil(status.filter) != nil {
      return [
        PaletteItem(
          action: .resume, title: "Resume filter", symbol: "play.circle",
          keywords: ["unpause", "end pause", "continue"])
      ]
    }
    guard FilterWords.canPause(status.filter) else { return [] }
    return PersonChange.pauseChoices.map { minutes in
      PaletteItem(
        action: .pause(minutes: minutes),
        title: "Pause filter for \(FilterWords.minutes(minutes))", symbol: "pause.circle",
        keywords: ["stop", "allow everything", "disable"])
    }
  }

  private func modeItems(_ status: FirewallStatus) -> [PaletteItem] {
    guard case .known(let current) = status.mode, status.storeIssue == nil else { return [] }
    return ModeWords.all.filter { $0 != current }.map { mode in
      PaletteItem(
        action: .setMode(mode), title: "Switch mode to \(ModeWords.title(mode))",
        symbol: "switch.2", keywords: ["change", "set", "unknown connections"])
    }
  }

  private func agentItems(_ status: FirewallStatus) -> [PaletteItem] {
    var items: [PaletteItem] = []
    let access = AgentAccessState(status)
    if access.canSwitch {
      items.append(
        PaletteItem(
          action: .setAgentAccess(on: !access.isOn),
          title: "Turn agent access \(access.isOn ? "off" : "on")", symbol: "sparkles",
          keywords: ["ai", "mcp", "switch"]))
    }
    let narrow = NarrowAllowState(status)
    if narrow.canSwitch {
      items.append(
        PaletteItem(
          action: .setNarrowAllow(on: !narrow.isOn),
          title: "Turn agents' narrow allows \(narrow.isOn ? "off" : "on")",
          symbol: "bolt.shield", keywords: ["ai", "mcp", "switch", "without asking"]))
    }
    return items
  }

  /// The items `query` finds, best first, for a query that may be a filter for Activity.
  ///
  /// An empty query finds everything, in listed order. Otherwise each word of the query must
  /// find the item, case and accents aside; the better the words match (title start, then the
  /// start of a word of the title, then inside it, then a keyword, then letters in order), the
  /// earlier it comes, ties in listed order. `app:` or `host:` with a value also offers showing
  /// Activity for it, first.
  public func results(for query: String) -> [PaletteItem] {
    let words = query.split(whereSeparator: \.isWhitespace).map(String.init)
    var found: [(item: PaletteItem, rank: Int, index: Int)] = []
    for (index, item) in items.enumerated() {
      if let rank = Self.rank(item, words: words) { found.append((item, rank, index)) }
    }
    found.sort { ($0.rank, $0.index) < ($1.rank, $1.index) }
    let matches = found.map(\.item)
    return Self.activityOffer(query).map { [$0] + matches } ?? matches
  }

  /// "Show Activity for app x", when `query` is `app:x` or `host:x` (the key in any case).
  static func activityOffer(_ query: String) -> PaletteItem? {
    let text = query.trimmingCharacters(in: .whitespacesAndNewlines)
    guard let colon = text.firstIndex(of: ":") else { return nil }
    let key = text[..<colon].lowercased()
    let value = text[text.index(after: colon)...].trimmingCharacters(in: .whitespaces)
    guard key == "app" || key == "host", !value.isEmpty, !value.contains(where: \.isWhitespace),
      value.count <= longestSearchValue
    else { return nil }
    let search = "\(key):\(value)"
    return PaletteItem(
      action: .showActivity(search: search), title: "Show Activity for \(key) \(value)",
      symbol: "list.bullet.rectangle", keywords: [])
  }

  private static func rank(_ item: PaletteItem, words: [String]) -> Int? {
    var total = 0
    for word in words {
      guard let rank = rank(item, word: word) else { return nil }
      total += rank
    }
    return total
  }

  /// Lower is better: 0 prefix of the title, 1 start of a title word, 2 inside the title, 3
  /// start of a keyword, 4 inside a keyword, 5 the letters in order in the title.
  private static func rank(_ item: PaletteItem, word: String) -> Int? {
    let needle = folded(word)
    let title = folded(item.title)
    if title.hasPrefix(needle) { return 0 }
    if startsAWord(title, needle) { return 1 }
    if title.contains(needle) { return 2 }
    let keywords = item.keywords.map(folded)
    if keywords.contains(where: { startsAWord($0, needle) }) { return 3 }
    if keywords.contains(where: { $0.contains(needle) }) { return 4 }
    if needle.count >= 2, isSubsequence(needle, of: title) { return 5 }
    return nil
  }

  private static func folded(_ text: String) -> String {
    text.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: nil)
  }

  private static func startsAWord(_ text: String, _ needle: String) -> Bool {
    text.split(whereSeparator: { !$0.isLetter && !$0.isNumber }).contains { $0.hasPrefix(needle) }
  }

  private static func isSubsequence(_ needle: String, of text: String) -> Bool {
    var rest = needle[...]
    for character in text where character == rest.first {
      rest = rest.dropFirst()
      if rest.isEmpty { return true }
    }
    return rest.isEmpty
  }
}
