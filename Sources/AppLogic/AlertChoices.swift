import ControlAPI
import Foundation
import TinyBouncerCore

/// What the person may pick for one alert: only the choices its facts support, so the panel never
/// offers an answer the service would refuse or one that names more than the alert knows.
///
/// - A host is offered when the connection has a name or an address; a whole domain only when
///   the name has a registrable domain, and never for a summary of many places.
/// - A port is offered when the connection has one.
/// - How long: once, an hour, until the program quits and always. A program that has no code ID
///   and no path, or an alert that was missed, takes no `once`: for the first nothing lasting can
///   name it, so only `once` is offered; for the second nothing is held, so `once` would do
///   nothing.
/// - An alert this app cannot answer (`AlertCard.canAnswer`) offers nothing.
public struct AlertChoices: Hashable, Sendable {
  public let servers: [AlertServer]
  public let ports: [AlertPort]
  public let durations: [AlertDuration]
  /// The domain a whole-domain answer covers, escaped, when it is offered: the person sees what
  /// it would name before choosing it.
  public let domain: String?
  /// The host a this-host answer covers, escaped; nil when it covers none.
  public let host: String?
  /// Whether anything can be answered.
  public let canAnswer: Bool

  /// How long an answer made for an hour lasts.
  public static let hour = AlertDuration.hours(1)

  public init(_ card: AlertCard) {
    let alert = card.alert
    canAnswer = card.canAnswer
    var servers: [AlertServer] = []
    let named = alert.hostname.flatMap { $0.isEmpty ? nil : $0 }
    if named != nil || alert.address != nil {
      servers.append(.thisHost)
      host =
        named.map { shown($0, limit: RuleWords.identifyingLimit) }
        ?? alert.address.map(
          \.description)
    } else {
      host = nil
    }
    if !card.isSummary, let named, let domain = RegistrableDomain.of(hostname: named) {
      servers.append(.wholeDomain)
      self.domain = shown(domain.text, limit: RuleWords.identifyingLimit)
    } else {
      domain = nil
    }
    servers.append(.anyServer)
    self.servers = canAnswer ? servers : []
    ports = canAnswer ? (alert.port == nil ? [.anyPort] : [.thisPort, .anyPort]) : []
    if !canAnswer {
      durations = []
    } else if card.program == .unknown {
      durations = [.once]
    } else if card.isMissed {
      durations = [Self.hour, .untilQuit, .always]
    } else {
      durations = [.once, Self.hour, .untilQuit, .always]
    }
  }
}

/// The person's pick for one alert, starting from the quiet defaults: Allow, this host, this port,
/// for ever (the narrowest place; the longest time). Nothing broad is preselected, and Deny stays
/// one click. Whatever is set is kept to what `AlertChoices` offers, so a selection always names
/// an answer the alert supports; an alert that offers no `always` starts at its first duration.
public struct AlertSelection: Hashable, Sendable {
  public private(set) var verdict: AlertVerdict
  public private(set) var server: AlertServer
  public private(set) var port: AlertPort
  public private(set) var duration: AlertDuration
  public let choices: AlertChoices

  public init(_ choices: AlertChoices) {
    self.choices = choices
    verdict = .allow
    // The narrowest offered; a connection with no name and no address can only be any server.
    server = choices.servers.first ?? .anyServer
    port = choices.ports.first ?? .anyPort
    duration =
      choices.durations.contains(.always) ? .always : (choices.durations.first ?? .once)
  }

  public mutating func set(verdict: AlertVerdict) { self.verdict = verdict }

  public mutating func set(server: AlertServer) {
    if choices.servers.contains(server) { self.server = server }
  }

  public mutating func set(port: AlertPort) {
    if choices.ports.contains(port) { self.port = port }
  }

  public mutating func set(duration: AlertDuration) {
    if choices.durations.contains(duration) { self.duration = duration }
  }

  /// The answer this selection makes.
  public var choice: AlertChoice {
    AlertChoice(verdict: verdict, server: server, port: port, duration: duration)
  }

  /// Whether sending it waits for the owner's Touch ID or password: an allow that is broad
  /// (`AlertChoice.needsPresence`).
  public var needsPresence: Bool { choice.needsPresence }

  /// Whether it can be sent: something is offered.
  public var canSend: Bool { choices.canAnswer }
}

/// The answer in the app's words, for the button and the reason the system shows when it asks
/// the owner to confirm. Never text a program chose, but for the host and domain, escaped.
public enum AlertWords {
  public static func verdict(_ verdict: AlertVerdict) -> String {
    verdict == .allow ? "Allow" : "Deny"
  }

  public static func server(_ server: AlertServer, choices: AlertChoices) -> String {
    switch server {
    case .thisHost: choices.host.map { "This host: \($0)" } ?? "This host"
    case .wholeDomain:
      choices.domain.map { "Whole domain: \($0) and its subdomains" } ?? "Whole domain"
    case .anyServer: "Any server"
    }
  }

  public static func port(_ port: AlertPort, alert: ConnectionAlert) -> String {
    switch port {
    case .thisPort: alert.port.map { "This port: \($0)" } ?? "This port"
    case .anyPort: "Any port"
    }
  }

  public static func duration(_ duration: AlertDuration) -> String {
    switch duration {
    case .once: "Once"
    case .hours(let hours): hours == 1 ? "1 hour" : "\(hours) hours"
    case .untilQuit: "Until the program quits"
    case .untilLogout: "Until you log out"
    case .always: "Always"
    }
  }

  /// What the answer does, as one sentence for the owner to confirm: "allow this program to
  /// reach any server on any port for ever".
  public static func reason(_ selection: AlertSelection, alert: ConnectionAlert) -> String {
    let choice = selection.choice
    let place: String
    switch choice.server {
    case .thisHost: place = selection.choices.host ?? "this host"
    case .wholeDomain:
      place = selection.choices.domain.map { "\($0) and its subdomains" } ?? "this domain"
    case .anyServer: place = "any server"
    }
    let port =
      choice.port == .anyPort ? "any port" : "port \(alert.port.map { String($0) } ?? "")"
    let lasting: String
    switch choice.duration {
    case .once: lasting = "this once"
    case .hours(let hours): lasting = "for \(hours == 1 ? "1 hour" : "\(hours) hours")"
    case .untilQuit: lasting = "until it quits"
    case .untilLogout: lasting = "until you log out"
    case .always: lasting = "for ever"
    }
    return
      "\(choice.verdict == .allow ? "allow" : "deny") a program to reach \(place) on \(port) \(lasting)"
  }
}
