/// Whether the network still works through a newly saved filter, so the app can keep it without a
/// click or remove it at once; the 60-second countdown (`KeepFilterCountdown`) stays the fallback
/// whenever the check cannot decide.
///
/// The app asks each of `probes` once just before it saves the filter (the baseline), then in up to
/// `rounds` rounds after it: one HEAD request each, redirects not followed, no cookies, no cache,
/// nothing sent beyond the request. Any HTTP answer counts as reached, a redirect included: the
/// point is that the connection got through. Only probes reached at the baseline count afterwards,
/// so a site that was down, or a Mac that was offline, before the filter was turned on makes the
/// check undecided rather than failed.
///
/// - Keep: one round in which at least `minimumReached` of those probes get through, and the
///   extension's count of flows seen rose across that round by at least as many: evidence that the
///   filter was in their path. Never on the strength of a single host.
/// - Remove: every round over, and in every round every one of those probes failed for a reason
///   that means no connection (`Outcome.unreached`). Several rounds a few seconds apart, so the
///   brief drop of connections while a filter starts does not count.
/// - Otherwise undecided: the countdown and the person decide.
public enum NetworkCheck {
  /// Well-known HTTPS addresses that the development filter allows (it drops only `example.com`
  /// and its subdomains), each answering with a small fixed page.
  public static let probes = [
    "https://www.apple.com/library/test/success.html",
    "https://www.google.com/generate_204",
    "https://www.cloudflare.com/cdn-cgi/trace",
  ]

  /// The host names of `probes`, as the app shows them.
  public static let hostNames = ["www.apple.com", "www.google.com", "www.cloudflare.com"]

  /// How many probes have to get through, both before and after the save, to keep the filter.
  public static let minimumReached = 2

  /// How many rounds the app probes after the save before it may remove the filter.
  public static let rounds = 3

  /// How long the app waits for one probe.
  public static var timeout: Duration { .seconds(5) }

  /// How long after the save the app waits before the first round, and between rounds.
  public static var roundDelay: Duration { .seconds(3) }

  /// The least countdown left at which the check may still decide, so a late answer leaves the
  /// decision to the person.
  public static let minimumSecondsLeft = 5

  public enum Outcome: Equatable, Sendable {
    /// An HTTP answer came back.
    case reached
    /// No connection: refused, lost, timed out, no route or no name.
    case unreached
    /// Failed for another reason, such as TLS, which says nothing about the filter.
    case inconclusive

    /// The outcome of a request that failed with `URLError` code `code`.
    public init(urlErrorCode code: Int) {
      self = Self.connectivityCodes.contains(code) ? .unreached : .inconclusive
    }

    /// `URLError` codes that mean the connection did not get through: timed out (-1001), cannot
    /// find host (-1003), cannot connect to host (-1004), network connection lost (-1005), DNS
    /// lookup failed (-1006), not connected to the internet (-1009), data not allowed (-1020).
    public static let connectivityCodes: Set<Int> = [
      -1001, -1003, -1004, -1005, -1006, -1009, -1020,
    ]
  }

  /// One round of probes after the save.
  public struct Round: Equatable, Sendable {
    /// In the order of `probes`.
    public var outcomes: [Outcome]
    /// The rise in the extension's count of flows seen across the round (`filterSaw(before:after:)`),
    /// nil when it could not be asked.
    public var filterSaw: Int?

    public init(_ outcomes: [Outcome], filterSaw: Int?) {
      self.outcomes = outcomes
      self.filterSaw = filterSaw
    }
  }

  public enum Undecided: Equatable, Sendable {
    /// Fewer than `minimumReached` probes got through before the filter was turned on.
    case offlineBefore
    /// Some got through the filter, but never `minimumReached` in one round, or some failed for
    /// reasons that say nothing about the filter.
    case tooFewReached
    /// They got through, but the extension did not report seeing them.
    case notSeenByFilter
    /// The countdown has ended or nearly so, or is not running, or the outcomes do not match.
    case tooLate
  }

  public enum Verdict: Equatable, Sendable {
    /// The network works through the filter: keep it.
    case keep
    /// Not decided yet: probe another round.
    case probeAgain
    /// Leave it to the countdown and the person.
    case fallBack(Undecided)
    /// Nothing that got through before got through the filter in any round: remove it now.
    case remove
  }

  /// The decision after the rounds so far, with `secondsLeft` on the countdown (nil when it is not
  /// counting).
  public static func decide(baseline: [Outcome], rounds done: [Round], secondsLeft: Int?) -> Verdict
  {
    guard let secondsLeft, secondsLeft >= minimumSecondsLeft, baseline.count == probes.count,
      done.allSatisfy({ $0.outcomes.count == probes.count })
    else { return .fallBack(.tooLate) }
    let reachable = baseline.indices.filter { baseline[$0] == .reached }
    guard reachable.count >= minimumReached else { return .fallBack(.offlineBefore) }
    for round in done {
      let through = reachable.filter { round.outcomes[$0] == .reached }.count
      if through >= minimumReached, let saw = round.filterSaw, saw >= through { return .keep }
    }
    guard done.count >= rounds else { return .probeAgain }
    if done.allSatisfy({ round in reachable.allSatisfy { round.outcomes[$0] == .unreached } }) {
      return .remove
    }
    let enoughThrough = done.contains { round in
      reachable.filter { round.outcomes[$0] == .reached }.count >= minimumReached
    }
    return .fallBack(enoughThrough ? .notSeenByFilter : .tooFewReached)
  }

  /// The rise in the extension's count of flows seen from `before` to `after`, or nil when either
  /// is unknown or the count went back.
  public static func filterSaw(before: Int?, after: Int?) -> Int? {
    guard let before, let after, after >= before else { return nil }
    return after - before
  }

  /// Where the check is, for the window.
  public enum Phase: Equatable, Sendable {
    case idle
    /// Probing before the save.
    case baseline
    /// Probing through the saved filter, round `round` of `rounds`.
    case checking(round: Int)
    case decided(Verdict)

    /// What the app says about it, or nil when there is nothing to say.
    public var sentence: String? {
      let hosts = NetworkCheck.hostNames.joined(separator: ", ")
      return switch self {
      case .idle, .decided(.probeAgain):
        nil
      case .baseline:
        "Checking that \(hosts) load before the filter is turned on…"
      case .checking(let round):
        "Checking that \(hosts) still load through the filter (round \(round) of"
          + " \(NetworkCheck.rounds))…"
      case .decided(.keep):
        "The network still works through the filter, so it was kept."
      case .decided(.remove):
        "The network stopped working with the filter on: none of \(hosts) loaded through it, so the"
          + " filter was removed. Click Install Filter to try again."
      case .decided(.fallBack(.offlineBefore)):
        "The network could not be checked: those sites did not load before the filter was turned"
          + " on. If other sites still load, click Keep Filter."
      case .decided(.fallBack(.tooFewReached)):
        "Only some of those sites loaded through the filter. If other sites still load, click Keep"
          + " Filter."
      case .decided(.fallBack(.notSeenByFilter)):
        "Those sites loaded, but the filter did not report seeing them, so the app cannot tell"
          + " whether it works. If other sites still load, click Keep Filter."
      case .decided(.fallBack(.tooLate)):
        "The network check did not finish in time. If other sites still load, click Keep Filter."
      }
    }
  }
}
