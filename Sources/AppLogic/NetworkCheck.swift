/// Whether the network still works through a newly saved filter, so the app can keep it without a
/// click; the 60-second countdown (`KeepFilterCountdown`) stays the fallback whenever the check
/// cannot decide.
///
/// The app asks each of `probes` once just before it saves the filter (the baseline) and once a
/// few seconds after: one HEAD request each, redirects not followed, no cookies, no cache, nothing
/// sent beyond the request. Any HTTP answer counts as reached, a redirect included: the point is
/// that the connection got through. Only probes reached at the baseline count afterwards, so a
/// site that was down, or a Mac that was offline, before the filter was turned on makes the check
/// undecided rather than failed. The filter is never kept on the strength of a single host, nor
/// without evidence that it was in the path: the extension's count of flows it has seen has to
/// rise across the second run by at least the number of probes that got through, or the check
/// leaves the decision to the countdown.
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

  /// How long the app waits for one probe.
  public static var timeout: Duration { .seconds(5) }

  /// How long after the save the app waits before probing, so the filter is likely in the path;
  /// the decision does not rely on it (`filterSaw`).
  public static var settleDelay: Duration { .seconds(3) }

  /// The least countdown left at which the check may still keep the filter, so a late answer
  /// leaves the decision to the person.
  public static let minimumSecondsLeft = 5

  public enum Outcome: Equatable, Sendable {
    /// An HTTP answer came back.
    case reached
    /// No answer: an error, a refused connection or the timeout.
    case unreached
  }

  public enum Undecided: Equatable, Sendable {
    /// Fewer than `minimumReached` probes got through before the filter was turned on.
    case offlineBefore
    /// Some got through the filter, but fewer than `minimumReached`.
    case tooFewReached
    /// The countdown has ended or nearly so, or is not running.
    case tooLate
    /// The extension did not report seeing the probes, or could not be asked.
    case notSeenByFilter
  }

  public enum Verdict: Equatable, Sendable {
    /// The network works through the filter: keep it.
    case keep
    /// Leave it to the countdown and the person.
    case fallBack(Undecided)
    /// Every probe that got through before fails through the filter: remove it now.
    case remove
  }

  /// The decision from the `baseline` and `after` outcomes, in the order of `probes`, with
  /// `filterSaw` the rise in the extension's count of flows seen across the second run (nil when
  /// it could not be asked, or its count went back, as after a restart of the extension) and
  /// `secondsLeft` on the countdown (nil when it is not counting).
  public static func decide(
    baseline: [Outcome], after: [Outcome], filterSaw: Int?, secondsLeft: Int?
  ) -> Verdict {
    guard let secondsLeft, secondsLeft >= minimumSecondsLeft,
      baseline.count == probes.count, after.count == probes.count
    else { return .fallBack(.tooLate) }
    let reachedBefore = baseline.indices.filter { baseline[$0] == .reached }
    guard reachedBefore.count >= minimumReached else { return .fallBack(.offlineBefore) }
    let reachedAfter = reachedBefore.filter { after[$0] == .reached }.count
    if reachedAfter == 0 { return .remove }
    guard reachedAfter >= minimumReached else { return .fallBack(.tooFewReached) }
    guard let filterSaw, filterSaw >= reachedAfter else { return .fallBack(.notSeenByFilter) }
    return .keep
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
    /// Probing through the saved filter.
    case checking
    case decided(Verdict)

    /// What the app says about it, or nil when there is nothing to say.
    public var sentence: String? {
      let hosts = NetworkCheck.hostNames.joined(separator: ", ")
      return switch self {
      case .idle:
        nil
      case .baseline:
        "Checking that \(hosts) load before the filter is turned on…"
      case .checking:
        "Checking that \(hosts) still load through the filter…"
      case .decided(.keep):
        "The network still works through the filter, so it was kept."
      case .decided(.remove):
        "None of \(hosts) loaded through the filter, so it is being removed."
      case .decided(.fallBack(.offlineBefore)):
        "The network could not be checked: those sites did not load before the filter was turned"
          + " on. If other sites still load, click Keep Filter."
      case .decided(.fallBack(.tooFewReached)):
        "Only some of those sites loaded through the filter. If other sites still load, click Keep"
          + " filter."
      case .decided(.fallBack(.notSeenByFilter)):
        "Those sites loaded, but the filter did not report seeing them, so the app cannot tell"
          + " whether it works. If other sites still load, click Keep Filter."
      case .decided(.fallBack(.tooLate)):
        "The network check did not finish in time. If other sites still load, click Keep Filter."
      }
    }
  }
}
