import TinyBouncerCore

/// What the development build of the system extension decides for a new flow.
///
/// The development filter drops connections to one test domain and its subdomains, and allows
/// everything else, so signing, activation, filtering and removal can be tried on a real Mac
/// without risking its connectivity. It is not the policy: it decides only in the `shadow` stage,
/// where the rules' verdict is logged beside it (`PolicyOutcome`), and is retired in `enforce`.
public enum DevelopmentFilter {
  /// The one domain the development filter drops. It has to resolve, or a drop could not be told
  /// apart from a failed lookup.
  public static let blockedDomain: DNSName = "example.com"

  /// Whether to drop a flow to `remoteHostname`. A flow without a hostname is allowed: the
  /// development filter fails open.
  public static func shouldDrop(remoteHostname: String?) -> Bool {
    RemoteMatch.domain(blockedDomain).matches(hostname: remoteHostname, address: nil)
  }
}
