import ControlAPI

/// Why a request from the app got no answer from the system extension, which the call itself only
/// reports as `ControlError.unavailable`.
public enum SystemReachFailure: Hashable, Sendable {
  /// No connection: the extension is not running, or the system did not let this app through its
  /// code-signing requirement. XPC tells the two apart only in the extension's own log.
  case notReached
  /// The extension answered and refused to serve this app as the access it asked for.
  case refused
}

#if os(macOS)
  extension SystemReachFailure {
    package init(_ failure: KeptXPCTransport.Failure) {
      self =
        switch failure {
        case .refused: .refused
        case .noConnection, .connection, .ended, .emptyAnswer, .timedOut: .notReached
        }
    }
  }
#endif

extension ControlClient {
  /// The app's client of the system extension, or nil when this process is not the app signed
  /// by a team in an app bundle, such as an unsigned build or a test run: nothing is ever sent
  /// from those. It asks to be served as the app, on one connection kept for the process; the
  /// role it gets is the extension's decision from the app's signature, never the app's.
  ///
  /// `reachFailed` is told why each request that got no answer failed, just before that call
  /// throws `ControlError.unavailable`.
  public static func app(
    reachFailed: @escaping @Sendable (SystemReachFailure) -> Void = { _ in }
  ) -> ControlClient? {
    #if os(macOS)
      SystemEndpoint.transportForTheApp(reachFailed: reachFailed).map {
        ControlClient(transport: $0)
      }
    #else
      nil
    #endif
  }
}
