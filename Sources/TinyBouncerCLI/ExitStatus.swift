import ControlAPI

/// The exit codes of `tinybouncer`. Scripts and agents branch on them, so they never change.
enum ExitStatus {
  static let success: Int32 = 0
  static let failure: Int32 = 1
  static let usage: Int32 = 2

  static func of(_ error: ControlError) -> Int32 {
    switch error {
    case .notPermitted: 3
    case .needsApproval: 4
    case .unavailable: 5
    case .notFound, .invalidRequest, .unsupportedVersion, .unsupportedCall, .unrecognized,
      .undecodableAnswer:
      failure
    }
  }
}
