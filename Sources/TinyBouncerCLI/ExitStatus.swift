import ControlAPI

/// The exit codes of `tinybouncer`. Scripts and agents branch on them, so they never change.
enum ExitStatus {
  static let success: Int32 = 0
  static let failure: Int32 = 1
  static let usage: Int32 = 2
  /// The change was filed as a proposal for a person to approve, and nothing changed yet:
  /// `rules add`, `rules update`, `rules remove`, `rules import`, `mode set` and `filter pause`
  /// without `--dry-run`. Not an error: the answer goes to standard output.
  static let proposed: Int32 = 4

  static func of(_ error: ControlError) -> Int32 {
    switch error {
    case .notPermitted: 3
    case .unavailable: 5
    case .notFound, .alreadyExists, .revisionConflict, .tooManyProposals, .notPending,
      .invalidRequest, .storeUnavailable, .unsupportedVersion, .unsupportedCall, .unrecognized,
      .undecodableAnswer:
      failure
    }
  }
}
