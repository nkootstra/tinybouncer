/// Whether the app runs from where macOS activates system extensions: the Applications folder at
/// the root of the startup disk. `~/Applications`, a disk image, the build folder and a copy macOS
/// moved aside to run it (App Translocation) do not count; from there activation fails with
/// `OSSystemExtensionErrorUnsupportedParentBundleLocation`.
public enum AppLocation: Equatable, Sendable {
  case applications
  case elsewhere

  /// `bundlePath` is the app bundle's absolute path, with symbolic links resolved. A path with
  /// `.` or `..` components counts as elsewhere rather than being guessed at.
  public init(bundlePath: String) {
    let components = bundlePath.split(separator: "/", omittingEmptySubsequences: false)
    let inApplications =
      bundlePath.hasPrefix("/Applications/") && components.count >= 3
      && !components.dropFirst().contains(where: { $0.isEmpty || $0 == "." || $0 == ".." })
    self = inApplications ? .applications : .elsewhere
  }

  /// Whether Install filter may ask macOS to activate the extension.
  public var canActivate: Bool { self == .applications }

  /// What the app says when it runs from elsewhere, and when activation fails for that reason.
  public static let elsewhereSentence =
    "Tiny Bouncer is not running from the Applications folder, so macOS will not turn on its"
    + " extension. Quit it, move it to /Applications and open it from there."
}
