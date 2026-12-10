/// Which part of the file system an executable lives in, coarse enough to log in public: it names
/// no user, project or app, only the kind of place.
///
/// The places follow the App Sandbox profile: it lets a sandboxed process read `system`,
/// `library` (except some of it), `applications` and `bin`, and not the rest, such as a home
/// folder, Homebrew under `opt` or `usrLocal`, or `libexec`. A lookup that fails reading the
/// executable from one of the others points at the sandbox.
public enum ExecutablePlace: String, Hashable, Sendable, CaseIterable {
  /// `/System`, with the cryptexes under `/System/Volumes/Preboot/Cryptexes`.
  case system
  case library
  case applications
  /// `/bin`, `/sbin`, `/usr/bin` and `/usr/sbin`.
  case bin
  /// `/usr/libexec`.
  case libexec
  /// `/usr/local`.
  case usrLocal
  /// `/opt`, where Homebrew lives on Apple silicon.
  case opt
  /// A home folder: `/Users`, or root's at `/var/root`.
  case home
  /// An app that macOS runs from a randomized copy under `/var/folders` (App Translocation).
  case translocated
  /// `/tmp`, `/var/tmp` and the rest of `/var/folders`.
  case temporary
  /// A mounted volume, such as a disk image.
  case volumes
  /// Anywhere else, and any path that is not absolute or has a `..`.
  case other

  /// The place of `path`, decided on whole components, so `/Applications2` is not
  /// `/Applications`. The data volume's own spelling (`/System/Volumes/Data/...`) and `/private`
  /// are looked through.
  public init(path: String) {
    var parts = path.split(separator: "/").map(String.init)
    guard path.hasPrefix("/"), !parts.contains("..") else {
      self = .other
      return
    }
    if parts.starts(with: ["System", "Volumes", "Data"]) { parts.removeFirst(3) }
    if parts.starts(with: ["System", "Volumes", "Preboot", "Cryptexes"]) {
      self = .system
      return
    }
    if parts.first == "private" { parts.removeFirst() }
    self = Self.place(of: parts)
  }

  private static func place(of parts: [String]) -> ExecutablePlace {
    func under(_ prefix: String...) -> Bool {
      parts.count > prefix.count && parts.starts(with: prefix)
    }
    if under("System") { return .system }
    if under("Library") { return .library }
    if under("Applications") { return .applications }
    if under("bin") || under("sbin") || under("usr", "bin") || under("usr", "sbin") { return .bin }
    if under("usr", "libexec") { return .libexec }
    if under("usr", "local") { return .usrLocal }
    if under("opt") { return .opt }
    if under("Users") || under("var", "root") { return .home }
    if under("var", "folders") {
      return parts.contains("AppTranslocation") ? .translocated : .temporary
    }
    if under("tmp") || under("var", "tmp") { return .temporary }
    if under("Volumes") { return .volumes }
    return .other
  }
}
