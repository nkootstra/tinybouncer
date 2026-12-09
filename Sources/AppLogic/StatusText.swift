/// Text from the system (error descriptions, extension versions) as the app's status line shows
/// it: unchanged, but never longer than `limit` characters, so a long or hostile string cannot
/// push the controls out of the window.
public enum StatusText {
  public static let limit = 300

  public static func capped(_ text: String, limit: Int = limit) -> String {
    guard text.count > limit else { return text }
    return String(text.prefix(max(limit - 1, 0))) + "…"
  }
}
