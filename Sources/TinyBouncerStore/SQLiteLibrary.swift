import CSQLite

/// The SQLite library the process linked at run time: the operating system's, never a vendored
/// copy.
public enum SQLiteLibrary {
  /// The oldest SQLite the store accepts, as `sqlite3_libversion_number()` encodes it: 3.37.0,
  /// the first with STRICT tables.
  public static let minimumVersionNumber: Int32 = 3_037_000

  /// The version string, for example `3.45.1`.
  public static var version: String {
    String(cString: sqlite3_libversion())
  }

  /// The version as `major * 1_000_000 + minor * 1_000 + patch`.
  public static var versionNumber: Int32 {
    sqlite3_libversion_number()
  }

  /// The options the library was compiled with, without the `SQLITE_` prefix.
  public static var compileOptions: [String] {
    var options: [String] = []
    var index: Int32 = 0
    while let option = sqlite3_compileoption_get(index) {
      options.append(String(cString: option))
      index += 1
    }
    return options
  }
}
