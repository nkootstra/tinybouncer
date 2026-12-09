/// Why a store operation failed.
public enum StoreError: Error, Equatable, Sendable {
  /// SQLite refused the call. `code` is the extended result code (for example 1555,
  /// `SQLITE_CONSTRAINT_PRIMARYKEY`); `message` is SQLite's own text, which can quote the file's
  /// schema and so is untrusted.
  case sqlite(code: Int32, message: String)
  /// The SQLite linked at run time is older than `SQLiteLibrary.minimumVersionNumber`.
  case unsupportedSQLite(version: String)
  /// A system call on the database's files failed with `errno`.
  case file(operation: String, errno: Int32)
  /// A setting did not take: SQLite reported `actual` after being asked for something else.
  case settingRefused(name: String, actual: String)
  /// SQL text that is not exactly one statement, a parameter index out of range, or a call the
  /// store never makes.
  case misuse(String)
  /// A migration left a table that is not STRICT.
  case notStrict(table: String)
  /// A migration left a row whose foreign key has no parent.
  case foreignKeyViolation(table: String)

  /// The primary result code (the low byte of the extended code), or nil when SQLite did not
  /// fail.
  public var primarySQLiteCode: Int32? {
    if case .sqlite(let code, _) = self { return code & 0xFF }
    return nil
  }
}
