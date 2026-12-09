import CSQLite
import CSQLiteShim

/// One hardened SQLite connection.
///
/// Not `Sendable`, and never will be: Apple's SQLite is built with `THREADSAFE=2`, where a
/// connection must not be used from two threads at once, so the compiler keeps each instance
/// inside the one isolation domain that opened it. Get one from `open(at:schema:quickCheck:)` or
/// `openInMemory(schema:)`; both apply the same hardening before anything else runs. The
/// connection closes when the last reference to it, or to one of its statements, goes away.
public final class StoreDatabase {
  let handle: OpaquePointer

  private init(handle: OpaquePointer) {
    self.handle = handle
  }

  deinit {
    // close_v2 defers the close until every statement is finalized, so order does not matter.
    sqlite3_close_v2(handle)
  }

  // MARK: Opening

  /// Opens a connection with `flags` (always adding NOFOLLOW and EXRESCODE) and hardens it.
  static func connect(path: String, flags: Int32, kind: StoreKind) throws(StoreError)
    -> StoreDatabase
  {
    guard SQLiteLibrary.versionNumber >= SQLiteLibrary.minimumVersionNumber else {
      throw .unsupportedSQLite(version: SQLiteLibrary.version)
    }
    var raw: OpaquePointer?
    let status = sqlite3_open_v2(
      path, &raw, flags | SQLITE_OPEN_NOFOLLOW | SQLITE_OPEN_EXRESCODE, nil)
    guard let raw else { throw .misuse("sqlite3_open_v2 returned no connection") }
    guard status == SQLITE_OK else {
      let error = StoreError.sqlite(
        code: sqlite3_extended_errcode(raw), message: String(cString: sqlite3_errmsg(raw)))
      sqlite3_close_v2(raw)
      throw error
    }
    let database = StoreDatabase(handle: raw)
    try database.harden(kind: kind)
    return database
  }

  /// The settings every connection gets before it runs anything else. None of them writes to
  /// the file, so a file that turns out not to be ours is left as it was. Each is read back,
  /// and a setting that does not take fails the open.
  private func harden(kind: StoreKind) throws(StoreError) {
    for (option, on) in Self.switches {
      try setSwitch(option, on: on)
    }
    // Refuse to create triggers and views. The switches above only stop them from running or
    // being read; CREATE TRIGGER and CREATE VIEW still succeed without this.
    sqlite3_set_authorizer(
      handle,
      { _, action, _, _, _, _ in
        switch action {
        case SQLITE_CREATE_TRIGGER, SQLITE_CREATE_TEMP_TRIGGER, SQLITE_CREATE_VIEW,
          SQLITE_CREATE_TEMP_VIEW:
          return SQLITE_DENY
        default:
          return SQLITE_OK
        }
      }, nil)
    // An in-memory database has no file name and reports no mmap_size, as there is no file.
    let inMemory = sqlite3_db_filename(handle, "main").map { $0.pointee == 0 } ?? true
    let settings: [(name: String, value: String, expected: String)] = [
      ("foreign_keys", "ON", "1"),
      ("trusted_schema", "OFF", "0"),
      ("cell_size_check", "ON", "1"),
      ("mmap_size", "0", inMemory ? "" : "0"),
      ("busy_timeout", "5000", "5000"),
    ]
    for setting in settings {
      try setPragma(setting.name, to: setting.value, expecting: setting.expected)
    }
    try applyDurability(kind)
  }

  /// How durably commits are written. Set explicitly, because the defaults differ between
  /// builds of SQLite (Apple's, for one, turns auto_vacuum and checkpoint_fullfsync on), and
  /// applied again after the switch to WAL, which some builds use to change `synchronous`.
  func applyDurability(_ kind: StoreKind) throws(StoreError) {
    let settings: [(name: String, value: String, expected: String)] =
      switch kind {
      case .policy:
        [
          ("synchronous", "FULL", "2"),
          ("fullfsync", "ON", "1"),
          ("checkpoint_fullfsync", "ON", "1"),
          ("secure_delete", "ON", "1"),
        ]
      case .history:
        [
          ("synchronous", "NORMAL", "1"),
          ("fullfsync", "OFF", "0"),
          ("checkpoint_fullfsync", "ON", "1"),
          ("secure_delete", "FAST", "2"),
        ]
      }
    for setting in settings {
      try setPragma(setting.name, to: setting.value, expecting: setting.expected)
    }
  }

  static let switches: [(SQLiteSwitch, Bool)] = [
    (.defensive, true),
    (.doubleQuotedStringsInDDL, false),
    (.doubleQuotedStringsInDML, false),
    (.trustedSchema, false),
    (.loadExtension, false),
    (.triggers, false),
    (.views, false),
  ]

  private func setSwitch(_ option: SQLiteSwitch, on: Bool) throws(StoreError) {
    if option.isCompiledOut {
      guard !on else { throw .settingRefused(name: "\(option)", actual: "compiled out") }
      return
    }
    var result: Int32 = -1
    let status = tinybouncer_sqlite3_db_config_switch(handle, option.option, on ? 1 : 0, &result)
    guard status == SQLITE_OK else { throw failure(status) }
    guard result == (on ? 1 : 0) else {
      throw .settingRefused(name: "\(option)", actual: "\(result)")
    }
  }

  /// Sets a pragma from this module's own constants (pragmas take no bound parameters) and reads
  /// it back.
  func setPragma(_ name: String, to value: String, expecting expected: String) throws(StoreError) {
    try execute("PRAGMA \(name) = \(value)")
    let actual = try pragma(name)
    guard actual == expected else {
      throw .settingRefused(name: name, actual: actual)
    }
  }

  /// The value of a pragma as text, as SQLite reports it.
  func pragma(_ name: String) throws(StoreError) -> String {
    let rows = try query("PRAGMA \(name)")
    guard let value = rows.first?.first else { return "" }
    switch value {
    case .integer(let number): return "\(number)"
    case .text(let text): return text
    default: return "\(value)"
    }
  }

  // MARK: Switches

  /// Whether one of SQLite's per-connection switches is on. A feature the library was built
  /// without is off.
  public func isOn(_ option: SQLiteSwitch) throws(StoreError) -> Bool {
    if option.isCompiledOut { return false }
    var result: Int32 = -1
    let status = tinybouncer_sqlite3_db_config_switch(handle, option.option, -1, &result)
    guard status == SQLITE_OK else { throw failure(status) }
    return result == 1
  }

  // MARK: Statements

  /// Compiles exactly one SQL statement. Values go in through `StoreStatement.bind`, never into
  /// the text.
  public func prepare(_ sql: String) throws(StoreError) -> StoreStatement {
    var statement: OpaquePointer?
    var trailing = false
    let status = sql.withCString { text in
      var tail: UnsafePointer<CChar>?
      let status = sqlite3_prepare_v3(handle, text, -1, 0, &statement, &tail)
      if let tail {
        trailing = String(cString: tail).contains { !$0.isWhitespace }
      }
      return status
    }
    guard status == SQLITE_OK else { throw failure(status) }
    guard let statement else { throw .misuse("no SQL statement") }
    guard !trailing else {
      sqlite3_finalize(statement)
      throw .misuse("more than one SQL statement")
    }
    return StoreStatement(handle: statement, database: self)
  }

  /// Runs one statement with `values` bound to its parameters, discarding any rows.
  public func execute(_ sql: String, _ values: [StoreValue] = []) throws(StoreError) {
    let statement = try prepare(sql)
    try statement.bind(values)
    while try statement.step() {}
  }

  /// Runs one statement with `values` bound to its parameters and returns every row.
  public func query(_ sql: String, _ values: [StoreValue] = []) throws(StoreError)
    -> [[StoreValue]]
  {
    let statement = try prepare(sql)
    try statement.bind(values)
    var rows: [[StoreValue]] = []
    while try statement.step() {
      rows.append((0..<statement.columnCount).map { statement.value(at: $0) })
    }
    return rows
  }

  // MARK: Transactions

  /// Runs `body` in a `BEGIN IMMEDIATE` transaction, which takes the write lock at once. Commits
  /// when `body` returns and rolls back when it, or the commit, throws.
  public func transaction<Result>(
    _ body: (StoreDatabase) throws(StoreError) -> Result
  ) throws(StoreError) -> Result {
    try execute("BEGIN IMMEDIATE")
    do {
      let result = try body(self)
      try execute("COMMIT")
      return result
    } catch {
      if sqlite3_get_autocommit(handle) == 0 {
        // The original error matters more than a failed rollback, and SQLite rolls back on
        // close anyway.
        try? execute("ROLLBACK")
      }
      throw error
    }
  }

  // MARK: Errors

  func failure(_ status: Int32) -> StoreError {
    let code = sqlite3_extended_errcode(handle)
    return .sqlite(
      code: code == SQLITE_OK ? status : code, message: String(cString: sqlite3_errmsg(handle)))
  }
}

/// SQLite's per-connection on/off switches that the store sets.
public enum SQLiteSwitch: CaseIterable, Sendable {
  /// Refuses writes that could corrupt the file, such as through `writable_schema`.
  case defensive
  /// Accepts double-quoted strings as literals in CREATE statements.
  case doubleQuotedStringsInDDL
  /// Accepts double-quoted strings as literals in other statements.
  case doubleQuotedStringsInDML
  /// Lets the schema's own SQL call functions with side effects.
  case trustedSchema
  /// Lets `sqlite3_load_extension` and the SQL `load_extension()` load code.
  case loadExtension
  /// Runs triggers.
  case triggers
  /// Reads views.
  case views

  var option: Int32 {
    switch self {
    case .defensive: SQLITE_DBCONFIG_DEFENSIVE
    case .doubleQuotedStringsInDDL: SQLITE_DBCONFIG_DQS_DDL
    case .doubleQuotedStringsInDML: SQLITE_DBCONFIG_DQS_DML
    case .trustedSchema: SQLITE_DBCONFIG_TRUSTED_SCHEMA
    case .loadExtension: SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION
    case .triggers: SQLITE_DBCONFIG_ENABLE_TRIGGER
    case .views: SQLITE_DBCONFIG_ENABLE_VIEW
    }
  }

  /// The library was built without the feature, so the switch does not exist and the feature
  /// cannot be turned on. Apple's SQLite is built with SQLITE_OMIT_LOAD_EXTENSION, and refuses
  /// the load-extension switch with SQLITE_MISUSE.
  var isCompiledOut: Bool {
    switch self {
    case .loadExtension: sqlite3_compileoption_used("OMIT_LOAD_EXTENSION") != 0
    default: false
    }
  }
}
