import CSQLite

#if canImport(Darwin)
  import Darwin
#elseif canImport(Glibc)
  import Glibc
#endif

/// What opening a database file found. Only `ready` hands out a connection; every other case
/// leaves the file exactly as it was, for the caller to turn into a degraded mode.
public enum StoreOpening {
  /// The file is this kind's, at the latest version, with any pending migrations applied.
  case ready(StoreDatabase)
  /// The file belongs to something else: another `application_id`, or none while it already
  /// holds a schema.
  case notOurs
  /// The file was written by a newer build, whose schema this one does not know.
  case newer(version: Int32)
  /// SQLite cannot read the file: it is not a database, it is corrupt, or `quick_check` failed.
  /// `reason` is SQLite's message and quotes the file, so it is untrusted.
  case unreadable(reason: String)
}

extension StoreDatabase {
  /// The suffix of the one backup kept next to a database, taken before migrating it.
  public static let backupSuffix = ".backup"

  /// Opens the database file at `path`, creating it with mode 0600 if it does not exist, and
  /// brings it to the schema's latest version.
  ///
  /// SQLITE_OPEN_NOFOLLOW refuses a symbolic link as the last component and, in recent SQLite
  /// (macOS's 3.54), anywhere in the path, so pass a resolved path: on macOS `/private/var/…`
  /// rather than `/var/…`. The file is classified before
  /// anything is written to it: `notOurs`, then `newer`, then `unreadable` (running
  /// `PRAGMA quick_check` first when `quickCheck` is set). Nothing is ever migrated down or
  /// deleted. Before the first pending migration of a file that already has a schema, the file
  /// is copied with `VACUUM INTO` to `path + backupSuffix` (mode 0600), replacing the previous
  /// backup. Throws when the file cannot be opened or a migration fails; a failed migration is
  /// rolled back and leaves the file at the last version that succeeded.
  public static func open(at path: String, schema: StoreSchema, quickCheck: Bool) throws(StoreError)
    -> StoreOpening
  {
    try createIfMissing(path)
    do {
      let database = try connect(
        path: path, flags: SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, kind: schema.kind)
      switch try database.classify(schema: schema, quickCheck: quickCheck) {
      case .notOurs: return .notOurs
      case .newer(let version): return .newer(version: version)
      case .unreadable(let reason): return .unreadable(reason: reason)
      case .current(let version):
        try database.prepareFile(kind: schema.kind, fresh: version == 0, inMemory: false)
        if version > 0, version < schema.latestVersion {
          try database.backUp(to: path + backupSuffix)
        }
        try database.migrate(schema: schema, from: version)
        return .ready(database)
      }
    } catch let error where error.isUnreadable {
      if case .sqlite(_, let message) = error { return .unreadable(reason: message) }
      throw error
    }
  }

  /// Opens a private in-memory database with the same hardening and the schema's migrations
  /// applied. It disappears when the connection closes.
  public static func openInMemory(schema: StoreSchema) throws(StoreError) -> StoreDatabase {
    let database = try connect(
      path: ":memory:", flags: SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY,
      kind: schema.kind)
    try database.prepareFile(kind: schema.kind, fresh: true, inMemory: true)
    try database.migrate(schema: schema, from: 0)
    return database
  }

  // MARK: Classification

  private enum Classification {
    case notOurs
    case newer(version: Int32)
    case unreadable(reason: String)
    case current(version: Int32)
  }

  /// Reads the header and the schema without writing.
  private func classify(schema: StoreSchema, quickCheck: Bool) throws(StoreError)
    -> Classification
  {
    let applicationID = try integerPragma("application_id")
    let version = try integerPragma("user_version")
    let tables = try query("SELECT count(*) FROM sqlite_schema")
    let empty = tables.first?.first == .integer(0)
    if applicationID == 0 {
      // A file nothing has claimed yet. Anything in it means someone else wrote it.
      guard empty, version == 0 else { return .notOurs }
    } else if applicationID != Int64(schema.kind.applicationID) || version < 0 {
      return .notOurs
    }
    if version > Int64(schema.latestVersion) {
      return .newer(version: Int32(version))
    }
    if quickCheck {
      let rows = try query("PRAGMA quick_check")
      guard rows == [[.text("ok")]] else {
        let first = rows.first?.first
        if case .text(let message) = first { return .unreadable(reason: message) }
        return .unreadable(reason: "quick_check failed")
      }
    }
    return .current(version: Int32(version))
  }

  private func integerPragma(_ name: String) throws(StoreError) -> Int64 {
    guard case .integer(let value) = try query("PRAGMA \(name)").first?.first else {
      throw .misuse("PRAGMA \(name) returned no integer")
    }
    return value
  }

  // MARK: Writing

  /// The settings stored in the file: auto_vacuum (only before the first table exists) and the
  /// WAL journal.
  private func prepareFile(kind: StoreKind, fresh: Bool, inMemory: Bool) throws(StoreError) {
    if fresh {
      switch kind {
      case .policy: try setPragma("auto_vacuum", to: "NONE", expecting: "0")
      case .history: try setPragma("auto_vacuum", to: "INCREMENTAL", expecting: "2")
      }
    }
    try setPragma("journal_mode", to: "WAL", expecting: inMemory ? "memory" : "wal")
    try applyDurability(kind)
  }

  /// Applies every step after `version`, each in its own transaction.
  private func migrate(schema: StoreSchema, from version: Int32) throws(StoreError) {
    guard version < schema.latestVersion else { return }
    for index in Int(version)..<schema.migrations.count {
      let migration = schema.migrations[index]
      let target = Int32(index + 1)
      try transaction { database throws(StoreError) in
        try migration.apply(database)
        if index == 0 {
          try database.execute("PRAGMA application_id = \(schema.kind.applicationID)")
        }
        // Set before the checks, so a failing check also proves user_version rolls back.
        try database.execute("PRAGMA user_version = \(target)")
        try database.checkStrict()
        try database.checkForeignKeys()
      }
    }
  }

  private func checkStrict() throws(StoreError) {
    let loose = try query(
      """
      SELECT name FROM pragma_table_list
      WHERE schema = 'main' AND type = 'table' AND strict = 0
        AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'
      ORDER BY name
      """)
    if case .text(let table) = loose.first?.first {
      throw .notStrict(table: table)
    }
  }

  private func checkForeignKeys() throws(StoreError) {
    let broken = try query("PRAGMA foreign_key_check")
    if let row = broken.first {
      if case .text(let table) = row.first { throw .foreignKeyViolation(table: table) }
      throw .foreignKeyViolation(table: "")
    }
  }

  /// Copies the database to `path` with `VACUUM INTO`, then renames the copy over the previous
  /// backup, so a failed copy never leaves less than there was.
  ///
  /// VACUUM INTO refuses a file that already exists and creates its own with SQLite's default
  /// mode (0644 less the umask), so it writes into a directory only the owner can enter, and
  /// the copy is made 0600 before it is moved out.
  private func backUp(to path: String) throws(StoreError) {
    let directory = path + "-partial"
    let copy = directory + "/copy"
    // What a crash left here is ours and incomplete.
    try removeIfPresent(copy, directory: directory)
    guard mkdir(directory, 0o700) == 0 else { throw .file(operation: "mkdir", errno: errno) }
    defer { try? removeIfPresent(copy, directory: directory) }
    guard chmod(directory, 0o700) == 0 else { throw .file(operation: "chmod", errno: errno) }
    try execute("VACUUM INTO ?", [.text(copy)])
    try restrictToOwner(copy)
    guard rename(copy, path) == 0 else { throw .file(operation: "rename", errno: errno) }
  }
}

/// Creates an empty file with mode 0600, whatever the umask, unless one is there already. The
/// last component is never followed if it is a symbolic link.
private func createIfMissing(_ path: String) throws(StoreError) {
  let descriptor = open(path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
  if descriptor < 0 {
    let code = errno
    // An existing path, symbolic link or not, is left to SQLite and its NOFOLLOW flag.
    if code == EEXIST { return }
    throw .file(operation: "create", errno: code)
  }
  defer { close(descriptor) }
  guard fchmod(descriptor, 0o600) == 0 else {
    throw .file(operation: "chmod", errno: errno)
  }
}

/// Sets an existing regular file's mode to 0600, without following a symbolic link, and flushes
/// it to disk: it is about to replace the previous backup, and VACUUM INTO does not promise to
/// have synced it.
private func restrictToOwner(_ path: String) throws(StoreError) {
  let descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
  guard descriptor >= 0 else { throw .file(operation: "open", errno: errno) }
  defer { close(descriptor) }
  guard fchmod(descriptor, 0o600) == 0 else { throw .file(operation: "chmod", errno: errno) }
  #if canImport(Darwin)
    // fsync on macOS leaves the data in the drive's cache; F_FULLFSYNC flushes it.
    if fcntl(descriptor, F_FULLFSYNC) == 0 { return }
  #endif
  guard fsync(descriptor) == 0 else { throw .file(operation: "fsync", errno: errno) }
}

/// Removes `file` and then `directory`, each only if it exists.
private func removeIfPresent(_ file: String, directory: String) throws(StoreError) {
  if unlink(file) != 0, errno != ENOENT { throw .file(operation: "unlink", errno: errno) }
  if rmdir(directory) != 0, errno != ENOENT { throw .file(operation: "rmdir", errno: errno) }
}

extension StoreError {
  /// SQLite could not read the file as a database: SQLITE_NOTADB or SQLITE_CORRUPT.
  var isUnreadable: Bool {
    primarySQLiteCode == SQLITE_NOTADB || primarySQLiteCode == SQLITE_CORRUPT
  }
}
