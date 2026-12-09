import CSQLite
import Foundation
import Testing
import TinyBouncerStore

/// Runs `body` with a new empty directory, removed afterwards. Its path has no symbolic link in
/// it, as the store refuses those: on macOS the temporary directory is under /var, which is one.
func withTemporaryDirectory<Result>(
  _ body: (URL) throws -> Result
) throws -> Result {
  let created = FileManager.default.temporaryDirectory
    .appendingPathComponent("tinybouncer-store-\(UUID().uuidString)", isDirectory: true)
  try FileManager.default.createDirectory(at: created, withIntermediateDirectories: false)
  defer { try? FileManager.default.removeItem(at: created) }
  guard let resolved = realpath(created.path, nil) else {
    throw PlainSQLiteError(message: "cannot resolve \(created.path)")
  }
  defer { free(resolved) }
  return try body(URL(fileURLWithPath: String(cString: resolved), isDirectory: true))
}

/// `withTemporaryDirectory` for a body that awaits.
func withAwaitingTemporaryDirectory<Result>(
  _ body: (URL) async throws -> Result
) async throws -> Result {
  let created = FileManager.default.temporaryDirectory
    .appendingPathComponent("tinybouncer-store-\(UUID().uuidString)", isDirectory: true)
  try FileManager.default.createDirectory(at: created, withIntermediateDirectories: false)
  defer { try? FileManager.default.removeItem(at: created) }
  guard let resolved = realpath(created.path, nil) else {
    throw PlainSQLiteError(message: "cannot resolve \(created.path)")
  }
  let path = String(cString: resolved)
  free(resolved)
  return try await body(URL(fileURLWithPath: path, isDirectory: true))
}

/// Runs SQL on a plain SQLite connection, without the store's hardening, the way another
/// program would write a file.
func writeWithPlainSQLite(_ path: String, _ sql: String) throws {
  var handle: OpaquePointer?
  guard
    sqlite3_open_v2(path, &handle, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil)
      == SQLITE_OK, let handle
  else {
    sqlite3_close_v2(handle)
    throw PlainSQLiteError(message: "cannot open \(path)")
  }
  defer { sqlite3_close_v2(handle) }
  var message: UnsafeMutablePointer<CChar>?
  guard sqlite3_exec(handle, sql, nil, nil, &message) == SQLITE_OK else {
    let text = message.map { String(cString: $0) } ?? "unknown"
    sqlite3_free(message)
    throw PlainSQLiteError(message: text)
  }
}

/// Reads one integer with a plain SQLite connection.
func readWithPlainSQLite(_ path: String, _ sql: String) throws -> Int64 {
  var handle: OpaquePointer?
  // Read-write, as a read-only connection cannot always open a WAL database.
  guard sqlite3_open_v2(path, &handle, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK, let handle else {
    sqlite3_close_v2(handle)
    throw PlainSQLiteError(message: "cannot open \(path)")
  }
  defer { sqlite3_close_v2(handle) }
  var statement: OpaquePointer?
  guard sqlite3_prepare_v2(handle, sql, -1, &statement, nil) == SQLITE_OK else {
    throw PlainSQLiteError(message: String(cString: sqlite3_errmsg(handle)))
  }
  defer { sqlite3_finalize(statement) }
  guard sqlite3_step(statement) == SQLITE_ROW else {
    throw PlainSQLiteError(message: String(cString: sqlite3_errmsg(handle)))
  }
  return sqlite3_column_int64(statement, 0)
}

struct PlainSQLiteError: Error {
  let message: String
}

/// The permission bits of the file at `path`.
func permissions(_ path: String) throws -> Int {
  let attributes = try FileManager.default.attributesOfItem(atPath: path)
  return (attributes[.posixPermissions] as? NSNumber)?.intValue ?? -1
}

/// A schema whose steps each create one STRICT table, `t1`, `t2`, …, and log their number.
func numberedSchema(_ kind: StoreKind = .policy, steps: Int) -> StoreSchema {
  StoreSchema(
    kind: kind,
    migrations: (1...steps).map { step in
      StoreMigration { database throws(StoreError) in
        if step == 1 {
          try database.execute("CREATE TABLE step_log (step INTEGER NOT NULL) STRICT")
        }
        try database.execute("CREATE TABLE t\(step) (id INTEGER PRIMARY KEY) STRICT")
        try database.execute("INSERT INTO step_log (step) VALUES (?)", [.integer(Int64(step))])
      }
    })
}

/// Opens `path` and expects it to be ready.
func openReady(_ path: String, _ schema: StoreSchema, quickCheck: Bool = false) throws
  -> StoreDatabase
{
  let opening = try StoreDatabase.open(at: path, schema: schema, quickCheck: quickCheck)
  guard case .ready(let database) = opening else {
    Issue.record("Expected ready, got \(opening)")
    throw PlainSQLiteError(message: "not ready")
  }
  return database
}

/// The single integer a query returns.
func integer(_ database: StoreDatabase, _ sql: String) throws -> Int64? {
  if case .integer(let value) = try database.query(sql).first?.first { return value }
  return nil
}

/// The single text value a query returns.
func text(_ database: StoreDatabase, _ sql: String) throws -> String? {
  if case .text(let value) = try database.query(sql).first?.first { return value }
  return nil
}
