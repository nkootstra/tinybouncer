import Foundation
import Testing
import TinyBouncerStore

/// What opening each file must report.
enum ExpectedOpening: Sendable, CustomTestStringConvertible {
  case notOurs
  case newer(Int32)
  case unreadable

  var testDescription: String {
    switch self {
    case .notOurs: "notOurs"
    case .newer(let version): "newer(\(version))"
    case .unreadable: "unreadable"
    }
  }

  func matches(_ opening: StoreOpening) -> Bool {
    switch (self, opening) {
    case (.notOurs, .notOurs), (.unreadable, .unreadable): true
    case (.newer(let expected), .newer(let version)): expected == version
    default: false
    }
  }
}

/// Builds a file at the given path.
struct Fixture: Sendable, CustomTestStringConvertible {
  let testDescription: String
  let expected: ExpectedOpening
  let make: @Sendable (String) throws -> Void
}

private let policyID = StoreKind.policy.applicationID

/// Files that are not ready to use, which `PolicyStoreTests` also starts a service on.
let fixtures: [Fixture] = [
  Fixture(testDescription: "another application_id", expected: .notOurs) { path in
    try writeWithPlainSQLite(
      path, "PRAGMA application_id = 1234; CREATE TABLE other (a INTEGER) STRICT;")
  },
  Fixture(testDescription: "the other kind's application_id", expected: .notOurs) { path in
    _ = try openReady(path, numberedSchema(.history, steps: 1))
  },
  Fixture(testDescription: "application_id 0 with a table", expected: .notOurs) { path in
    try writeWithPlainSQLite(path, "CREATE TABLE other (a);")
  },
  Fixture(testDescription: "application_id 0 with a user_version", expected: .notOurs) { path in
    try writeWithPlainSQLite(path, "PRAGMA user_version = 1;")
  },
  Fixture(testDescription: "a newer user_version", expected: .newer(9)) { path in
    try writeWithPlainSQLite(
      path,
      """
      PRAGMA application_id = \(policyID); PRAGMA user_version = 9;
      CREATE TABLE later (a INTEGER) STRICT;
      """)
  },
  Fixture(testDescription: "random bytes", expected: .unreadable) { path in
    var generator = SystemRandomNumberGenerator()
    let bytes = (0..<8192).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
    // Not by chance a database header.
    try Data([0x00] + bytes).write(to: URL(fileURLWithPath: path))
  },
  // SQLite notices a file shorter than its header says as soon as it reads the schema.
  Fixture(testDescription: "a truncated database", expected: .unreadable) { path in
    let handle = try makeDatabaseToDamage(path)
    defer { try? handle.close() }
    try handle.truncate(atOffset: try handle.seekToEnd() / 2)
  },
  // Header and schema are intact and the file is at the latest version, so nothing but
  // quick_check reads the damaged page.
  Fixture(testDescription: "a damaged page at the latest version", expected: .unreadable) {
    path in
    let handle = try makeDatabaseToDamage(path)
    defer { try? handle.close() }
    let pages = try handle.seekToEnd() / 4096
    try handle.seek(toOffset: pages / 2 * 4096)
    try handle.write(contentsOf: Data(repeating: 0xFF, count: 4096))
  },
]

/// A closed database at the latest version, several pages long, open for writing raw bytes.
private func makeDatabaseToDamage(_ path: String) throws -> FileHandle {
  do {
    // Closed at the end of this block, which checkpoints the WAL into the file.
    let database = try openReady(path, numberedSchema(steps: 3))
    try database.execute("CREATE TABLE padding (bytes BLOB NOT NULL) STRICT")
    try database.execute("INSERT INTO padding (bytes) VALUES (zeroblob(65536))")
    #expect(try integer(database, "PRAGMA page_size") == 4096)
  }
  return try FileHandle(forWritingTo: URL(fileURLWithPath: path))
}

@Test(arguments: fixtures)
func fileThatIsNotReadyIsClassifiedAndLeftAsItWas(fixture: Fixture) throws {
  try withTemporaryDirectory { directory throws in
    let path = directory.appendingPathComponent("store.sqlite").path
    try fixture.make(path)
    let before = try Data(contentsOf: URL(fileURLWithPath: path))
    let namesBefore = try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted()

    let opening = try StoreDatabase.open(
      at: path, schema: numberedSchema(steps: 3), quickCheck: true)

    #expect(fixture.expected.matches(opening), "got \(opening)")
    #expect(try Data(contentsOf: URL(fileURLWithPath: path)) == before, "the file was changed")
    #expect(
      try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted() == namesBefore,
      "files were added or removed next to it")
  }
}

@Test func emptyFileIsTreatedAsNew() throws {
  try withTemporaryDirectory { directory throws in
    let path = directory.appendingPathComponent("store.sqlite").path
    #expect(FileManager.default.createFile(atPath: path, contents: Data()))
    let database = try openReady(path, numberedSchema(steps: 1), quickCheck: true)
    #expect(try integer(database, "PRAGMA user_version") == 1)
  }
}
