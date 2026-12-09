import Testing
import TinyBouncerStore

private let valuesSchema = StoreSchema(
  kind: .policy,
  migrations: [
    StoreMigration { database throws(StoreError) in
      try database.execute("CREATE TABLE value (id INTEGER PRIMARY KEY, item ANY) STRICT")
      try database.execute("CREATE TABLE count (number INTEGER NOT NULL) STRICT")
    }
  ])

@Test(arguments: [
  StoreValue.integer(Int64.min), .integer(0), .integer(Int64.max), .real(-0.5), .real(1e300),
  .text(""), .text("plain"), .text("quote ' and \" and ; DROP TABLE value"),
  .text("nul \u{0} inside"), .text("été 🛡️"), .blob([]), .blob([0, 1, 254, 255]), .null,
])
func everyStorageClassRoundTrips(value: StoreValue) throws {
  let database = try StoreDatabase.openInMemory(schema: valuesSchema)
  try database.execute("INSERT INTO value (id, item) VALUES (?, ?)", [.integer(1), value])
  #expect(try database.query("SELECT item FROM value WHERE id = ?", [.integer(1)]) == [[value]])
}

@Test func typedReadersReadEachColumn() throws {
  let database = try StoreDatabase.openInMemory(schema: valuesSchema)
  let statement = try database.prepare("SELECT ?, ?, ?, ?, ?")
  try statement.bind(.integer(7), at: 1)
  try statement.bind(.real(2.5), at: 2)
  try statement.bind(.text("seven"), at: 3)
  try statement.bind(.blob([7]), at: 4)
  try statement.bind(.null, at: 5)
  #expect(try statement.step())
  #expect(statement.columnCount == 5)
  #expect(statement.integer(at: 0) == 7)
  #expect(statement.real(at: 1) == 2.5)
  #expect(statement.text(at: 2) == "seven")
  #expect(statement.blob(at: 3) == [7])
  #expect(statement.isNull(at: 4))
  #expect(statement.text(at: 4) == nil)
  #expect(try !statement.step())
}

@Test func parametersMustMatchTheStatement() throws {
  let database = try StoreDatabase.openInMemory(schema: valuesSchema)
  #expect(throws: StoreError.self) { try database.execute("SELECT ?", []) }
  #expect(throws: StoreError.self) { try database.execute("SELECT ?", [.null, .null]) }
  let statement = try database.prepare("SELECT ?")
  #expect(throws: StoreError.misuse("no parameter 2")) { try statement.bind(.null, at: 2) }
}

@Test func errorsCarryTheExtendedCodeAndMessage() throws {
  let database = try StoreDatabase.openInMemory(schema: valuesSchema)
  try database.execute("INSERT INTO value (id, item) VALUES (1, NULL)")
  #expect {
    try database.execute("INSERT INTO value (id, item) VALUES (1, NULL)")
  } throws: { error in
    // SQLITE_CONSTRAINT_PRIMARYKEY
    guard case .sqlite(1555, let message) = error as? StoreError else { return false }
    return message.contains("UNIQUE constraint failed")
  }
  #expect {
    try database.execute("INSERT INTO value (id, item) VALUES ('one', NULL)")
  } throws: { error in
    // Text in the INTEGER PRIMARY KEY: SQLITE_MISMATCH, which has no extended code.
    guard case .sqlite(20, _) = error as? StoreError else { return false }
    return true
  }
  #expect {
    try database.execute("INSERT INTO count (number) VALUES ('one')")
  } throws: { error in
    // STRICT refuses text in an INTEGER column: SQLITE_CONSTRAINT_DATATYPE.
    guard case .sqlite(3091, _) = error as? StoreError else { return false }
    return true
  }
}

@Test func transactionCommitsOrRollsBackWhole() throws {
  let database = try StoreDatabase.openInMemory(schema: valuesSchema)
  try database.transaction { database throws(StoreError) in
    try database.execute("INSERT INTO value (id) VALUES (1)")
  }
  #expect(throws: StoreError.self) {
    try database.transaction { database throws(StoreError) in
      try database.execute("INSERT INTO value (id) VALUES (2)")
      try database.execute("INSERT INTO value (id) VALUES (1)")
    }
  }
  #expect(try database.query("SELECT id FROM value ORDER BY id") == [[.integer(1)]])
  // The connection is usable again: no transaction was left open.
  try database.transaction { database throws(StoreError) in
    try database.execute("INSERT INTO value (id) VALUES (3)")
  }
  #expect(try integer(database, "SELECT count(*) FROM value") == 2)
}
