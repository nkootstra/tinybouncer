import Testing
import TinyBouncerStore

@Test func linkedSQLiteSupportsStrictTables() {
  let version = SQLiteLibrary.version
  #expect(
    SQLiteLibrary.versionNumber >= SQLiteLibrary.minimumVersionNumber,
    """
    The linked SQLite is \(version); the store needs 3.37.0 or later for STRICT tables. \
    On Linux, install a newer libsqlite3-dev.
    """
  )
  #expect(version.split(separator: ".").count == 3, "Unexpected version string: \(version)")
}

@Test func linkedSQLiteIsThreadSafeAndKeepsItsFeatures() {
  let options = SQLiteLibrary.compileOptions
  #expect(!options.isEmpty, "sqlite3_compileoption_get returned no options")
  // The store relies on the mutexes, foreign keys, triggers (to refuse them) and authorizer.
  #expect(!options.contains("THREADSAFE=0"), "The linked SQLite was built without mutexes")
  for omitted in ["OMIT_FOREIGN_KEY", "OMIT_TRIGGER", "OMIT_AUTHORIZATION", "OMIT_WAL"] {
    #expect(!options.contains(omitted), "The linked SQLite was built with \(omitted)")
  }
}
