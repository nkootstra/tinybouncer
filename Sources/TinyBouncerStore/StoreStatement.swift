import CSQLite

/// A value SQLite stores or returns: one of its five storage classes.
public enum StoreValue: Equatable, Sendable {
  case integer(Int64)
  case real(Double)
  case text(String)
  case blob([UInt8])
  case null
}

/// One compiled SQL statement of a `StoreDatabase`. Not `Sendable`: it belongs to its connection.
/// Parameters are numbered from 1 and columns from 0, as in SQLite.
public final class StoreStatement {
  private let handle: OpaquePointer
  private let database: StoreDatabase

  init(handle: OpaquePointer, database: StoreDatabase) {
    self.handle = handle
    self.database = database
  }

  deinit {
    sqlite3_finalize(handle)
  }

  // MARK: Binding

  /// Binds `values` to parameters 1, 2, … in order. Their number must match the statement's.
  public func bind(_ values: [StoreValue]) throws(StoreError) {
    guard values.count == Int(sqlite3_bind_parameter_count(handle)) else {
      throw .misuse(
        "\(values.count) values for \(sqlite3_bind_parameter_count(handle)) parameters")
    }
    for (offset, value) in values.enumerated() {
      try bind(value, at: Int32(offset + 1))
    }
  }

  /// Binds one value to parameter `index`, counting from 1.
  public func bind(_ value: StoreValue, at index: Int32) throws(StoreError) {
    guard index >= 1, index <= sqlite3_bind_parameter_count(handle) else {
      throw .misuse("no parameter \(index)")
    }
    let status: Int32
    switch value {
    case .integer(let number):
      status = sqlite3_bind_int64(handle, index, number)
    case .real(let number):
      status = sqlite3_bind_double(handle, index, number)
    case .text(let text):
      var text = text
      status = text.withUTF8 { bytes in
        // A Swift string can be empty with a nil base address; SQLite reads that as NULL.
        guard let base = bytes.baseAddress, !bytes.isEmpty else {
          return sqlite3_bind_text(handle, index, "", 0, transient)
        }
        return base.withMemoryRebound(to: CChar.self, capacity: bytes.count) {
          sqlite3_bind_text64(handle, index, $0, UInt64(bytes.count), transient, UInt8(SQLITE_UTF8))
        }
      }
    case .blob(let bytes):
      status = bytes.withUnsafeBytes { raw in
        guard let base = raw.baseAddress, !raw.isEmpty else {
          // A nil pointer would bind NULL; an empty blob is a zero-length blob.
          return sqlite3_bind_zeroblob(handle, index, 0)
        }
        return sqlite3_bind_blob64(handle, index, base, UInt64(raw.count), transient)
      }
    case .null:
      status = sqlite3_bind_null(handle, index)
    }
    guard status == SQLITE_OK else { throw database.failure(status) }
  }

  /// Unbinds every parameter and rewinds the statement so it can run again.
  public func reset() {
    sqlite3_reset(handle)
    sqlite3_clear_bindings(handle)
  }

  // MARK: Stepping

  /// Runs the statement to its next row. Returns true when a row is ready to read and false when
  /// the statement has finished.
  public func step() throws(StoreError) -> Bool {
    switch sqlite3_step(handle) {
    case SQLITE_ROW:
      return true
    case SQLITE_DONE:
      return false
    case let status:
      let error = database.failure(status)
      sqlite3_reset(handle)
      throw error
    }
  }

  // MARK: Columns

  /// The number of columns in each row.
  public var columnCount: Int32 {
    sqlite3_column_count(handle)
  }

  /// Column `index` of the current row, counting from 0, in its storage class.
  public func value(at index: Int32) -> StoreValue {
    switch sqlite3_column_type(handle, index) {
    case SQLITE_INTEGER: .integer(integer(at: index))
    case SQLITE_FLOAT: .real(real(at: index))
    case SQLITE_TEXT: text(at: index).map(StoreValue.text) ?? .null
    case SQLITE_BLOB: blob(at: index).map(StoreValue.blob) ?? .null
    default: .null
    }
  }

  /// Column `index` as an integer, with SQLite's conversions; 0 for NULL.
  public func integer(at index: Int32) -> Int64 {
    sqlite3_column_int64(handle, index)
  }

  /// Column `index` as a floating-point number, with SQLite's conversions; 0 for NULL.
  public func real(at index: Int32) -> Double {
    sqlite3_column_double(handle, index)
  }

  /// Column `index` as text, or nil when it is NULL. Invalid UTF-8 is repaired with U+FFFD.
  public func text(at index: Int32) -> String? {
    guard let pointer = sqlite3_column_text(handle, index) else { return nil }
    let count = Int(sqlite3_column_bytes(handle, index))
    return String(decoding: UnsafeBufferPointer(start: pointer, count: count), as: UTF8.self)
  }

  /// Column `index` as bytes, or nil when it is NULL.
  public func blob(at index: Int32) -> [UInt8]? {
    if sqlite3_column_type(handle, index) == SQLITE_NULL { return nil }
    let pointer = sqlite3_column_blob(handle, index)
    let count = Int(sqlite3_column_bytes(handle, index))
    guard let pointer, count > 0 else { return [] }
    return Array(UnsafeRawBufferPointer(start: pointer, count: count))
  }

  /// Column `index` is NULL.
  public func isNull(at index: Int32) -> Bool {
    sqlite3_column_type(handle, index) == SQLITE_NULL
  }
}

/// SQLITE_TRANSIENT: SQLite copies the bound bytes before the call returns. The C macro is a
/// cast that Swift does not import.
private var transient: sqlite3_destructor_type {
  unsafeBitCast(OpaquePointer(bitPattern: -1), to: sqlite3_destructor_type.self)
}
