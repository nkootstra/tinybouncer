/// Which database a file is. The kind fixes the file's `application_id` and how durably it is
/// written.
public enum StoreKind: Sendable, CaseIterable {
  /// Rules and proposals: every commit reaches the disk (`synchronous=FULL`, `fullfsync=ON`)
  /// and deleted content is overwritten (`secure_delete=ON`).
  case policy
  /// Connection history: a crash may lose the last commits but never corrupts the file
  /// (`synchronous=NORMAL`, `checkpoint_fullfsync=ON`), and freed pages can be returned to the
  /// file system (`auto_vacuum=INCREMENTAL`, `secure_delete=FAST`).
  case history

  /// The `application_id` in the file's header: "TBpo" or "TBhi" in ASCII.
  public var applicationID: Int32 {
    switch self {
    case .policy: 0x5442_706F
    case .history: 0x5442_6869
    }
  }
}

/// One step of a schema. It runs in its own `BEGIN IMMEDIATE` transaction; after it, the
/// store checks that every table is STRICT and that no foreign key is broken, and sets
/// `user_version` to the step's position, counting from 1. A step that throws, or fails
/// either check, is rolled back whole.
public struct StoreMigration: Sendable {
  let apply: @Sendable (StoreDatabase) throws(StoreError) -> Void

  public init(_ apply: @escaping @Sendable (StoreDatabase) throws(StoreError) -> Void) {
    self.apply = apply
  }
}

/// What a database of one kind holds: its migrations, oldest first. Version n is the schema
/// after the first n steps; a new file starts at 0.
public struct StoreSchema: Sendable {
  public let kind: StoreKind
  public let migrations: [StoreMigration]

  public init(kind: StoreKind, migrations: [StoreMigration]) {
    self.kind = kind
    self.migrations = migrations
  }

  /// The newest `user_version` this build knows.
  public var latestVersion: Int32 {
    Int32(migrations.count)
  }
}
