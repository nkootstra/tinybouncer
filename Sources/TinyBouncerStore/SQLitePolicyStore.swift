import ControlAPI
import Foundation
import TinyBouncerCore
import TinyBouncerService

/// The rules, proposals, audit log, mode and filter state in the policy database, a SQLite file of kind
/// `.policy`.
///
/// Each row keeps its identifying and ordering values as columns (ids as canonical upper-case
/// UUID text, revision, times as whole seconds since 1970, a proposal's status, the audit
/// sequence) and the whole record as JSON in the Control API's own coding, keys sorted, so the
/// wire coding stays the one definition of a rule. Loading checks that the columns and the JSON
/// agree and refuses the whole load on the first row it cannot read. The mode and the filter state
/// are rows of the `settings` table, named `mode` and `filter`, their values in the same JSON
/// coding; a name this release does not know fails the load too.
///
/// The audit table is append-only: this file holds the only SQL that touches it, and no UPDATE or
/// DELETE statement on it exists (`auditTableIsOnlyAppendedTo` checks the source). It has no
/// retention yet; one is planned. Resolved and expired proposals stay, as history. The service
/// reads the audit log in pages, newest first, a chunk of rows at a time.
///
/// Not `Sendable`, like the connection it holds: hand it to `PolicyService` as `sending`.
public final class SQLitePolicyStore: PolicyStore {
  private enum Opened {
    case ready(StoreDatabase)
    case failed(PolicyStoreIssue)
  }

  private let opened: Opened

  /// Opens or creates the policy database at `path`, a resolved path, and brings it to the
  /// latest schema. A file it cannot use is left as it was, and `load()` and `commit(_:)` say why.
  public init(at path: String, quickCheck: Bool = true) {
    do {
      switch try StoreDatabase.open(at: path, schema: Self.schema, quickCheck: quickCheck) {
      case .ready(let database): opened = .ready(database)
      case .notOurs: opened = .failed(.notOurs)
      case .newer(let version): opened = .failed(.newer(version: Int(version)))
      case .unreadable(let reason): opened = .failed(.unreadable(reason: reason))
      }
    } catch {
      opened = .failed(.unreadable(reason: "\(error)"))
    }
  }

  // MARK: Schema

  /// The policy database's migrations. A new step goes at the end; a step never changes once
  /// released.
  public static let schema = StoreSchema(
    kind: .policy,
    migrations: [
      StoreMigration { database throws(StoreError) in
        try database.execute(
          """
          CREATE TABLE rules (
            id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 36),
            revision INTEGER NOT NULL CHECK (revision >= 1),
            created_at INTEGER NOT NULL,
            record TEXT NOT NULL
          ) STRICT
          """)
        try database.execute(
          """
          CREATE TABLE proposals (
            id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 36),
            status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            record TEXT NOT NULL
          ) STRICT
          """)
        try database.execute(
          """
          CREATE TABLE audit (
            sequence INTEGER PRIMARY KEY,
            id TEXT NOT NULL UNIQUE CHECK (length(id) = 36),
            at INTEGER NOT NULL,
            entry TEXT NOT NULL
          ) STRICT
          """)
      },
      StoreMigration { database throws(StoreError) in
        try database.execute(
          """
          CREATE TABLE settings (
            name TEXT PRIMARY KEY NOT NULL,
            value TEXT NOT NULL
          ) STRICT
          """)
      },
    ])

  // MARK: Loading

  public func load() throws(PolicyStoreIssue) -> StoredPolicy {
    let database = try ready()
    do {
      var stored = StoredPolicy(
        rules: try database.query(
          "SELECT id, revision, created_at, record FROM rules ORDER BY created_at, id"
        ).map(Self.rule),
        proposals: try database.query(
          """
          SELECT id, status, created_at, expires_at, record FROM proposals
          ORDER BY created_at, id
          """
        ).map(Self.proposal))
      for row in try database.query("SELECT name, value FROM settings ORDER BY name") {
        try Self.setting(row, into: &stored)
      }
      // Every audit row must be readable too, though the service reads the log only when asked.
      var after: Int64 = 0
      while let last = try Self.auditChunk(
        database, "SELECT sequence, id, at, entry FROM audit WHERE sequence > ? ORDER BY sequence",
        from: after
      ).last {
        after = last.sequence
      }
      return stored
    } catch let error as PolicyStoreIssue {
      throw error
    } catch {
      throw .unreadable(reason: "\(error)")
    }
  }

  /// The audit rows a chunk at a time, so a long log is never in memory whole.
  private static let auditChunkSize: Int64 = 500

  public func audit(matching query: AuditQuery, limit: Int) throws(PolicyStoreIssue)
    -> StoredAuditPage
  {
    let database = try ready()
    var page = StoredAuditPage()
    var before = Int64.max
    do {
      while page.entries.count < limit {
        let chunk = try Self.auditChunk(
          database,
          "SELECT sequence, id, at, entry FROM audit WHERE sequence < ? ORDER BY sequence DESC",
          from: before)
        guard let last = chunk.last else { break }
        before = last.sequence
        page.entries.append(contentsOf: chunk.lazy.map(\.entry).filter(query.passes))
      }
    } catch let error as PolicyStoreIssue {
      throw error
    } catch {
      throw .unreadable(reason: "\(error)")
    }
    page.entries = Array(page.entries.prefix(limit))
    return page
  }

  /// Up to `auditChunkSize` audit rows from `sql`, which selects `sequence, id, at, entry` past
  /// the bound `from`, each read as an entry.
  private static func auditChunk(_ database: StoreDatabase, _ sql: String, from bound: Int64)
    throws -> [(sequence: Int64, entry: AuditEntry)]
  {
    try database.query("\(sql) LIMIT ?", [.integer(bound), .integer(auditChunkSize)]).map {
      row throws(PolicyStoreIssue) in
      guard case .integer(let sequence) = row.first else {
        throw Place(table: "audit", row: row, idColumn: 1).unreadable("unexpected columns")
      }
      return (sequence, try auditEntry(row))
    }
  }

  private func ready() throws(PolicyStoreIssue) -> StoreDatabase {
    switch opened {
    case .ready(let database): database
    case .failed(let issue): throw issue
    }
  }

  private static func rule(_ row: [StoreValue]) throws(PolicyStoreIssue) -> Rule {
    let place = Place(table: "rules", row: row)
    guard row.count == 4, case .text(let id) = row[0], case .integer(let revision) = row[1],
      case .integer(let createdAt) = row[2], case .text(let record) = row[3]
    else { throw place.unreadable("unexpected columns") }
    let rule = try place.decode(Rule.self, from: record)
    guard rule.id.uuidString == id, Int64(rule.revision) == revision,
      seconds(rule.createdAt) == createdAt
    else { throw place.unreadable("its columns and its record disagree") }
    return rule
  }

  private static func proposal(_ row: [StoreValue]) throws(PolicyStoreIssue) -> ProposalRecord {
    let place = Place(table: "proposals", row: row)
    guard row.count == 5, case .text(let id) = row[0], case .text(let status) = row[1],
      case .integer(let createdAt) = row[2], case .integer(let expiresAt) = row[3],
      case .text(let record) = row[4]
    else { throw place.unreadable("unexpected columns") }
    let stored = try place.decode(StoredProposal.self, from: record)
    let proposal = stored.proposal
    var changes: [PolicyChange] = []
    for change in proposal.changes {
      guard case .known(let change) = change else {
        throw place.unreadable("it holds a change this release cannot read")
      }
      changes.append(change)
    }
    guard case .known(let known) = proposal.status, case .known = stored.requester.identity.kind
    else { throw place.unreadable("it holds a value this release cannot read") }
    guard proposal.id.uuidString == id, known.rawValue == status,
      seconds(proposal.createdAt) == createdAt, seconds(proposal.expiresAt) == expiresAt,
      proposal.requestedBy == stored.requester.identity.name
    else { throw place.unreadable("its columns and its record disagree") }
    return ProposalRecord(
      id: proposal.id, changes: changes, rationale: proposal.rationale,
      requester: Caller(role: stored.requester.role, identity: stored.requester.identity),
      createdAt: proposal.createdAt, expiresAt: proposal.expiresAt, status: known,
      resolvedBy: proposal.resolvedBy, resolvedAt: proposal.resolvedAt)
  }

  private static func auditEntry(_ row: [StoreValue]) throws(PolicyStoreIssue) -> AuditEntry {
    let place = Place(table: "audit", row: row, idColumn: 1)
    guard row.count == 4, case .integer = row[0], case .text(let id) = row[1],
      case .integer(let at) = row[2], case .text(let text) = row[3]
    else { throw place.unreadable("unexpected columns") }
    let entry = try place.decode(AuditEntry.self, from: text)
    let roleIsKnown =
      switch entry.actor.role {
      case nil, .known: true
      case .unknown: false
      }
    let modesAreKnown = [entry.beforeMode, entry.afterMode].allSatisfy { mode in
      switch mode {
      case nil, .known: true
      case .unknown: false
      }
    }
    let filtersAreKnown = [entry.beforeFilter, entry.afterFilter].allSatisfy { filter in
      switch filter {
      case nil, .known: true
      case .unknown: false
      }
    }
    guard case .known = entry.action, case .known = entry.result, roleIsKnown, modesAreKnown,
      filtersAreKnown,
      case .known = entry.actor.identity.kind
    else { throw place.unreadable("it holds a value this release cannot read") }
    guard entry.id.uuidString == id, seconds(entry.at) == at else {
      throw place.unreadable("its columns and its record disagree")
    }
    return entry
  }

  /// Reads one row of `settings` into `stored`.
  private static func setting(_ row: [StoreValue], into stored: inout StoredPolicy)
    throws(PolicyStoreIssue)
  {
    let place = Place(table: "settings", row: row)
    guard row.count == 2, case .text(let name) = row[0], case .text(let value) = row[1] else {
      throw place.unreadable("unexpected columns")
    }
    switch name {
    case "mode": stored.mode = try place.decode(OperationMode.self, from: value)
    case "filter": stored.filter = try place.decode(FilterState.self, from: value)
    default: throw place.unreadable("it is a setting this release does not know")
    }
  }

  /// A row being read, for naming it when it cannot be.
  private struct Place {
    let table: String
    let id: String

    init(table: String, row: [StoreValue], idColumn: Int = 0) {
      self.table = table
      if row.indices.contains(idColumn), case .text(let id) = row[idColumn] {
        self.id = id
      } else {
        self.id = "?"
      }
    }

    func unreadable(_ why: String) -> PolicyStoreIssue {
      .unreadable(reason: "\(table) row \(id): \(why)")
    }

    func decode<Value: Decodable>(_ type: Value.Type, from text: String) throws(PolicyStoreIssue)
      -> Value
    {
      do {
        return try JSONDecoder().decode(type, from: Data(text.utf8))
      } catch {
        // A fixed reason: decoder messages differ by platform.
        throw unreadable("its record is not a valid \(type)")
      }
    }
  }

  // MARK: Committing

  /// Keeps everything in `commit` in one `BEGIN IMMEDIATE` transaction, or nothing: a rule or
  /// proposal it adds that is there already, or one it changes or removes that is not, rolls it
  /// all back.
  public func commit(_ commit: PolicyCommit) throws {
    let database = try ready()
    let addedRules = try commit.addedRules.map(Self.ruleValues)
    let updatedRules = try commit.updatedRules.map(Self.ruleValues)
    let addedProposals = try commit.addedProposals.map(Self.proposalValues)
    let updatedProposals = try commit.updatedProposals.map(Self.proposalValues)
    let audit = try commit.appendedAudit.map(Self.auditValues)
    var settings: [[StoreValue]] = []
    if let mode = commit.mode { settings.append([.text("mode"), .text(try Self.json(mode))]) }
    if let filter = commit.filter {
      settings.append([.text("filter"), .text(try Self.json(filter))])
    }
    try database.transaction { database throws(StoreError) in
      for id in commit.removedRuleIDs {
        try Self.expectOneRow(
          database.query("DELETE FROM rules WHERE id = ? RETURNING id", [.text(id.uuidString)]),
          "rules", id.uuidString)
      }
      for values in updatedRules {
        try Self.expectOneRow(
          database.query(
            "UPDATE rules SET revision = ?2, created_at = ?3, record = ?4 WHERE id = ?1 RETURNING id",
            values), "rules", values[0])
      }
      for values in addedRules {
        try database.execute(
          "INSERT INTO rules (id, revision, created_at, record) VALUES (?, ?, ?, ?)", values)
      }
      for values in updatedProposals {
        try Self.expectOneRow(
          database.query(
            """
            UPDATE proposals SET status = ?2, created_at = ?3, expires_at = ?4, record = ?5
            WHERE id = ?1 RETURNING id
            """, values), "proposals", values[0])
      }
      for values in addedProposals {
        try database.execute(
          """
          INSERT INTO proposals (id, status, created_at, expires_at, record)
          VALUES (?, ?, ?, ?, ?)
          """, values)
      }
      for values in audit {
        try database.execute("INSERT INTO audit (id, at, entry) VALUES (?, ?, ?)", values)
      }
      for values in settings {
        try database.execute("DELETE FROM settings WHERE name = ?", [values[0]])
        try database.execute("INSERT INTO settings (name, value) VALUES (?, ?)", values)
      }
    }
  }

  private static func expectOneRow(_ rows: [[StoreValue]], _ table: String, _ id: Any)
    throws(StoreError)
  {
    guard rows.count == 1 else { throw .misuse("\(table) holds no row \(id) to change") }
  }

  private static func ruleValues(_ rule: Rule) throws -> [StoreValue] {
    [
      .text(rule.id.uuidString), .integer(Int64(rule.revision)),
      .integer(seconds(rule.createdAt)), .text(try json(rule)),
    ]
  }

  private static func proposalValues(_ record: ProposalRecord) throws -> [StoreValue] {
    let stored = StoredProposal(
      proposal: record.proposal,
      requester: StoredRequester(role: record.requester.role, identity: record.requester.identity))
    return [
      .text(record.id.uuidString), .text(record.status.rawValue),
      .integer(seconds(record.createdAt)), .integer(seconds(record.expiresAt)),
      .text(try json(stored)),
    ]
  }

  private static func auditValues(_ entry: AuditEntry) throws -> [StoreValue] {
    [.text(entry.id.uuidString), .integer(seconds(entry.at)), .text(try json(entry))]
  }

  private static func json(_ value: some Encodable) throws -> String {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    return String(decoding: try encoder.encode(value), as: UTF8.self)
  }

  private static func seconds(_ date: Date) -> Int64 {
    Int64(date.timeIntervalSince1970.rounded(.down))
  }
}

/// A proposal as the store keeps it: the wire `Proposal`, and the caller that asked, whose role
/// the wire form leaves out.
private struct StoredProposal: Codable {
  var proposal: Proposal
  var requester: StoredRequester
}

private struct StoredRequester: Codable {
  var role: CallerRole
  var identity: CallerIdentity
}
