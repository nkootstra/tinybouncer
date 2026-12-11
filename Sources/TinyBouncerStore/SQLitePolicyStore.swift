import ControlAPI
import Foundation
import TinyBouncerCore
import TinyBouncerService

/// The rules, proposals, audit log, mode, filter state and agent access in the policy database, a
/// SQLite file of kind
/// `.policy`.
///
/// Each row keeps its identifying and ordering values as columns (ids as canonical upper-case
/// UUID text, revision, times as whole seconds since 1970, a proposal's status, the audit
/// sequence, and the verified name and session of an audit entry's actor, which a read of the log
/// narrows by through an index) and the whole record as JSON in the Control API's own coding, keys
/// sorted, so the wire coding stays the one definition of a rule. Reading checks that the columns
/// and the JSON agree, and loading refuses the whole load on the first row it cannot read. The mode, the filter state
/// and agent access are rows of the `settings` table, named `mode`, `filter`, `agentAccess` and
/// `agentNarrowAllow`, their values in the same JSON coding, and so is the person's switch for each built-in rule, in
/// the row `builtInSwitches`; a name this release does not know fails the load too, so an older
/// release that finds `agentAccess` runs degraded, with agent access off, and one that finds
/// `agentNarrowAllow` runs degraded with it off.
///
/// The audit table is append-only but for retention: this file holds the only SQL that touches
/// it, no UPDATE statement on it exists, and its one DELETE statement drops the oldest rows past
/// `maximumAuditEntries` in the transaction that appends (`auditTableIsOnlyAppendedTo` checks the
/// source). Resolved and expired proposals stay, as history.
///
/// Not `Sendable`, like the connection it holds: hand it to `PolicyService` as `sending`.
public final class SQLitePolicyStore: PolicyStore {
  private enum Opened {
    case ready(StoreDatabase)
    case failed(PolicyStoreIssue)
  }

  private let opened: Opened
  private let auditCapacity: Int

  /// The most audit entries the store keeps, as many as `InMemoryPolicyStore` keeps: each commit
  /// that appends drops the oldest past it, in the same transaction. An entry takes about 1.5 KB
  /// in the file, its columns and indexes included, and 2.2 KB when it holds a rule before and
  /// after a change, so a full log takes 15 to 22 MB. At a hundred recorded writes a day, far more
  /// than a person makes, that is over three months of history; a caller that writes in a loop,
  /// such as an agent, is what the cap is for. Loading reads every entry to count those it cannot
  /// read, 50 to 85 µs each, so a full log adds up to about 0.9 s to the start.
  public static let maximumAuditEntries = 10_000

  /// Opens or creates the policy database at `path`, a resolved path, and brings it to the
  /// latest schema. A file it cannot use is left as it was, and `load()` and `commit(_:)` say why.
  /// The audit log keeps at most `auditCapacity` entries, `maximumAuditEntries` unless a test
  /// asks for fewer.
  public init(
    at path: String, quickCheck: Bool = true, auditCapacity: Int = maximumAuditEntries
  ) {
    self.auditCapacity = max(1, auditCapacity)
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
      StoreMigration(indexAuditByCaller),
    ])

  /// Gives each audit row its actor's verified name and session as columns, indexed, so a read
  /// narrowed by either does not decode every entry. The values come from each entry, read in
  /// Swift; a row it cannot read keeps both empty and is reported as unreadable whenever it is
  /// read, rather than failing the migration and with it the rules. The table is rebuilt rather
  /// than updated, its other columns copied as they are, so no row is rewritten.
  private static func indexAuditByCaller(_ database: StoreDatabase) throws(StoreError) {
    try database.execute(
      """
      CREATE TABLE audit_callers (
        sequence INTEGER PRIMARY KEY,
        actor TEXT NOT NULL,
        session TEXT NOT NULL
      ) STRICT
      """)
    var after: Int64 = 0
    while true {
      let rows = try database.query(
        """
        SELECT sequence, id, at, '', '', entry FROM audit WHERE sequence > ?
        ORDER BY sequence LIMIT ?
        """, [.integer(after), .integer(auditChunkSize)])
      guard let last = rows.last, case .integer(let sequence) = last.first else { break }
      after = sequence
      for row in rows {
        guard case .text(let text) = row[5],
          let entry = try? JSONDecoder().decode(AuditEntry.self, from: Data(text.utf8))
        else { continue }
        try database.execute(
          "INSERT INTO audit_callers (sequence, actor, session) VALUES (?, ?, ?)",
          [
            row[0], .text(entry.actor.identity.name),
            .text(entry.actor.identity.session.uuidString),
          ])
      }
    }
    try database.execute(
      """
      CREATE TABLE audit_indexed (
        sequence INTEGER PRIMARY KEY,
        id TEXT NOT NULL UNIQUE CHECK (length(id) = 36),
        at INTEGER NOT NULL,
        actor TEXT,
        session TEXT CHECK ((actor IS NULL) = (session IS NULL)),
        entry TEXT NOT NULL
      ) STRICT
      """)
    try database.execute(
      """
      INSERT INTO audit_indexed (sequence, id, at, actor, session, entry)
      SELECT audit.sequence, audit.id, audit.at, audit_callers.actor, audit_callers.session,
        audit.entry
      FROM audit LEFT JOIN audit_callers ON audit_callers.sequence = audit.sequence
      """)
    try database.execute("DROP TABLE audit_callers")
    try database.execute("DROP TABLE audit")
    try database.execute("ALTER TABLE audit_indexed RENAME TO audit")
    try database.execute("CREATE INDEX audit_by_actor ON audit (actor, sequence)")
    try database.execute("CREATE INDEX audit_by_session ON audit (session, sequence)")
  }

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
      // Counted, not refused: a damaged audit log must not take the rules down with it.
      var after: Int64 = 0
      while true {
        let rows = try Self.auditRows(database, where: ["sequence > ?"], [.integer(after)], .up)
        guard let last = rows.last else { break }
        stored.unreadableAuditEntries += rows.count { (try? $0.entry.get()) == nil }
        after = last.sequence
      }
      return stored
    } catch let error as PolicyStoreIssue {
      throw error
    } catch {
      throw .unreadable(reason: "\(error)")
    }
  }

  /// The file's schema version, as its header records it, and how many audit rows it keeps,
  /// readable or not: what a host logs about the store it opened. Reads only.
  public func census() throws(PolicyStoreIssue) -> (schemaVersion: Int, auditEntries: Int) {
    let database = try ready()
    do {
      guard case .integer(let version) = try database.query("PRAGMA user_version").first?.first,
        case .integer(let count) = try database.query("SELECT count(*) FROM audit").first?.first
      else { throw PolicyStoreIssue.unreadable(reason: "no schema version or audit count") }
      return (Int(version), Int(count))
    } catch let error as PolicyStoreIssue {
      throw error
    } catch {
      throw .unreadable(reason: "\(error)")
    }
  }

  /// How many audit rows one query reads at most, so a long log is never in memory whole.
  private static let auditChunkSize: Int64 = 500

  /// Narrows the rows in SQL by the `actor` and `session` columns, indexed, and by `at`, so the
  /// only rows decoded are those that pass; each decoded entry is checked against its columns. A
  /// row that cannot be read is counted where it is met; one the migration that added the columns
  /// could not read has neither, so the criteria never meet it, and it is counted on its own.
  public func audit(matching query: AuditQuery, limit: Int) throws(PolicyStoreIssue)
    -> StoredAuditPage?
  {
    let database = try ready()
    var newest = Int64.max
    var criteria: [String] = []
    var values: [StoreValue] = []
    if let since = query.since {
      criteria.append("at >= ?")
      values.append(.integer(Self.seconds(since)))
    }
    if let actor = query.actor {
      criteria.append("actor = ?")
      values.append(.text(actor))
    }
    if let session = query.session {
      criteria.append("session = ?")
      values.append(.text(session.uuidString))
    }
    let byCaller = query.actor != nil || query.session != nil
    var page = StoredAuditPage()
    do {
      if let before = query.before {
        let found = try database.query(
          "SELECT sequence FROM audit WHERE id = ?", [.text(before.uuidString)])
        guard case .integer(let sequence) = found.first?.first else { return nil }
        newest = sequence
      }
      // The oldest row the answer covers: the last one read, or none past the oldest kept.
      var oldest = newest
      scan: while true {
        let rows = try Self.auditRows(
          database, where: ["sequence < ?"] + criteria, [.integer(oldest)] + values, .down)
        guard !rows.isEmpty else {
          oldest = 0
          break
        }
        for row in rows {
          oldest = row.sequence
          switch row.entry {
          case .success(let entry): if query.passes(entry) { page.entries.append(entry) }
          case .failure: page.unreadable += 1
          }
          if page.entries.count == limit { break scan }
        }
      }
      let since = query.since.map { [StoreValue.integer(Self.seconds($0))] } ?? []
      let sinceCriterion = since.isEmpty ? "" : "AND at >= ?"
      if byCaller {
        let unindexed = try database.query(
          """
          SELECT count(*) FROM audit WHERE actor IS NULL AND sequence > ? AND sequence < ?
          \(sinceCriterion)
          """, [.integer(oldest), .integer(newest)] + since)
        if case .integer(let count) = unindexed.first?.first { page.unreadable += Int(count) }
      }
      if page.entries.count == limit, oldest > 0 {
        // Older rows a read on would meet: those that pass the criteria, or have no columns.
        let older = try database.query(
          """
          SELECT 1 FROM audit WHERE sequence < ?
          AND (\(criteria.isEmpty ? "1" : criteria.joined(separator: " AND "))
            \(byCaller ? "OR (actor IS NULL \(sinceCriterion))" : ""))
          LIMIT 1
          """, [.integer(oldest)] + values + (byCaller ? since : []))
        if !older.isEmpty { page.nextBefore = page.entries.last?.id }
      }
    } catch {
      throw .unreadable(reason: "\(error)")
    }
    return page
  }

  /// One audit row: its sequence, and its entry or why it cannot be read.
  private struct AuditRow {
    let sequence: Int64
    let entry: Result<AuditEntry, PolicyStoreIssue>
  }

  private enum Direction: String {
    case up = "ASC"
    case down = "DESC"
  }

  /// Up to `auditChunkSize` audit rows that meet every one of `criteria`, fixed SQL whose values
  /// are bound from `values`, in order of `sequence`.
  private static func auditRows(
    _ database: StoreDatabase, where criteria: [String], _ values: [StoreValue],
    _ direction: Direction
  ) throws(StoreError) -> [AuditRow] {
    try database.query(
      """
      SELECT sequence, id, at, actor, session, entry FROM audit
      WHERE \(criteria.joined(separator: " AND ")) ORDER BY sequence \(direction.rawValue) LIMIT ?
      """, values + [.integer(auditChunkSize)]
    ).compactMap { row in
      guard case .integer(let sequence) = row.first else { return nil }
      return AuditRow(
        sequence: sequence, entry: Result { () throws(PolicyStoreIssue) in try auditEntry(row) })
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
      origin: stored.origin, createdAt: proposal.createdAt, expiresAt: proposal.expiresAt,
      status: known,
      resolvedBy: proposal.resolvedBy, resolvedAt: proposal.resolvedAt)
  }

  private static func auditEntry(_ row: [StoreValue]) throws(PolicyStoreIssue) -> AuditEntry {
    let place = Place(table: "audit", row: row, idColumn: 1)
    guard row.count == 6, case .integer = row[0], case .text(let id) = row[1],
      case .integer(let at) = row[2], case .text(let text) = row[5]
    else { throw place.unreadable("unexpected columns") }
    // Left empty by the migration that added them, for a row it could not read.
    guard case .text(let actor) = row[3], case .text(let session) = row[4] else {
      throw place.unreadable("it could not be read when the log was indexed")
    }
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
    let accessIsKnown = [entry.beforeAgentAccess, entry.afterAgentAccess].allSatisfy { access in
      switch access {
      case nil, .known: true
      case .unknown: false
      }
    }
    let narrowAllowIsKnown = [entry.beforeAgentNarrowAllow, entry.afterAgentNarrowAllow]
      .allSatisfy { setting in
        switch setting {
        case nil, .known: true
        case .unknown: false
        }
      }
    let reasonIsKnown =
      switch entry.reason {
      case nil, .known: true
      case .unknown: false
      }
    guard case .known = entry.action, case .known = entry.result, roleIsKnown, modesAreKnown,
      filtersAreKnown, accessIsKnown, narrowAllowIsKnown, reasonIsKnown,
      case .known = entry.actor.identity.kind
    else { throw place.unreadable("it holds a value this release cannot read") }
    guard entry.id.uuidString == id, seconds(entry.at) == at,
      entry.actor.identity.name == actor, entry.actor.identity.session.uuidString == session
    else {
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
    case "agentAccess": stored.agentAccess = try place.decode(AgentAccess.self, from: value)
    case "agentNarrowAllow":
      stored.agentNarrowAllow = try place.decode(AgentNarrowAllow.self, from: value)
    case "builtInSwitches":
      stored.builtInSwitches = try place.decode(BuiltInSwitches.self, from: value)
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
    if let access = commit.agentAccess {
      settings.append([.text("agentAccess"), .text(try Self.json(access))])
    }
    if let setting = commit.agentNarrowAllow {
      settings.append([.text("agentNarrowAllow"), .text(try Self.json(setting))])
    }
    if let switches = commit.builtInSwitches {
      settings.append([.text("builtInSwitches"), .text(try Self.json(switches))])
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
        try database.execute(
          "INSERT INTO audit (id, at, actor, session, entry) VALUES (?, ?, ?, ?, ?)", values)
      }
      if !audit.isEmpty {
        // Retention: every row more than `auditCapacity` sequences older than the newest. Rows
        // are only ever appended, at the next sequence, and dropped oldest first, so that leaves
        // the newest `auditCapacity`; a file with gaps keeps fewer, never more. Counting back by
        // offset instead walks the whole log on every commit: 11 ms a commit, not 0.5 ms.
        try database.execute(
          "DELETE FROM audit WHERE sequence <= (SELECT max(sequence) FROM audit) - ?",
          [.integer(Int64(auditCapacity))])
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
      requester: StoredRequester(role: record.requester.role, identity: record.requester.identity),
      origin: record.origin)
    return [
      .text(record.id.uuidString), .text(record.status.rawValue),
      .integer(seconds(record.createdAt)), .integer(seconds(record.expiresAt)),
      .text(try json(stored)),
    ]
  }

  private static func auditValues(_ entry: AuditEntry) throws -> [StoreValue] {
    [
      .text(entry.id.uuidString), .integer(seconds(entry.at)), .text(entry.actor.identity.name),
      .text(entry.actor.identity.session.uuidString), .text(try json(entry)),
    ]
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

/// A proposal as the store keeps it: the wire `Proposal`, the caller that asked, whose role the
/// wire form leaves out, and the origin of the rules approving it makes, such as `import`, left
/// out when they take the requester's.
private struct StoredProposal: Codable {
  var proposal: Proposal
  var requester: StoredRequester
  var origin: RuleOrigin?
}

private struct StoredRequester: Codable {
  var role: CallerRole
  var identity: CallerIdentity
}
