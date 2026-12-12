import ControlAPI
import Foundation
import Testing
import TinyBouncerCore
import TinyBouncerService
import TinyBouncerStore

private let start = Date(timeIntervalSince1970: 1_790_000_000)

private func id(_ number: Int) -> UUID {
  UUID(uuidString: String(format: "00000000-0000-4000-8000-%012d", number))!
}

private func definition(_ action: RuleAction, host: String) -> RuleDefinition {
  RuleDefinition(
    process: .codeID(CodeID("ABCDE12345/com.example.app")!), owner: .me,
    remote: .host(DNSName(host)),
    ports: .only([PortRange(443)]), protocol: .tcp, direction: .outgoing, action: action,
    priority: .normal)
}

private func rule(_ number: Int, _ action: RuleAction, createdAt: Date = start) -> Rule {
  Rule(
    id: id(number), definition: definition(action, host: "host\(number).example.com"),
    lifetime: .forever, enabled: true, origin: .user, notes: "Rule \(number)",
    createdBy: "person", createdAt: createdAt)
}

/// A caller with every tier of identity filled in.
private let agent = Caller(
  role: .agent,
  identity: CallerIdentity(
    kind: .mcp, name: "example-agent", session: id(500),
    user: CallerIdentity.User(id: 501, name: "someone"),
    code: CallerIdentity.Code(
      codeID: "EXAMPLE123/org.example.agent", signingID: "org.example.agent", teamID: "EXAMPLE123",
      cdhash: "0123456789abcdef0123456789abcdef01234567"),
    observed: CallerIdentity.Observed(
      path: "/usr/local/bin/example-agent", pid: 4243,
      launchedBy: [
        CallerIdentity.Executable(codeID: "EXAMPLE123/com.example.shell", path: "/bin/sh")
      ],
      terminal: false)))
private let person = Caller(
  role: .editor, identity: CallerIdentity(kind: .cli, name: "person", session: id(501)))

private func proposal(_ number: Int, _ change: PolicyChange) -> ProposalRecord {
  ProposalRecord(
    id: id(number), changes: [change], rationale: "Because \(number)", requester: agent,
    createdAt: start, expiresAt: start + Proposal.lifetime)
}

private let firstCommit = PolicyCommit(
  addedRules: [rule(2, .allow), rule(1, .deny), rule(3, .allow, createdAt: start - 60)],
  addedProposals: [
    proposal(11, .addRule(NewRule(definition: definition(.allow, host: "new.example.com")))),
    proposal(12, .removeRule(id: id(1), ifRevision: 1)),
    proposal(
      13,
      .updateRule(
        id: id(2), ifRevision: 1,
        set: RuleUpdate(
          definition: definition(.deny, host: "host2.example.com"), lifetime: .until(start + 60),
          enabled: false, notes: "Changed"))),
    proposal(14, .setMode(.silentAllow)),
    proposal(15, .pauseFilter(minutes: 30)),
    ProposalRecord(
      id: id(16),
      changes: [
        .addRule(NewRule(definition: definition(.allow, host: "imported.example.com"))),
        .addRule(NewRule(definition: definition(.deny, host: "imported.example.net"))),
      ],
      rationale: "Shared file", requester: agent, origin: .import, createdAt: start,
      expiresAt: start + Proposal.lifetime),
  ],
  appendedAudit: [
    AuditEntry(
      id: id(21), at: start, actor: AuditActor(identity: person.identity, role: .editor),
      action: .addRule, result: .applied, ruleID: id(1), after: rule(1, .deny)),
    AuditEntry(
      id: id(22), at: start,
      actor: AuditActor(
        identity: agent.identity, role: .agent,
        claimedClient: ClaimedClient(name: "Example Agent", version: "1.0")),
      action: .addRule, result: .proposed, proposalID: id(11)),
    AuditEntry(
      id: id(25), at: start, actor: AuditActor(identity: agent.identity, role: .agent),
      action: .setMode, result: .applied, beforeMode: .alert, afterMode: .silentDeny),
    {
      var entry = AuditEntry(
        id: id(28), at: start, actor: AuditActor(identity: agent.identity, role: .agent),
        action: .importRules, result: .proposed, proposalID: id(16))
      entry.added = 2
      entry.skipped = 1
      return entry
    }(),
    AuditEntry(
      id: id(26), at: start, actor: AuditActor(identity: person.identity, role: .editor),
      action: .pauseFilter, result: .applied, beforeFilter: .running,
      afterFilter: .paused(until: start + 600)),
    {
      var entry = AuditEntry(
        id: id(29), at: start, actor: AuditActor(identity: person.identity, role: .editor),
        action: .setAgentAccess, result: .applied)
      entry.beforeAgentAccess = .known(.on)
      entry.afterAgentAccess = .known(.off)
      return entry
    }(),
    {
      var entry = AuditEntry(
        id: id(60), at: start, actor: AuditActor(identity: person.identity, role: .editor),
        action: .setAgentNarrowAllow, result: .applied)
      entry.beforeAgentNarrowAllow = .known(.off)
      entry.afterAgentNarrowAllow = .known(.on)
      return entry
    }(),
    {
      var entry = AuditEntry(
        id: id(61), at: start, actor: AuditActor(identity: person.identity, role: .agent),
        action: .addRule, result: .applied, ruleID: id(1), after: rule(1, .allow))
      entry.reason = .known(.narrowAgentAllow)
      return entry
    }(),
  ],
  mode: .silentDeny, filter: .paused(until: start + 600), agentAccess: .off,
  agentNarrowAllow: .on,
  builtInSwitches: BuiltInSwitches(
    version: 1, switches: [id(901): BuiltInSwitch(enabled: false, count: 1)]))

private func secondCommit() -> PolicyCommit {
  var updated = rule(2, .allow)
  updated.enabled = false
  updated.revision = 2
  var approved = proposal(11, firstCommit.addedProposals[0].changes[0])
  approved.resolve(as: .approved, by: "person", at: start + 30)
  return PolicyCommit(
    addedRules: [rule(4, .allow, createdAt: start + 30)], updatedRules: [updated],
    removedRuleIDs: [id(1)], updatedProposals: [approved],
    appendedAudit: [
      AuditEntry(
        id: id(23), at: start + 30, actor: AuditActor(identity: person.identity, role: .editor),
        action: .updateRule, result: .applied, ruleID: id(2), before: rule(2, .allow),
        after: updated),
      // Recorded after the entries above with a clock set back: the log keeps the order of
      // recording.
      AuditEntry(
        id: id(24), at: start - 3600, actor: .service(session: id(502)), action: .expireProposal,
        result: .expired, proposalID: id(12)),
      AuditEntry(
        id: id(27), at: start + 600, actor: .service(session: id(502)), action: .expirePause,
        result: .expired, beforeFilter: .paused(until: start + 600), afterFilter: .running),
    ],
    mode: .silentAllow, filter: .running, agentAccess: .on,
    builtInSwitches: BuiltInSwitches(
      version: 2,
      switches: [
        id(901): BuiltInSwitch(enabled: true, count: 2),
        id(902): BuiltInSwitch(enabled: false, count: 1),
      ]))
}

extension ProposalRecord {
  fileprivate mutating func resolve(as status: ProposalStatus, by name: String, at date: Date) {
    self = ProposalRecord(
      id: id, changes: changes, rationale: rationale, requester: requester, createdAt: createdAt,
      expiresAt: expiresAt, status: status, resolvedBy: name, resolvedAt: date)
  }
}

/// What the two commits leave, in the order a load gives it: rules and proposals by creation
/// and then id.
private func expectedAfterBothCommits() -> StoredPolicy {
  let second = secondCommit()
  return StoredPolicy(
    rules: [rule(3, .allow, createdAt: start - 60), second.updatedRules[0], second.addedRules[0]],
    proposals: [second.updatedProposals[0]] + firstCommit.addedProposals.dropFirst(),
    mode: .silentAllow, filter: .running, agentAccess: .on, agentNarrowAllow: .on,
    builtInSwitches: second.builtInSwitches)
}

/// The audit log the two commits leave, in the order of recording.
private let expectedAuditAfterBothCommits = firstCommit.appendedAudit + secondCommit().appendedAudit

/// Every audit entry `store` holds, oldest first.
private func auditLog(of store: SQLitePolicyStore) throws -> [AuditEntry] {
  Array(
    (try store.audit(matching: AuditQuery(), limit: AuditQuery.maximumLimit))?.entries.reversed()
      ?? [])
}

private func path(in directory: URL) -> String {
  directory.appendingPathComponent("policy.sqlite").path
}

@Test func everyRecordKindSurvivesReopening() throws {
  try withTemporaryDirectory { directory throws in
    do {
      let store = SQLitePolicyStore(at: path(in: directory))
      #expect(try store.load() == StoredPolicy())
      #expect(try auditLog(of: store).isEmpty)
      try store.commit(firstCommit)
      try store.commit(secondCommit())
      #expect(try store.load() == expectedAfterBothCommits())
      #expect(try auditLog(of: store) == expectedAuditAfterBothCommits)
    }
    let reopened = SQLitePolicyStore(at: path(in: directory))
    let loaded = try reopened.load()
    #expect(loaded == expectedAfterBothCommits())
    #expect(try reopened.load() == loaded, "a second load gave another order")
    #expect(try auditLog(of: reopened) == expectedAuditAfterBothCommits)
  }
}

/// Every mode is kept as its wire name and read back, `alertOnRisk` included.
@Test(arguments: OperationMode.allCases)
func aSavedModeIsReadBack(mode: OperationMode) throws {
  try withTemporaryDirectory { directory throws in
    let file = path(in: directory)
    try SQLitePolicyStore(at: file).commit(PolicyCommit(mode: mode))
    #expect(try SQLitePolicyStore(at: file).load().mode == mode)
  }
}

/// What each commit adds to the second, making it fail after the rest of it went through.
private let failingParts: [(String, PolicyCommit)] = [
  ("removes a rule that is not there", PolicyCommit(removedRuleIDs: [id(99)])),
  ("updates a rule that is not there", PolicyCommit(updatedRules: [rule(99, .deny)])),
  ("adds a rule that is there", PolicyCommit(addedRules: [rule(3, .allow)])),
  (
    "updates a proposal that is not there",
    PolicyCommit(updatedProposals: [proposal(99, .removeRule(id: id(3), ifRevision: 1))])
  ),
  ("appends an entry that is there", PolicyCommit(appendedAudit: [firstCommit.appendedAudit[0]])),
]

@Test(arguments: failingParts)
func aFailingCommitKeepsNothing(name: String, failing: PolicyCommit) throws {
  try withTemporaryDirectory { directory throws in
    let store = SQLitePolicyStore(at: path(in: directory))
    try store.commit(firstCommit)
    let before = try store.load()
    let auditBefore = try auditLog(of: store)
    var commit = secondCommit()
    commit.removedRuleIDs += failing.removedRuleIDs
    commit.updatedRules += failing.updatedRules
    commit.addedRules += failing.addedRules
    commit.updatedProposals += failing.updatedProposals
    commit.appendedAudit += failing.appendedAudit
    #expect(throws: (any Error).self) { try store.commit(commit) }
    #expect(try store.load() == before)
    #expect(try auditLog(of: store) == auditBefore)
    #expect(try SQLitePolicyStore(at: path(in: directory)).load() == before)
    // The connection is usable again.
    try store.commit(secondCommit())
    #expect(try store.load() == expectedAfterBothCommits())
    #expect(try auditLog(of: store) == expectedAuditAfterBothCommits)
  }
}

/// SQL a damaged or tampered file could hold, and the row a load must name.
private let tamperings: [(String, String, UUID)] = [
  ("UPDATE rules SET record = '{' WHERE id = '\(id(2).uuidString)'", "rules", id(2)),
  ("UPDATE rules SET revision = 7 WHERE id = '\(id(2).uuidString)'", "rules", id(2)),
  (
    "UPDATE rules SET record = replace(record, '\"action\":\"deny\"', '\"action\":\"maybe\"') "
      + "WHERE id = '\(id(1).uuidString)'", "rules", id(1)
  ),
  (
    "UPDATE rules SET record = replace(record, '\"direction\"', '\"later\":1,\"direction\"') "
      + "WHERE id = '\(id(1).uuidString)'", "rules", id(1)
  ),
  // A code ID in no known form: the rule would match nothing, so skipping it or keeping it are
  // both wrong.
  (
    "UPDATE rules SET record = replace(record, 'ABCDE12345', 'TEAMID') "
      + "WHERE id = '\(id(1).uuidString)'", "rules", id(1)
  ),
  (
    "UPDATE rules SET record = replace(record, 'ABCDE12345', 'abcde12345') "
      + "WHERE id = '\(id(3).uuidString)'", "rules", id(3)
  ),
  (
    "UPDATE proposals SET record = replace(record, 'ABCDE12345', 'TEAMID') "
      + "WHERE id = '\(id(11).uuidString)'", "proposals", id(11)
  ),
  (
    "UPDATE proposals SET record = replace(record, '\"removeRule\"', '\"renameRule\"') "
      + "WHERE id = '\(id(12).uuidString)'", "proposals", id(12)
  ),
  (
    "UPDATE proposals SET record = replace(record, '\"role\":\"agent\"', '\"role\":\"boss\"') "
      + "WHERE id = '\(id(11).uuidString)'", "proposals", id(11)
  ),
  (
    "UPDATE proposals SET status = 'approved' WHERE id = '\(id(13).uuidString)'", "proposals",
    id(13)
  ),
  (
    "UPDATE proposals SET record = replace(record, '\"silentAllow\"', '\"lockdown\"') "
      + "WHERE id = '\(id(14).uuidString)'", "proposals", id(14)
  ),
  (
    "UPDATE proposals SET record = replace(record, '\"minutes\":30', '\"minutes\":0') "
      + "WHERE id = '\(id(15).uuidString)'", "proposals", id(15)
  ),
]

/// SQL that leaves an audit row this release cannot read, and the row.
private let auditTamperings: [(String, UUID)] = [
  ("UPDATE audit SET entry = '{' WHERE id = '\(id(22).uuidString)'", id(22)),
  (
    "UPDATE audit SET entry = replace(entry, '\"proposed\"', '\"pondered\"') "
      + "WHERE id = '\(id(22).uuidString)'", id(22)
  ),
  ("UPDATE audit SET at = 0 WHERE id = '\(id(21).uuidString)'", id(21)),
  ("UPDATE audit SET actor = 'person' WHERE id = '\(id(22).uuidString)'", id(22)),
  ("UPDATE audit SET session = '\(id(501).uuidString)' WHERE id = '\(id(22).uuidString)'", id(22)),
  (
    "UPDATE audit SET entry = replace(entry, '\"beforeMode\":\"alert\"', "
      + "'\"beforeMode\":\"lockdown\"') WHERE id = '\(id(25).uuidString)'", id(25)
  ),
  (
    "UPDATE audit SET entry = replace(entry, '\"beforeFilter\":\"running\"', "
      + "'\"beforeFilter\":\"stopping\"') WHERE id = '\(id(26).uuidString)'", id(26)
  ),
  (
    "UPDATE audit SET entry = replace(entry, '\"afterAgentAccess\":\"off\"', "
      + "'\"afterAgentAccess\":\"readOnly\"') WHERE id = '\(id(29).uuidString)'", id(29)
  ),
]

/// The columns and entry of audit row `id`, as the file holds them.
private func auditRow(_ id: UUID, in file: String) throws -> [StoreValue] {
  try openReady(file, SQLitePolicyStore.schema).query(
    "SELECT sequence, id, at, actor, session, entry FROM audit WHERE id = ?", [.text(id.uuidString)]
  ).first ?? []
}

/// An audit row this release cannot read does not fail the load: the load counts it, a read of
/// the log counts it where it lies and returns every other entry, new entries are still appended,
/// and the row stays exactly as it was.
@Test(arguments: auditTamperings)
func anUnreadableAuditRowIsCountedAndLeftAsItWas(sql: String, row: UUID) throws {
  try withTemporaryDirectory { directory throws in
    let file = path(in: directory)
    do {
      let store = SQLitePolicyStore(at: file)
      try store.commit(firstCommit)
      try store.commit(secondCommit())
    }
    try writeWithPlainSQLite(file, sql)
    let damaged = try auditRow(row, in: file)
    let store = SQLitePolicyStore(at: file)
    var expected = expectedAfterBothCommits()
    expected.unreadableAuditEntries = 1
    #expect(try store.load() == expected)
    let readable = expectedAuditAfterBothCommits.filter { $0.id != row }
    #expect(
      try store.audit(matching: AuditQuery(), limit: AuditQuery.maximumLimit)
        == StoredAuditPage(entries: readable.reversed(), unreadable: 1))
    // Newer than the damaged row: the oldest in the answer is newer still, so it is not counted.
    #expect(
      try store.audit(matching: AuditQuery(), limit: 1)
        == StoredAuditPage(
          entries: [readable[readable.count - 1]], nextBefore: readable[readable.count - 1].id))

    let appended = AuditEntry(
      id: id(30), at: start + 900, actor: AuditActor(identity: person.identity, role: .editor),
      action: .setMode, result: .applied, beforeMode: .silentAllow, afterMode: .alert)
    try store.commit(PolicyCommit(appendedAudit: [appended], mode: .alert))
    #expect(
      try store.audit(matching: AuditQuery(), limit: AuditQuery.maximumLimit)
        == StoredAuditPage(entries: [appended] + readable.reversed(), unreadable: 1))
    #expect(try auditRow(row, in: file) == damaged)
  }
}

@Test(arguments: tamperings)
func anUnreadableRowFailsTheWholeLoad(sql: String, table: String, row: UUID) throws {
  try withTemporaryDirectory { directory throws in
    let file = path(in: directory)
    try SQLitePolicyStore(at: file).commit(firstCommit)
    try writeWithPlainSQLite(file, sql)
    #expect {
      _ = try SQLitePolicyStore(at: file).load()
    } throws: { error in
      guard case .unreadable(let reason) = error as? PolicyStoreIssue else { return false }
      return reason.hasPrefix("\(table) row \(row.uuidString):")
    }
  }
}

/// A setting the file holds that this release cannot read, a mode, filter state or agent access it
/// does not know or a name it does not know, fails the whole load: guessing either could let
/// traffic or an agent through.
@Test(arguments: [
  ("UPDATE settings SET value = '\"lockdown\"' WHERE name = 'mode'", "mode"),
  ("UPDATE settings SET value = 'alert' WHERE name = 'mode'", "mode"),
  ("UPDATE settings SET value = '\"stopping\"' WHERE name = 'filter'", "filter"),
  ("UPDATE settings SET value = '{\"pausedUntil\":\"soon\"}' WHERE name = 'filter'", "filter"),
  ("UPDATE settings SET value = '\"readOnly\"' WHERE name = 'agentAccess'", "agentAccess"),
  (
    "UPDATE settings SET value = '\"readOnly\"' WHERE name = 'agentNarrowAllow'",
    "agentNarrowAllow"
  ),
  (
    "UPDATE settings SET value = '{\"version\":1}' WHERE name = 'builtInSwitches'",
    "builtInSwitches"
  ),
  (
    "UPDATE settings SET value = '{\"version\":1,\"switches\":[{\"id\":\"00000000-0000-4000-8000-000000000385\",\"enabled\":true,\"count\":-1}]}' WHERE name = 'builtInSwitches'",
    "builtInSwitches"
  ),
  ("INSERT INTO settings (name, value) VALUES ('theme', '\"dark\"')", "theme"),
])
func anUnreadableSettingFailsTheWholeLoad(sql: String, name: String) throws {
  try withTemporaryDirectory { directory throws in
    let file = path(in: directory)
    try SQLitePolicyStore(at: file).commit(firstCommit)
    try writeWithPlainSQLite(file, sql)
    #expect {
      _ = try SQLitePolicyStore(at: file).load()
    } throws: { error in
      guard case .unreadable(let reason) = error as? PolicyStoreIssue else { return false }
      return reason.hasPrefix("settings row \(name):")
    }
  }
}

/// A file from before the mode was kept, with rules in it, is backed up and migrated, and loads
/// with what it held and no mode, so the service keeps its host's.
@Test func aFileOfTheFirstVersionIsMigratedWithWhatItHolds() throws {
  try withTemporaryDirectory { directory throws in
    let file = path(in: directory)
    let first = StoreSchema(kind: .policy, migrations: [SQLitePolicyStore.schema.migrations[0]])
    do {
      let database = try openReady(file, first)
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      let record = String(decoding: try encoder.encode(rule(1, .deny)), as: UTF8.self)
      try database.execute(
        "INSERT INTO rules (id, revision, created_at, record) VALUES (?, 1, ?, ?)",
        [.text(id(1).uuidString), .integer(Int64(start.timeIntervalSince1970)), .text(record)])
    }
    let store = SQLitePolicyStore(at: file)
    #expect(try store.load() == StoredPolicy(rules: [rule(1, .deny)]))
    #expect(
      try readWithPlainSQLite(file, "PRAGMA user_version")
        == Int64(SQLitePolicyStore.schema.latestVersion))
    #expect(
      try readWithPlainSQLite(file + StoreDatabase.backupSuffix, "PRAGMA user_version") == 1)
    try store.commit(PolicyCommit(mode: .silentDeny))
    #expect(
      try SQLitePolicyStore(at: file).load()
        == StoredPolicy(rules: [rule(1, .deny)], mode: .silentDeny))
  }
}

/// A file from before the audit log was indexed by caller gets each row's actor and session as
/// columns, every other column as it was. A row the migration cannot read keeps both empty and its
/// entry untouched, and does not fail the migration: reading it reports it instead.
@Test func aFileOfTheSecondVersionGetsItsAuditIndexedByCaller() throws {
  try withTemporaryDirectory { directory throws in
    let file = path(in: directory)
    let second = StoreSchema(
      kind: .policy, migrations: Array(SQLitePolicyStore.schema.migrations.prefix(2)))
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    // Two by a person around two by an agent, the second of them unreadable.
    let entries = [id(21), id(22), id(25), id(26)].compactMap { wanted in
      firstCommit.appendedAudit.first { $0.id == wanted }
    }
    do {
      let database = try openReady(file, second)
      for (index, entry) in entries.enumerated() {
        let text = index == 1 ? "{" : String(decoding: try encoder.encode(entry), as: UTF8.self)
        try database.execute(
          "INSERT INTO audit (sequence, id, at, entry) VALUES (?, ?, ?, ?)",
          [
            .integer(Int64(10 + index)), .text(entry.id.uuidString),
            .integer(Int64(entry.at.timeIntervalSince1970)), .text(text),
          ])
      }
    }
    _ = SQLitePolicyStore(at: file)
    #expect(
      try readWithPlainSQLite(file, "PRAGMA user_version")
        == Int64(SQLitePolicyStore.schema.latestVersion))
    for (index, entry) in entries.enumerated() where index != 1 {
      #expect(
        try readWithPlainSQLite(
          file,
          """
          SELECT count(*) FROM audit WHERE sequence = \(10 + index)
          AND id = '\(entry.id.uuidString)' AND at = \(Int64(entry.at.timeIntervalSince1970))
          AND actor = '\(entry.actor.identity.name)'
          AND session = '\(entry.actor.identity.session.uuidString)'
          """) == 1, "row \(index)")
    }
    #expect(
      try readWithPlainSQLite(
        file,
        """
        SELECT count(*) FROM audit WHERE sequence = 11 AND id = '\(entries[1].id.uuidString)'
        AND actor IS NULL AND session IS NULL AND entry = '{'
        """) == 1)
    #expect(try readWithPlainSQLite(file, "SELECT count(*) FROM audit") == Int64(entries.count))
    #expect(
      try readWithPlainSQLite(
        file,
        "SELECT count(*) FROM sqlite_schema WHERE name IN ('audit_by_actor', 'audit_by_session')")
        == 2)

    // The row without columns is counted by every read whose answer reaches back to it, those
    // narrowed by actor or session included, which can never select it.
    let store = SQLitePolicyStore(at: file)
    #expect(try store.load().unreadableAuditEntries == 1)
    let byPerson = [entries[3], entries[0]]
    for (query, limit, expected) in [
      (
        AuditQuery(), 2,
        StoredAuditPage(entries: [entries[3], entries[2]], nextBefore: entries[2].id)
      ),
      (
        AuditQuery(), 3,
        StoredAuditPage(entries: [entries[3], entries[2], entries[0]], unreadable: 1)
      ),
      (
        AuditQuery(actor: "person"), 1,
        StoredAuditPage(entries: [entries[3]], nextBefore: entries[3].id)
      ),
      (AuditQuery(actor: "person"), 2, StoredAuditPage(entries: byPerson, unreadable: 1)),
      (
        AuditQuery(session: person.identity.session), 9,
        StoredAuditPage(entries: byPerson, unreadable: 1)
      ),
      (AuditQuery(actor: "nobody"), 9, StoredAuditPage(unreadable: 1)),
      (AuditQuery(since: start + 1, actor: "nobody"), 9, StoredAuditPage()),
    ] {
      #expect(try store.audit(matching: query, limit: limit) == expected, "\(query) \(limit)")
    }
  }
}

/// Every query the SQLite store answers, it answers as the in-memory store does: the same
/// entries, newest first, narrowed in SQL. The log is longer than one chunk of rows, alternates
/// callers and has a clock set back, so `since` cannot stop a read early.
@Test func auditReadsAgreeWithTheInMemoryStore() throws {
  try withTemporaryDirectory { directory throws in
    let callers = [
      person, agent,
      Caller(role: .agent, identity: CallerIdentity(kind: .mcp, name: "other", session: id(503))),
    ]
    var entries: [AuditEntry] = []
    for number in 0..<1_234 {
      let caller = callers[number % 3 == 2 ? 2 : number % 2]
      // Back an hour every 400 entries.
      let at = start + Double(number % 400) - Double(number / 400) * 3600
      entries.append(
        AuditEntry(
          id: id(10_000 + number), at: at,
          actor: AuditActor(identity: caller.identity, role: caller.role),
          action: .setMode, result: .refused))
    }
    let store = SQLitePolicyStore(at: path(in: directory))
    try store.commit(PolicyCommit(appendedAudit: Array(entries.prefix(600))))
    try store.commit(PolicyCommit(appendedAudit: Array(entries.dropFirst(600))))
    let oracle = InMemoryPolicyStore(audit: entries)
    for since in [nil, start - 7200, start + 399, start + 1000] {
      for actor in [nil, "person", "example-agent", "other", "nobody"] {
        for session in [nil, id(500), id(501), id(503), id(999)] {
          for limit in [1, 100, AuditQuery.maximumLimit] {
            let query = AuditQuery(since: since, actor: actor, session: session)
            #expect(
              try store.audit(matching: query, limit: limit)
                == oracle.audit(matching: query, limit: limit), "\(query), limit \(limit)")
          }
          // Walked back a page at a time, both give the same pages, and together every entry
          // that passes, once.
          var query = AuditQuery(since: since, actor: actor, session: session)
          var walked: [AuditEntry] = []
          while true {
            let page = try #require(try store.audit(matching: query, limit: 150))
            #expect(page == oracle.audit(matching: query, limit: 150), "\(query)")
            walked += page.entries
            guard let next = page.nextBefore else { break }
            query.before = next
          }
          #expect(walked == entries.reversed().filter(query.passes))
        }
      }
    }
    #expect(try store.audit(matching: AuditQuery(before: id(9)), limit: 1) == nil)
    #expect(oracle.audit(matching: AuditQuery(before: id(9)), limit: 1) == nil)
  }
}

/// A run of unreadable entries longer than a page does not stop a reader walking back: a page
/// holds the next readable entries and counts the unreadable ones between.
@Test func aRunOfUnreadableEntriesIsWalkedPast() throws {
  try withTemporaryDirectory { directory throws in
    let file = path(in: directory)
    let entries = (1...6).map { number in
      AuditEntry(
        id: id(600 + number), at: start + Double(number),
        actor: AuditActor(identity: person.identity, role: .editor), action: .setMode,
        result: .refused)
    }
    try SQLitePolicyStore(at: file).commit(PolicyCommit(appendedAudit: entries))
    for number in 2...4 {
      try writeWithPlainSQLite(
        file, "UPDATE audit SET entry = '{' WHERE id = '\(id(600 + number).uuidString)'")
    }
    let store = SQLitePolicyStore(at: file)
    for query in [AuditQuery(), AuditQuery(actor: "person")] {
      #expect(
        try store.audit(matching: query, limit: 1)
          == StoredAuditPage(entries: [entries[5]], nextBefore: entries[5].id))
      var older = query
      older.before = entries[5].id
      #expect(
        try store.audit(matching: older, limit: 1)
          == StoredAuditPage(entries: [entries[4]], nextBefore: entries[4].id))
      older.before = entries[4].id
      #expect(
        try store.audit(matching: older, limit: 1)
          == StoredAuditPage(entries: [entries[0]], unreadable: 3))
    }
  }
}

/// The audit table is only appended to, but for retention: no statement in the store's source
/// updates it or replaces a row of it, and its one DELETE statement drops the oldest rows past the
/// cap.
@Test func auditTableIsOnlyAppendedTo() throws {
  let sources = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    .appendingPathComponent("Sources/TinyBouncerStore")
  let files = try FileManager.default.contentsOfDirectory(atPath: sources.path)
    .filter { $0.hasSuffix(".swift") }
  #expect(files.contains("SQLitePolicyStore.swift"))
  let changes = try Regex(
    #"(?i)(UPDATE(\s+OR\s+\w+)?|REPLACE\s+INTO|INSERT\s+OR\s+REPLACE\s+INTO)\s+"?audit\b"#)
  let deletes = try Regex(#"(?i)DELETE\s+FROM\s+"?audit\b[^"]*"#)
  var deleteStatements: [String] = []
  for file in files {
    let text = try String(contentsOf: sources.appendingPathComponent(file), encoding: .utf8)
    #expect(!text.contains(changes), "\(file) changes the audit table")
    #expect(!text.contains(try Regex(#"(?i)ON\s+CONFLICT"#)), "\(file) upserts")
    deleteStatements += text.matches(of: deletes).map { String(text[$0.range]) }
  }
  #expect(
    deleteStatements == [
      "DELETE FROM audit WHERE sequence <= (SELECT max(sequence) FROM audit) - ?"
    ])
}

/// The store keeps the newest entries up to its cap, dropping the oldest in the commit that
/// appends past it; an entry dropped can no longer be read on from, and a commit that fails drops
/// nothing.
@Test func theAuditLogKeepsTheNewestUpToItsCap() throws {
  try withTemporaryDirectory { directory throws in
    let file = path(in: directory)
    let store = SQLitePolicyStore(at: file, auditCapacity: 5)
    let entries = (1...9).map { number in
      AuditEntry(
        id: id(700 + number), at: start + Double(number),
        actor: AuditActor(identity: person.identity, role: .editor), action: .setMode,
        result: .refused)
    }
    func kept() throws -> [AuditEntry] {
      try #require(try store.audit(matching: AuditQuery(), limit: 100)).entries.reversed()
    }
    try store.commit(PolicyCommit(appendedAudit: Array(entries[0..<3])))
    #expect(try kept() == Array(entries[0..<3]))
    try store.commit(PolicyCommit(appendedAudit: Array(entries[3..<7])))
    #expect(try kept() == Array(entries[2..<7]))
    #expect(try readWithPlainSQLite(file, "SELECT count(*) FROM audit") == 5)
    #expect(try store.audit(matching: AuditQuery(before: entries[1].id), limit: 1) == nil)

    #expect(throws: (any Error).self) {
      try store.commit(PolicyCommit(appendedAudit: [entries[7], entries[7]]))
    }
    #expect(try kept() == Array(entries[2..<7]))
    try store.commit(PolicyCommit(appendedAudit: [entries[7], entries[8]]))
    #expect(try kept() == Array(entries[4..<9]))
    #expect(try SQLitePolicyStore(at: file).load().unreadableAuditEntries == 0)
  }
}

/// The census counts every audit row, readable or not, and reads the version from the file.
@Test func theCensusCountsAuditRowsAndReadsTheSchemaVersion() throws {
  try withTemporaryDirectory { directory throws in
    let file = path(in: directory)
    let store = SQLitePolicyStore(at: file)
    let latest = Int(SQLitePolicyStore.schema.latestVersion)
    #expect(try store.census() == (latest, 0))
    try store.commit(firstCommit)
    try writeWithPlainSQLite(file, "UPDATE audit SET entry = 'not json'")
    let counted = try store.census()
    #expect(counted == (latest, firstCommit.appendedAudit.count))
    #expect(try store.load().unreadableAuditEntries == counted.auditEntries)

    try writeWithPlainSQLite(directory.appendingPathComponent("other").path, "CREATE TABLE t (x)")
    #expect(throws: PolicyStoreIssue.notOurs) {
      try SQLitePolicyStore(at: directory.appendingPathComponent("other").path).census()
    }
  }
}

// MARK: The service on the store

private struct Restartable {
  let path: String

  func service(at now: Date) throws -> PolicyService {
    PolicyService(
      state: PolicyState(
        rules: [], filter: .running, mode: .alert, extensionHealth: .healthy,
        productVersion: "0.1.0"),
      store: SQLitePolicyStore(at: path), now: { now })
  }
}

private func send(_ request: ControlRequest, as caller: Caller, to service: PolicyService)
  async throws -> Result<ControlResponse, ControlError>
{
  let reply = await service.handle(
    try JSONEncoder().encode(RequestEnvelope(request)), caller: caller)
  return try JSONDecoder().decode(ResponseEnvelope.self, from: reply).result
}

/// Everything the service lists, as a client reads it. Compared decoded: the encoder's key order
/// differs from one encoding to the next.
private func listings(of service: PolicyService) async throws -> [Result<
  ControlResponse, ControlError
>] {
  var replies: [Result<ControlResponse, ControlError>] = []
  for request: ControlRequest in [
    .listRules(RuleQuery()), .listProposals(ProposalQuery()),
    .listAudit(AuditQuery(limit: AuditQuery.maximumLimit)),
  ] {
    replies.append(try await send(request, as: person, to: service))
  }
  return replies
}

@Test func aServiceAnswersTheSameAfterARestart() async throws {
  try await withAwaitingTemporaryDirectory { directory async throws in
    let files = Restartable(path: path(in: directory))
    let service = try files.service(at: start)
    func outcome(_ request: ControlRequest, as caller: Caller) async throws -> ChangeOutcome? {
      guard case .success(.change(let outcome)) = try await send(request, as: caller, to: service)
      else { return nil }
      return outcome
    }
    let denied = try #require(
      try await outcome(
        .addRule(NewRule(definition: definition(.deny, host: "a.example"))), as: agent)?
        .rule)
    let allowed = try #require(
      try await outcome(
        .addRule(NewRule(definition: definition(.allow, host: "b.example"))), as: person)?
        .rule)
    let first = try #require(
      try await outcome(
        .addRule(NewRule(definition: definition(.allow, host: "c.example"))), as: agent)?
        .proposal)
    let second = try #require(
      try await outcome(.removeRule(id: denied.id, ifRevision: 1), as: agent)?.proposal)
    _ = try #require(
      try await outcome(
        .updateRule(id: allowed.id, ifRevision: 1, set: RuleUpdate(notes: "Shared")), as: agent)?
        .proposal)
    guard
      case .success(.resolution(let approval)) = try await send(
        .approveProposal(id: first.id), as: person, to: service),
      case .success(.resolution(let rejection)) = try await send(
        .rejectProposal(id: second.id), as: person, to: service)
    else {
      Issue.record("Approving or rejecting failed")
      return
    }
    #expect(approval.proposal.status == .known(.approved) && approval.rules.count == 1)
    #expect(rejection.proposal.status == .known(.rejected) && rejection.rules.isEmpty)
    _ = try #require(
      try await outcome(
        .updateRule(id: allowed.id, ifRevision: 1, set: RuleUpdate(enabled: false)), as: person))
    let before = try await listings(of: service)

    let restarted = try files.service(at: start)
    #expect(try await listings(of: restarted) == before)

    // A day later the last proposal has expired, on whichever service sees it first.
    let later = try files.service(at: start + Proposal.lifetime)
    let expired = try await listings(of: later)
    #expect(expired != before)
    #expect(try await listings(of: try files.service(at: start + Proposal.lifetime)) == expired)
  }
}

/// A proposal to import keeps what it is across a restart: approved by a person on a service
/// started from the file, its rules are marked as imported, not as the agent's.
@Test func anImportProposalKeepsItsOriginAcrossARestart() async throws {
  try await withAwaitingTemporaryDirectory { directory async throws in
    let files = Restartable(path: path(in: directory))
    let file = RulesFile(rules: [
      RulesFile.Entry(definition: definition(.allow, host: "a.example")),
      RulesFile.Entry(definition: definition(.deny, host: "b.example")),
    ])
    guard
      case .success(.imported(let outcome)) = try await send(
        .importRules(file), as: agent, to: try files.service(at: start)),
      let proposal = outcome.proposal
    else {
      Issue.record("The import was not proposed")
      return
    }
    guard
      case .success(.resolution(let approval)) = try await send(
        .approveProposal(id: proposal.id), as: person, to: try files.service(at: start))
    else {
      Issue.record("The import could not be approved")
      return
    }
    #expect(approval.rules.count == 2)
    #expect(approval.rules.allSatisfy { $0.origin == .import && $0.createdBy == "example-agent" })
  }
}

// MARK: A file the service cannot read

private func service(on file: String) -> PolicyService {
  PolicyService(
    state: PolicyState(
      rules: [], filter: .running, mode: .silentDeny, extensionHealth: .healthy,
      productVersion: "0.1.0"),
    store: SQLitePolicyStore(at: file), now: { start + Proposal.lifetime })
}

/// That `service` says `issue`, serves nothing in `alert` mode with agent access off, and refuses
/// every write.
private func expectDegraded(_ service: PolicyService, _ issue: StoreIssue) async throws {
  #expect(
    try await send(.getStatus, as: person, to: service)
      == .success(
        .status(
          FirewallStatus(
            filter: .running, mode: .alert, extensionHealth: .degraded, storeIssue: issue,
            agentAccess: .off, agentNarrowAllow: .off, productVersion: "0.1.0"))))
  #expect(
    try await listings(of: service) == [
      .success(.rules([])), .success(.proposals([])), .success(.audit([])),
    ])
  for request: ControlRequest in [
    .addRule(NewRule(definition: definition(.deny, host: "a.example"))),
    .removeRule(id: id(3), ifRevision: 1),
    .updateRule(id: id(3), ifRevision: 1, set: RuleUpdate(enabled: false)),
    .approveProposal(id: id(11)), .rejectProposal(id: id(11)),
  ] {
    #expect(
      try await send(request, as: person, to: service) == .failure(.storeUnavailable),
      "\(request)")
  }
}

/// What opening a file like `fixture`'s finds, as a service reports it.
private func issue(of fixture: Fixture, in directory: URL) throws -> StoreIssue? {
  let probe = directory.appendingPathComponent("probe-\(UUID().uuidString).sqlite").path
  try fixture.make(probe)
  return
    switch try StoreDatabase.open(
      at: probe, schema: SQLitePolicyStore.schema, quickCheck: true)
  {
  case .notOurs: .notOurs
  case .newer: .newer
  case .unreadable: .unreadable
  case .ready: nil
  }
}

@Test func theFixturesCoverEveryIssue() throws {
  try withTemporaryDirectory { directory throws in
    let issues = try fixtures.map { try issue(of: $0, in: directory) }
    #expect(Set(issues) == [.notOurs, .newer, .unreadable])
  }
}

@Test(arguments: fixtures)
func aFileThatIsNotReadyDegradesTheServiceAndStaysAsItWas(fixture: Fixture) async throws {
  try await withAwaitingTemporaryDirectory { directory async throws in
    let expected = try #require(try issue(of: fixture, in: directory))
    let folder = directory.appendingPathComponent("store", isDirectory: true)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
    let file = path(in: folder)
    try fixture.make(file)
    let before = try Data(contentsOf: URL(fileURLWithPath: file))
    let names = try FileManager.default.contentsOfDirectory(atPath: folder.path).sorted()

    let service = service(on: file)
    try await expectDegraded(service, expected)

    #expect(try Data(contentsOf: URL(fileURLWithPath: file)) == before, "the file was changed")
    #expect(
      try FileManager.default.contentsOfDirectory(atPath: folder.path).sorted() == names,
      "files were added or removed next to it")
    withExtendedLifetime(service) {}
  }
}

/// A damaged audit log leaves the rules in force: the service is healthy, says the log is damaged,
/// lists what it can read and how much it cannot, and records new writes.
@Test func aDamagedAuditLogLeavesThePolicyInForce() async throws {
  try await withAwaitingTemporaryDirectory { directory async throws in
    let file = path(in: directory)
    do {
      let store = SQLitePolicyStore(at: file)
      try store.commit(firstCommit)
      try store.commit(secondCommit())
    }
    try writeWithPlainSQLite(file, auditTamperings[0].0)
    let service = PolicyService(
      state: PolicyState(
        rules: [], filter: .running, mode: .alert, extensionHealth: .healthy,
        productVersion: "0.1.0"),
      store: SQLitePolicyStore(at: file), now: { start + 1000 })

    #expect(
      try await send(.getStatus, as: person, to: service)
        == .success(
          .status(
            FirewallStatus(
              filter: .running, mode: .silentAllow, extensionHealth: .healthy,
              agentAccess: .on, agentNarrowAllow: .on, auditIssue: .unreadableEntries,
              productVersion: "0.1.0"))))
    #expect(
      try await send(.listRules(RuleQuery()), as: person, to: service)
        == .success(.rules(expectedAfterBothCommits().rules)))
    let readable = expectedAuditAfterBothCommits.filter { $0.id != auditTamperings[0].1 }
    #expect(
      try await send(.listAudit(AuditQuery()), as: person, to: service)
        == .success(.audit(readable.reversed(), page: AuditPage(unreadable: 1))))

    guard
      case .success(.change(let outcome)) = try await send(
        .setMode(.silentDeny), as: person, to: service),
      let auditID = outcome.auditID
    else {
      Issue.record("setMode failed")
      return
    }
    guard
      case .success(.audit(let entries, let page)) = try await send(
        .listAudit(AuditQuery()), as: person, to: service)
    else {
      Issue.record("listAudit failed")
      return
    }
    #expect(entries.map(\.id) == [auditID] + readable.reversed().map(\.id))
    #expect(page == AuditPage(unreadable: 1))
  }
}

/// A file that opens but holds a row this release cannot read is left as it was too, although
/// the store holds a connection that could write to it: the degraded service never commits.
@Test func aRowThatCannotBeReadDegradesTheServiceAndStaysAsItWas() async throws {
  try await withAwaitingTemporaryDirectory { directory async throws in
    let file = path(in: directory)
    try SQLitePolicyStore(at: file).commit(firstCommit)
    try writeWithPlainSQLite(file, tamperings[0].0)
    let before = try Data(contentsOf: URL(fileURLWithPath: file))

    let service = service(on: file)
    try await expectDegraded(service, .unreadable)

    #expect(try Data(contentsOf: URL(fileURLWithPath: file)) == before, "the file was changed")
    let journal = (try? FileManager.default.attributesOfItem(atPath: file + "-wal"))?[.size]
    #expect((journal as? NSNumber)?.intValue ?? 0 == 0, "something was written to the journal")
    withExtendedLifetime(service) {}
  }
}
