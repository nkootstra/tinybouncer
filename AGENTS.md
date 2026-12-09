# Tiny Bouncer

Open-source macOS application firewall. People, scripts and AI agents control it through one
Control API: the `tinybouncer` CLI and the `tinybouncer-mcp` server, and later the menu-bar app,
are thin clients of it. The project is in early development and filters no traffic yet: there is
no system extension, and the parts marked "planned" do not exist.

## How it fits together

- TinyBouncerCore (`Sources/TinyBouncerCore`): rule model, matcher, precedence and the verdict. A
  `RuleDefinition` holds everything that decides traffic (process, via, owner, remote, ports,
  protocol, direction, action, priority) and is what matching and precedence look at; a `Rule` is
  the service's record around it (id, revision, lifetime, profile, enabled, origin, notes, who
  made it and when), with the criteria under `"definition"` in JSON. New criteria go in the
  definition. A rule has no approval flag: a change waiting for a person is a `Proposal` of its
  own (ControlAPI). A `PolicySnapshot` is everything a verdict needs, as one immutable value: the
  enabled rules of every profile and the active one, each with the date its `until` lifetime ends,
  plus the `OperationMode` and `FilterState`, which live here so the verdict path needs only this
  module. `evaluate(_:at:)` decides a connection at a time the caller passes, returning an
  `Evaluation` (verdict, reason, snapshot generation); Core never reads a clock. `Decision` ranks
  the snapshot's entries and is the only implementation of precedence. No OS networking imports;
  builds on macOS and Linux.
- ControlAPI (`Sources/ControlAPI`): the versioned Control API's wire types, the caller roles and
  the role each call needs, the writes (`PolicyChange`: a `NewRule` to add, or a rule to remove or
  to update with a `RuleUpdate`, at the revision the caller saw; and the `Proposal` that holds
  changes waiting for a person), and `RulesFile`, the `.tinybouncer-rules` format: bytes in, a
  `RulesFile` or a `RulesFileError` naming the path out, and back to canonical bytes. It reads and
  writes no files; importing a file will be a Control API write. Foundation and TinyBouncerCore
  only; builds on macOS and Linux.
- ControlAPISchema (`Sources/ControlAPISchema`): the JSON Schema of the Control API,
  `controlAPISchema()`, of a rules file, `rulesFileSchema()`, and of a status, `statusSchema()`. Kept out of ControlAPI so the system
  extension links the wire types without the generator; only the CLI, the MCP server and the
  tests depend on it.
- TinyBouncerService (`Sources/TinyBouncerService`): `PolicyService`, which turns request
  envelope bytes into response envelope bytes from in-memory policy state. The host passes a
  `Caller`: a role and a `CallerIdentity` (ControlAPI) it decided from the connection; the request
  never carries either. The identity says how far each part can be trusted: verified by the host
  (`kind`, `name`, `session`, and `user` and `code` when it validated them), observed by the host,
  best effort (everything under `observed`: path, pid, the programs that started it, whether it
  has a controlling terminal). What the client says about itself is claimed, the envelope's
  optional `client {name, version}`, and the service records it in the audit log beside the
  identity and decides nothing by it. Only the fake fills `user`, `code` and `observed` today,
  with fictional values; the system extension will fill them from the connecting process. The
  service takes its clock, its source of ids and the session of its own entries as arguments, so
  tests are deterministic. Every write goes through the gate in
  `PolicyGate.swift`: `effect(of:on:)` calls a change tightening or widening (widening unless
  shown otherwise), `authorize` turns that and the caller's role into apply, propose or refuse,
  and only the `AuthorizedChange` it returns, which nothing else can make, reaches
  `PolicyState.apply`, the only code that changes the rules. `PolicyState` also keeps each
  proposal as a `ProposalRecord` with the caller that asked, whose role decides the provenance of
  the rules approving it makes, and the audit log: `apply`, `file`, `approve`, `reject`,
  `expireProposals` and `recordRefusal` append the entries for what they do in the same step,
  and nothing else changes the rules or a proposal's status. In memory for now, the newest
  10,000 entries. The system extension will wrap it. No OS networking or XPC
  imports; builds on macOS and Linux.
- TinyBouncerClient (`Sources/TinyBouncerClient`): `ControlClient`, the typed client shared by
  the CLI and MCP server, sending envelopes through a `ControlTransport`. `ControlClient.system()`
  is the client of the system extension; every call fails with `unavailable` until the extension
  transport exists. `CallerKind` says which executable calls; the role and the identity are the
  extension's decision, never the client's. `ControlClient.claimedClient` is what a client claims
  about itself in every request: the MCP server sets it from the harness's `initialize`
  `clientInfo`, cut to 100 Unicode scalars each, and the CLI sends none. It also holds `FirewallStatus.rows`, the status table that the CLI
  and the MCP server both show. It does not depend on TinyBouncerService.
- FakeExtension (`Sources/FakeExtension`): the fake system extension, a `PolicyService` in the
  same process behind `InProcessTransport`, with the fictional demo policy `PolicyState.demo`.
  The demo holds one pending, fictional proposal that expires in 2099.
  `ControlClient.fake(_:state:)` makes a client of it for a `CallerKind`, in a session of its
  own, or for a `Caller`, and `ControlClient.fake(_:role:state:)` for a `CallerKind` with another
  role, for `tinybouncer-demo --as`; `CallerKind.fakeCaller(session:)` is the caller it sees for each
  executable: role `agent` for both, as the MCP server is always an agent and the CLI is capped at
  agent, named `cli` or `mcp`, with fictional verified and observed values (team `TEAMID`,
  `/usr/local/bin/tinybouncer-demo`, started by an `Example Agent` or `Example Terminal` app).
  Only the tests and `tinybouncer-demo` use it.
- TinyBouncerCLI (`Sources/TinyBouncerCLI`): the `tinybouncer` commands, built on
  swift-argument-parser, and `run(arguments:console:client:serveMCP:)`, which parses, runs a
  command and returns the exit code. Each command maps onto one Control API call, except `mcp`,
  which serves the MCP server in-process, and `proposals approve`, which reads the proposal first
  and refuses, without approving, one holding a change this version cannot read. A write
  (`rules add`, `update`, `remove`) exits 0 when the change was made or for a dry run, 4 when it
  was filed as a proposal, 1 for an outcome it does not know. A write's `--file` is read with the
  Control API's own decoders (`RuleFile.swift`), so a file is refused, naming the place, before
  anything is sent. `audit` shows what the caller claimed in a column headed `CLAIMS TO BE`, and
  with `--verbose` each identity tier under its own heading. `run` asks for a client per caller
  kind: `.cli` for the commands, `.mcp` for `mcp`, so the server never gets the CLI's role. The
  `tinybouncer` executable (`Sources/tinybouncer`) only calls `run` with the process's console
  and `ControlClient.system()`. The `tinybouncer-demo` executable (`Sources/tinybouncer-demo`, not
  a product, never packaged) calls `run` with the `.demo` tool, which names itself in help and
  usage and says its data is fictional, and with fake clients from FakeExtension. Only the demo
  tool takes `--as <role>` before the command: `run` passes it as `ClientNeed.demoRole` and the
  demo makes `ControlClient.fake(_:role:)` with it; `tinybouncer` refuses `--as` as a usage error,
  and so does the demo with `mcp` (`DemoRoleTests.swift`).
- UntrustedText (`Sources/UntrustedText`): `TerminalText`, which escapes and length-caps
  attacker-controlled strings (hostnames, process paths, notes) before the clients show them as
  text. Swift standard library only.
- TinyBouncerMCP (`Sources/TinyBouncerMCP`): the MCP server. Each tool is a `ToolDefinition`, a
  plain value wrapping exactly one Control API call, whose arguments are that call's parameters
  read by the Control API's own strict decoders; `MCPServer.swift` is the only file that
  imports the MCP Swift SDK (pinned to 0.12.1; its 1.0 changes the API). The `tinybouncer-mcp`
  executable (`Sources/tinybouncer-mcp`) and `tinybouncer mcp` serve it over stdio with
  `ControlClient.system()`; `tinybouncer-demo mcp` serves it with the fake's `.mcp` client and
  instructions that tell the agent every value is fictional demo data. It always runs as `agent`.
  It reads the harness's `clientInfo` through the `initializeHook` of `Server.start` (the SDK keeps
  it private otherwise) and sends its name and version as the claimed `client` of every request on
  that connection; requests before `initialize` claim nothing. Standard output carries only MCP
  messages.
- TinyBouncerStore (`Sources/TinyBouncerStore`): the database layer over the operating system's
  SQLite (`CSQLite`, a system library, and `CSQLiteShim`, a C shim for `sqlite3_db_config`, which
  Swift cannot call as it is variadic). No third-party code; SQLite is never vendored, and Linux
  needs `libsqlite3-dev`. `StoreDatabase` is one hardened connection, never `Sendable`, opened
  with `open(at:schema:quickCheck:)`, which classifies the file (`StoreOpening`: `notOurs`,
  `newer`, `unreadable` or `ready`) before writing anything, backs it up with `VACUUM INTO` and
  applies a `StoreSchema`'s migrations, each in its own transaction. `StoreKind` (`policy`,
  `history`) fixes the file's `application_id` and durability. Values reach SQL only as bound
  parameters. There are no tables yet, nothing uses it, and the clients may never link it.
  Builds on macOS and Linux.
- Planned, in the same Swift package: Identity (maps a flow to a code identity), and in the store
  the tables for rules, proposals, audit log and history.
- Planned, as app bundles: the system extension that hosts the filter and serves the Control API,
  an installer app and a menu-bar app for alerts and proposal approvals.

## Build and test

- `make check`: swift-format lint, the shipping dependency check, build with warnings as errors,
  tests. CI runs the same command.
- `make shipping`: `Scripts/check-shipping-dependencies.sh` reads `swift package describe --type
  json` and fails if `tinybouncer` or `tinybouncer-mcp` depends, directly or not, on
  FakeExtension, TinyBouncerService or TinyBouncerStore.
- `make format`: apply swift-format.
- `make schema`: regenerate `Schemas/control-api.schema.json` and
  `Schemas/tinybouncer-rules.schema.json` after changing the Control API, the rule types or the
  rules file format; `make check` fails while one is out of date.
- `make hooks`: run `make check` before every push.
- `swift run --quiet tinybouncer-demo status`: run the CLI against the fake extension.
- `swift run --quiet tinybouncer-demo mcp`: run the MCP server against the fake extension; it reads
  JSON-RPC lines on standard input. Keep standard input open until the replies arrive: the server
  stops reading at end of input and may exit before it has answered.

## Where behaviour is defined

- Rule precedence and matching: `Tests/TinyBouncerCoreTests`; how a rule and its definition
  encode, that unknown keys are refused at every level of the definition and lifetime and ignored
  in the record around them, and that a `null` `via` is refused: `RuleCodingTests.swift` there
- The verdict (which rules are in force, expiry at the given time, filter off or paused, each
  mode's default, `ask` rules in a silent mode): `Sources/TinyBouncerCore/PolicySnapshot.swift`,
  guarded by `SnapshotTests.swift` and by `snapshotDecidesLikeTheReference` in
  `OrderIndependenceTests.swift`, which compares random snapshots with a decision worked out by
  hand
- Compatibility policy (requests strict, answers tolerant, rule definitions and rules files
  strict, and what changes the API version or the rules file's format version):
  [docs/compatibility.md](docs/compatibility.md), which names the tests that enforce it. A new `$defs` entry fails `CompatibilityTests.swift` until it is put in
  the closed or the open list there
- Roles and the minimum role of each call: `Sources/ControlAPI/CallerRole.swift`,
  `Sources/ControlAPI/ControlRequest.swift`, guarded by
  `Tests/ControlAPITests/CallerRoleTests.swift`
- Control API wire format, API version and error codes: `Sources/ControlAPI`, guarded by
  `Tests/ControlAPITests/RequestCodingTests.swift` and `Tests/ControlAPITests/EnvelopeTests.swift`.
  A value a newer service may extend is an `Open<Known>` (`known` or `unknown` with the raw JSON),
  where `Known: ExtensibleValue` says what may stand in for it: only a string for a string enum,
  anything for `FilterState`;
  `unrecognized` and `undecodableAnswer` are errors only a client makes
- Public type names of ControlAPI, TinyBouncerCore and TinyBouncerService: none may also exist in
  Foundation, MCP, ArgumentParser, Network or SwiftUI, guarded by `Tests/NameClashTests`, which
  does not compile when one does; a new public type goes on its list
- Request handling (size cap, version, unknown calls, role check before anything else,
  `listRules` order):
  `Sources/TinyBouncerService/PolicyService.swift`, guarded by `Tests/TinyBouncerServiceTests`
- The write gate (which changes tighten, what each role may do with them, provenance from the
  caller that asked): `Sources/TinyBouncerService/PolicyGate.swift`, guarded by `GateTests.swift`
  (every role against tightening and widening) and `GateOracleTests.swift`, which checks against
  random snapshots that no change called tightening lets a connection further up deny < ask <
  allow; it generates removals and updates of existing rules too, each update case on purpose,
  and counts, per case, that what is called tightening does tighten and what is called widening
  does widen. `onlyFourUpdatesTighten` in `GateTests.swift` lists every kind of update, alone and
  combined, with its effect. Every write call runs the same
  steps in `PolicyService.write`: text caps, `PolicyState.check` (what makes the change
  impossible: `alreadyExists`, `notFound`, `revisionConflict`, asked again by `apply`, so an
  approval re-checks it), the gate, the cap on pending proposals, then dry run, apply or file.
  `addRule` (dry runs, `alreadyExists`, the caps on notes, rationale and pending proposals, expiry
  at `expiresAt`): `AddRuleTests.swift`; `removeRule` (only removing an allow rule tightens,
  `ifRevision` required, `notFound`, `revisionConflict` also at approval):
  `RemoveRuleTests.swift`; `updateRule` (the revision goes up by one, provenance is kept, an empty
  `set` or one that changes nothing is `invalidRequest`, a new definition another rule has is
  `alreadyExists`): `UpdateRuleTests.swift`
- Proposals: `listProposals` (oldest first, id as tie-break, filtered by status) and
  `getProposal`, guarded by `ProposalReadTests.swift`. No timers: at the start of every request,
  after the role check, the service marks each pending proposal whose `expiresAt` has come as
  expired and keeps it so (`PolicyState.expireProposals`), so every call sees the same status and
  a clock set back cannot revive one. `approveProposal` and `rejectProposal` (editor and up) act
  only on a pending proposal, else `notPending`; approval runs every change through the gate
  again on the approver's authority with the requester's provenance and makes all or none, and a
  change that cannot be made leaves the proposal pending: `ProposalResolveTests.swift`
- Audit log: `AuditEntry`, `AuditActor` and `AuditQuery` in `Sources/ControlAPI/Audit.swift`,
  `CallerIdentity` and `ClaimedClient` in `Sources/ControlAPI/CallerIdentity.swift`; recording in
  `PolicyState`, `listAudit` (newest first in the order recorded, 100 by default, 1 to 1,000;
  `actor` matches the verified `identity.name`, `session` one connection) in
  `PolicyService.swift`. A change made, filed or refused by the gate, and a proposal approved
  (one entry per change), rejected or expired (identity of kind `service`, no role) is recorded,
  its `result` saying which: `applied`, `proposed`, `refused`, `rejected` or `expired`; dry runs,
  reads and requests refused before the gate are not. Each entry's `actor` holds the verified and
  observed `identity`, the `role` and, under its own key, the `claimedClient`, left out when the
  caller claimed nothing. The answers to writes name their entry as `auditID`. Guarded by
  `AuditTests.swift`, which drives every write call and outcome and counts the entries each adds,
  and `ClaimedClientTests.swift`, which checks that no claim changes any decision for any role.
  The identity types' `description` leaves out every caller-chosen string; show them as text only
  through `TerminalText`
- Client behaviour, that the system client is unavailable, and the caller the fake sees for each
  caller kind: `Sources/TinyBouncerClient` and `Sources/FakeExtension`, guarded by
  `Tests/TinyBouncerClientTests`
- Control API JSON Schema: hand-written in `Sources/ControlAPISchema/ControlAPISchema.swift`,
  committed as `Schemas/control-api.schema.json`. Each `$defs` name is spelled out in its type's
  `definitionName`, so it can differ from the Swift name (`FirewallStatus` is `Status`). The
  `ControlRequest`, `ControlResponse` and `ControlError` branches come from exhaustive switches
  over their calls, coding keys and error codes, so a new case does not compile without one;
  `Tests/ControlAPITests/SchemaTests.swift` validates every encoded variant against it and fails
  when a branch has no sample. Objects are `closedObject` (toward the service, rule definitions)
  or `openObject` (answers); `CompatibilityTests.swift` checks the schema and the decoders agree on
  every unknown key and value a newer version could add, and on `null` at every key a
  `closedObject` may leave out. A closed type's decoder reads such a key with
  `decodeUnlessAbsent`, never `decodeIfPresent`, which reads `null` as absent
- Rules file format (`.tinybouncer-rules`): `Sources/ControlAPI/RulesFile.swift`, its schema in
  `rulesFileSchema()`, committed as `Schemas/tinybouncer-rules.schema.json` and printed by
  `tinybouncer schema --rules-file`. Guarded by `Tests/ControlAPITests/RulesFileTests.swift`
  (encoding, refusals with the path named, the cap, the README example) and by
  `everyRulesFileDefinitionIsClosed` and `rulesFileSchemaAndDecoderAgreeOnEveryExtension` in
  `CompatibilityTests.swift`
- CLI commands, flags, output formats (table on a terminal, JSON otherwise), escaping of rule text
  on a terminal, and exit codes: `Sources/TinyBouncerCLI`, with the exit codes in
  `ExitStatus.swift`, guarded by `Tests/TinyBouncerCLITests`, which also replay answers from a
  newer service (`answersFromANewerServiceAreHandledAsDocumented`); that `tinybouncer mcp` gets a
  client for the `.mcp` caller kind, and the demo tool's help, are guarded there too. The same
  tests run every `tinybouncer` and `tinybouncer-demo` line in the README's `sh` blocks, by path or
  through `swift run`, from the repository root (`ReadmeTests.swift`): `tinybouncer-demo` lines
  must exit 0 against a fresh fake extension each, or the code a trailing `# exits N` gives, such
  as 4 for a proposal; `tinybouncer` lines must exit 5 as the extension is not running
- MCP tools (names, descriptions, annotations, input and output schemas), the server's name,
  version and instructions, tool results (structured data plus escaped text) and how Control API
  errors become tool errors: `Sources/TinyBouncerMCP`, guarded by `Tests/MCPContractTests`, which
  connect a real SDK client in-process. `tools/list` is pinned by
  `Tests/MCPContractTests/Golden/tools-list.json` (rewrite it with `TINYBOUNCER_WRITE_GOLDEN=1
  swift test --filter toolListMatchesTheGolden` and review the diff). A tool's input schema is
  `parametersSchema(of:descriptions:)` and its output schema `answerSchema(of:)`, both in
  `Sources/ControlAPISchema/CallSchemas.swift` and built from the Control API schema's
  definitions; `everyToolMakesExactlyItsOneCall` fails for a tool without a sample call, and
  checks each sends one request of its call with results its output schema accepts. No tool
  approves or rejects a proposal, which is a person's decision: `noToolApprovesOrRejectsAProposal`
  fails when one is named for it or makes either call. The tests
  validate with `Tests/SchemaValidation`, the validator `Tests/ControlAPITests` uses too
- Store hardening, opening and migrations: `Sources/TinyBouncerStore`, guarded by
  `Tests/TinyBouncerStoreTests`. Every connection setting and its read-back is in
  `StoreDatabase.harden` and `applyDurability` (`HardeningTests.swift`); file modes, the backup
  and refused symbolic links in `FileTests.swift`; the classification order, and that a file
  that is not ready is left byte for byte as it was, in `ClassificationTests.swift`; migrations,
  STRICT and foreign-key checks and rollback in `MigrationTests.swift`; the minimum SQLite
  (3.37, for STRICT tables) in `SQLiteLibraryTests.swift`. Its public type names are on the
  `Tests/NameClashTests` list too
- Commit conventions and sign-off: `CONTRIBUTING.md`
