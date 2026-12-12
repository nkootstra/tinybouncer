# Tiny Bouncer

Open-source macOS application firewall. People, scripts and AI agents control it through one
Control API; the `tinybouncer` CLI, the `tinybouncer-mcp` server and the app (a window and a
menu-bar item) are thin clients of it. It enforces no rules yet: `Apps/` holds only a development
app and system extension that drop one test hostname and log which code opens each flow and what
the saved rules would decide (shadow; enforcing is a build setting); the extension serves the whole
Control API over XPC from a `PolicyService` over its store (`Apps/Extension/ServiceHost.swift`),
which publishes the policy to the flow path. The real extension, the installer and the store's
history tables are planned.

## Modules (`Package.swift`)

- TinyBouncerCore: rule model, `CodeID`, matching, precedence and the verdict. New traffic criteria
  go in `RuleDefinition`, not `Rule`. Never reads a clock. No OS networking imports; builds on Linux.
- ControlAPI: wire types, caller roles, writes and proposals, audit types, the rules file format.
  Foundation and TinyBouncerCore only; reads and writes no files; builds on Linux.
- ControlAPISchema: the JSON Schemas (`controlAPISchema()`, `rulesFileSchema()`, `statusSchema()`)
  and the per-call schemas the MCP tools use. Only the CLI, the MCP server and the tests link it.
- TinyBouncerService: `PolicyService`, request bytes to response bytes over in-memory state, with
  the write gate. Clock, ids and session are arguments. No OS networking or XPC; builds on Linux.
- TinyBouncerClient: `ControlClient` shared by the CLI, the MCP server and the app.
  `ControlClient.system(_:)` reaches the extension over XPC, on one kept connection, only from the
  team-signed tools the app embeds (`SystemEndpoint`, `KeptXPCTransport`); any other build gets
  `unavailable`, so tests never connect. `ControlClient.app(reachFailed:)` is nil except in the
  team-signed app. Does not depend on TinyBouncerService.
- FakeExtension: a `PolicyService` in-process with the fictional `PolicyState.demo`. Only the tests
  and `tinybouncer-demo` use it.
- UntrustedText: `TerminalText`, which escapes and caps attacker-controlled text. Stdlib only.
- TinyBouncerCLI: the commands (swift-argument-parser) and `run(arguments:console:client:serveMCP:)`
  for `tinybouncer` and by `tinybouncer-demo` (not a product, never packaged; fake clients,
  `--as <role>`, says its data is fictional).
- TinyBouncerMCP: the MCP server; each tool is a `ToolDefinition` wrapping one Control API call.
  Served by `tinybouncer-mcp`, `tinybouncer mcp` and `tinybouncer-demo mcp`; always role `agent`.
- TinyBouncerStore: hardened connections to the OS SQLite (`CSQLite`, `CSQLiteShim`), file checks,
  migrations, and `SQLitePolicyStore`, the policy service's store; the development extension
  probes it at start (`StoreProbe`) and serves from it. Builds on Linux with `libsqlite3-dev`.
- Identity: code identity and the Core `CodeID` it gives, pure (no Security or libproc), builds on
  Linux; IdentityResolver looks it up from an audit token on macOS (empty elsewhere), and the
  development extension logs it per flow. The public types of both go on the `NameClashTests` list
  too. `identity-probe` (not a product) runs the resolver under `sandbox-exec` for its tests.

- ExtensionLogic, AppLogic: the pure decisions of the development extension and app in `Apps/`
  (Xcode project, thin shells; `make app` builds it unsigned on macOS, in CI too). Build on Linux.
  The project also builds `tinybouncer` and `tinybouncer-mcp` from their package sources into the
  app's `Contents/MacOS`, signed by the app's team (`Apps/Config/CLI.xcconfig`,
  `MCPServer.xcconfig`).

The shipping executables (`tinybouncer`, `tinybouncer-mcp`) never link FakeExtension,
TinyBouncerService or TinyBouncerStore; `make shipping` enforces it.

## Build and test

- `make check`: swift-format lint, shipping check, build (warnings are errors), tests. CI runs it,
  and `make hooks` runs it before every push. `JOBS=n` sets build jobs (default: half the cores).
- A test run over `TEST_TIME_LIMIT` seconds (600) is sampled into `.build/test-hang/` and stopped.
- `make format`: apply swift-format.
- `make shipping`: `Scripts/check-shipping-dependencies.sh`, the dependency check above.
- `make schema`: regenerate `Schemas/control-api.schema.json` and
  `Schemas/tinybouncer-rules.schema.json` after changing the Control API, rule types or rules file
  format; `make check` fails while one is stale.
- MCP golden: after changing a tool, `TINYBOUNCER_WRITE_GOLDEN=1 swift test --filter
  toolListMatchesTheGolden` rewrites `Tests/MCPContractTests/Golden/tools-list.json`; review the
  diff.
- `TINYBOUNCER_BENCHMARK=1 swift test -c release --filter blocklistAtOneMillionEntries`: prints
  the one-million-entry blocklist benchmark's times; opt-in, asserts no time.
- `TINYBOUNCER_BENCHMARK=1 swift test -c release --filter evaluateWithAThousandRules`: the time
  one `evaluate` takes against 1,000 rules, the filter's work per new flow; opt-in likewise.
- Linux needs `libsqlite3-dev` (not in the official Swift images).
- `swift run --quiet tinybouncer-demo status`: the CLI against the fake extension.
- `swift run --quiet tinybouncer-demo mcp`: the MCP server against the fake, JSON-RPC lines on
  stdin. Keep stdin open until the replies arrive; at end of input it may exit before answering.

## Where behaviour is defined

Area: source (under `Sources/`) → guarding tests (under `Tests/`).

- Matching, precedence: `TinyBouncerCore/Matching.swift`, `Decision.swift` →
  `TinyBouncerCoreTests`
- What makes an allow narrow enough for an agent to make alone: `TinyBouncerCore/NarrowAllow.swift` →
  `NarrowAllowTests.swift`
- Blocklist entries and matching: `TinyBouncerCore/Blocklist.swift` → `BlocklistTests.swift`
- Blocklist text, its formats and caps: `TinyBouncerCore/BlocklistFile.swift` →
  `BlocklistFileTests.swift`
- Rule encoding: `TinyBouncerCore/Rule.swift`, `RuleCoding.swift` →
  `TinyBouncerCoreTests/RuleCodingTests.swift`
- Built-in rules (compiled-in table, the person's switches in the store):
  `TinyBouncerService/BuiltInRules.swift`, `PolicyState.swift` →
  `TinyBouncerServiceTests/BuiltInRuleTests.swift`, `TinyBouncerStoreTests/PolicyStoreTests.swift`;
  the shipped table, `BuiltInTable.swift` → `ShippedBuiltInTests.swift`
- Verdict and its explanation, expiry, modes (`alertOnRisk` reads `ConnectionAttempt.isRisky`):
  `TinyBouncerCore/PolicySnapshot.swift` →
  `TinyBouncerCoreTests/SnapshotTests.swift`, `OrderIndependenceTests.swift`; what makes a program
  risky, set by the extension: `ExtensionLogic/ProgramRisk.swift` → `ProgramRiskTests.swift`
- Roles and each call's minimum role: `ControlAPI/CallerRole.swift`, `ControlRequest.swift` →
  `ControlAPITests/CallerRoleTests.swift`
- Connection alerts on the wire (`listAlerts`, `answerAlert`, `admin` only, never an MCP tool):
  `ControlAPI/ConnectionAlert.swift` → `RequestCodingTests`, `SchemaTests`, `WriteToolTests`
- Wire format, API version, error codes, `Open<Known>`: `ControlAPI` →
  `ControlAPITests/RequestCodingTests.swift`, `EnvelopeTests.swift`
- Compatibility policy: `docs/compatibility.md`, which names its tests →
  `ControlAPITests/CompatibilityTests.swift`, which fails until a new `$defs` is listed there
- JSON Schemas: `ControlAPISchema/ControlAPISchema.swift`, `CallSchemas.swift` →
  `ControlAPITests/SchemaTests.swift`, validator in `SchemaValidation`
- Rules file (`.tinybouncer-rules`): `ControlAPI/RulesFile.swift` →
  `ControlAPITests/RulesFileTests.swift`, `CompatibilityTests.swift`
- Exporting and importing rules files: `RulesExport`, `ImportOutcome`, `PolicyService.swift` →
  `TinyBouncerServiceTests/ExportRulesTests.swift`, `ImportRulesTests.swift`
- Request handling, size cap, version, role check before anything else:
  `TinyBouncerService/PolicyService.swift` → `TinyBouncerServiceTests/PolicyServiceTests.swift`
- Committing each request through a store, reads when it refuses: `TinyBouncerService/PolicyStore.swift`,
  `PolicyService.swift` → `TinyBouncerServiceTests/StoreCommitTests.swift`
- Degraded mode when the store cannot be read: `PolicyService.init(state:store:)` →
  `StoreCommitTests.swift`, `TinyBouncerStoreTests/PolicyStoreTests.swift`
- The policy the filter decides from, published at start and after each change:
  `TinyBouncerService/PolicyPublication.swift`, `PolicyService.swift` → `PublicationTests.swift`
- Write gate and write steps: `TinyBouncerService/PolicyGate.swift`, `PolicyService.write` →
  `TinyBouncerServiceTests/GateTests.swift`, `GateOracleTests.swift`, `BuiltInGateTests.swift`,
  `AddRuleTests.swift`, `RemoveRuleTests.swift`, `UpdateRuleTests.swift`, `SetModeTests.swift`,
  `FilterTests.swift`
- Setting for agents' narrow allows (`AgentNarrowAllow`, off by default, only a person turns it on):
  `ControlAPI/AgentNarrowAllow.swift`, `PolicyService.swift` →
  `TinyBouncerServiceTests/AgentNarrowAllowSettingTests.swift`; the gate's path for a narrow agent
  allow, with its deny check: `PolicyGate.swift` → `NarrowAgentAllowTests.swift`
- Answering connection alerts: the alerts the extension registers (`registerAlert`, `withdrawAlert`,
  `onAlertAnswered`), the rule an answer makes through the gate, then publish, then resume:
  `TinyBouncerService/PolicyService.swift` → `TinyBouncerServiceTests/AlertTests.swift`
- Rules that end with a program or a session (`programQuit`, `userLoggedOut`, the restart):
  `TinyBouncerService/PolicyService.swift` → `TinyBouncerServiceTests/LifetimeEndTests.swift`
- Explaining a verdict: `ControlAPI/Explanation.swift`, `PolicyService.explain` →
  `TinyBouncerServiceTests/ExplainVerdictTests.swift`
- Write limit per caller below `editor`: `TinyBouncerService/WriteLimit.swift` →
  `TinyBouncerServiceTests/WriteLimitTests.swift`
- Agent access switch: `ControlAPI/AgentAccess.swift`, `PolicyService.swift` →
  `TinyBouncerServiceTests/AgentAccessTests.swift`
- Proposals, expiry, approval: `TinyBouncerService/PolicyState.swift`, `PolicyService.swift` →
  `TinyBouncerServiceTests/ProposalReadTests.swift`, `ProposalResolveTests.swift`
- Audit log, caller identity, claims: `ControlAPI/Audit.swift`, `CallerIdentity.swift`,
  `TinyBouncerService/PolicyState.swift` → `TinyBouncerServiceTests/AuditTests.swift`,
  `ClaimedClientTests.swift`
- Clients, the fake's callers: `TinyBouncerClient`, `FakeExtension` → `TinyBouncerClientTests`;
  which build connects to the extension and which calls it sends: `SystemEndpoint.swift` →
  `SystemEndpointTests.swift`
- CLI commands, output formats, exit codes (`ExitStatus.swift`): `TinyBouncerCLI` →
  `TinyBouncerCLITests`
- README `sh` blocks: `TinyBouncerCLITests/ReadmeTests.swift` runs each line: `tinybouncer-demo`
  exits 0 or the code a trailing `# exits N` gives, `tinybouncer` exits 5
- MCP tools and server: `TinyBouncerMCP` → `MCPContractTests`, golden `Golden/tools-list.json`
- Audit reads; unreadable entries counted, never fatal: `PolicyStore.swift` → `PolicyStoreTests.swift`
- Store: `TinyBouncerStore` → `TinyBouncerStoreTests`; rules, proposals, audit and settings tables:
  `SQLitePolicyStore.swift` → `PolicyStoreTests.swift`; what the extension logs of it at start:
  `StoreProbe.swift` → `StoreProbeTests.swift`
- Code ID forms: `TinyBouncerCore/CodeID.swift` → `TinyBouncerCoreTests/CodeIDTests.swift`
- An alert answer as a rule, whether it needs the person present, the registrable domain:
  `TinyBouncerCore/AlertChoice.swift` → `TinyBouncerCoreTests/AlertChoiceTests.swift`
- Code identity, identity issues and their severity, interpreters, the identity cache and its
  shared, locked form, which lookup path settles (`LookupPath`): `Identity` → `IdentityTests`
- Audit token to code identity, from the kernel's copy of the signature or else the file's, its
  checks and their depth, each step's time and failure (`LookupTrace`): `IdentityResolver` →
  `IdentityResolverTests` (macOS only; `SandboxTests` under `sandbox-exec`)
- Development filter, its countdown, the app's errors (`StepErrors`), first-run steps
  (`SetupProgress`), when it activates and saves by itself, an older extension updated to the bundled
  one without a save (`InstallFlow`, `ExtensionVersion`), uninstall
  (`UninstallFlow`), where it runs from (`AppLocation`), the network check after a save
  (`NetworkCheck`), the restart message when the connection name went stale (`StaleDoor`), the window's headline, next action, header pill and development note (`HeaderPill`,
  `DevelopmentNote`, `StageReading`) and flows table with its verdict badge, filter (`host:`), hidden programs, inspector and its Explain
  (`FlowColumns`, `VerdictBadge`, `FlowFilter`, `HiddenApps`, `FlowDetail`, `FlowExplain`), its
  row actions: block, allow sheet, copy, undo (`FlowActions`, `FlowAllowDraft`, `FlowCopy`,
  `ControlSession.make`) → `FlowActionTests`:
  `ExtensionLogic`, `AppLogic` → `ExtensionLogicTests`, `AppLogicTests`; the shells in `Apps/` have
  no tests
- The app as a Control API client, its one session and connection state (`ControlSession`,
  `ConnectionState`): `AppLogic` → `AppLogicTests` (in-process fakes only, never the system)
- The app's Requests page: wording, escaping, verified versus claimed requester, rejecting
  (`ProposalCard`, `ProposalBoard`, `RuleWords`): `AppLogic` → `ProposalCardTests.swift`; the checklist and outcome sentence the approve sheet shows (`ApprovalChecks`) →
  `ApprovalChecksTests.swift`
- What waits for the owner's Touch ID or password, its reason, approving only after it
  (`PersonAction`, `PresenceReason`, `ControlSession.approve`): `PersonCheck.swift` →
  `ApproveTests.swift`; the LocalAuthentication call: `Apps/App/OwnerCheck.swift`; the mode and
  other direct changes, asked only when the dry run is not tightening (`PersonChange`,
  `ModeWords`): `PersonChange.swift` → `PersonChangeTests.swift`
- The app's agent access switch, on only after the owner confirms (`AgentAccessState`,
  `ControlSession.setAgentAccess`): `PersonCheck.swift` → `AgentAccessTests.swift`; likewise the
  switch for agents' narrow allows (`NarrowAllowState`, `ControlSession.setNarrowAllow`) →
  `NarrowAllowSwitchTests.swift`; finding the narrow allows agents made, telling the person and
  undoing one (`AgentAllowTracker`, `AgentAllowNotice`): `AgentAllows.swift` → `AgentAllowTests.swift`
- The app's Overview page: filter, mode, a degraded service and a damaged audit log in plain words
  (`StatusSummary`): `AppLogic` → `StatusSummaryTests.swift`; its read-only Rules page
  (`RuleColumns`) → `RuleColumnsTests.swift`; the built-in rules under it with an On/Off switch,
  not counted as the person's own (`RuleList`, `BuiltInRow`, `PersonChange.switchBuiltIn`):
  `BuiltInRows.swift` → `BuiltInRowTests.swift`
- The command palette's actions for the current state, their matching and order
  (`CommandPalette`, `PaletteAction`) → `CommandPaletteTests.swift`; the view is in `ContentView.swift`
- What an empty page says and offers (Requests, Activity, Rules, Overview unreachable), and the
  action each problem line ends in (`EmptyState`, `HeaderPill.hint`) → `EmptyStateTests.swift`
- The window's sidebar rows, Setup only while the setup assistant has a screen, the Requests badge,
  where a link lands (`SidebarItem`) → `SidebarItemTests.swift`; the assistant's one screen at a
  time from the progress and what the person did (`SetupAssistant`) → `SetupAssistantTests.swift`
- Waiting proposals in short, how long what they allow lasts (`TimeLimit`), the Dock badge, the
  row the window opens on (`ProposalGlance`, `WindowOpening`), reading while the app runs
  (`PollingSchedule`), the menu-bar item's state (`MenuBarStatus`), notifications of new ones
  (`ProposalArrivals`, `ProposalNotice`), the MCP entry it copies (`MCPConfig`), its counters
  (`FlowTally`): `AppLogic` → the `AppLogicTests` file named after each
- Development extension's verdict, recent flows (memory-only hostname, address and path, capped, never in
  the log line), counters, flow line and its lookup trace with
  the executable's place (`ExecutablePlace`), snapshot, who may read them
  over XPC (`PeerRequirement`): `ExtensionLogic` → `ExtensionLogicTests`
- The XPC door, each peer's endpoint and requirement, what each may ask to be served as and the
  role it gets (`PeerDoor`, `ControlPeer`, `ControlGrant`; the CLI's `operator` is provisional):
  `ExtensionLogic/ControlPeer.swift` → `ControlPeerTests.swift`; listeners in
  `Apps/Extension/FlowLogListener.swift`, `ControlListener.swift`
- Serving a connection (size cap, requests in flight) and the `service` log lines:
  `ControlConnection`, `ServiceLog` → `ControlConnectionTests.swift`; the kept client connection:
  `KeptXPCTransport` → `KeptXPCTransportTests.swift` (anonymous listeners only, never the system)
- The rules' verdict for a flow, what drops it, shadow and enforce, the snapshot holder:
  `ExtensionLogic/PolicyOutcome.swift`, `FlowFacts.swift`, `FlowPolicy.swift` → `FlowPolicyTests`
- Flows held for their identity, resumed exactly once: `PausedFlows.swift` → `PausedFlowsTests`
- Open connection alerts, joining flows, their limits and the memory of missed ones, no clock:
  `ExtensionLogic/AlertBoard.swift` → `AlertBoardTests`
- Holding flows for an answer (enforce stage, an app connected, a program identified; 30 s TCP, 8 s
  UDP, 128 held; no answer allows and logs), what the service is told of the board: `AlertPolicy`,
  `AlertHold`, `AlertRegistry` → `AlertHoldTests`; the shell is `Apps/Extension/FlowMonitor.swift`
- The app's wait for an alert change on its own flows endpoint (not the Control API) and whether an
  app is connected: `ExtensionLogic/AlertWaits.swift` → `AlertWaitsTests`; shell `AlertLink.swift`
- Alert cards, the choices their facts support, the defaults, what needs Touch ID, the panel's queue,
  lockout and keys, answering (`AlertCard`, `AlertChoices`, `AlertSelection`, `AlertQueue`,
  `AlertLockout`, `PanelKey`, `ControlSession.answer`): `AppLogic/Alert*.swift` →
  `AlertCardTests`, `AlertAnswerTests`
- The alert panel, its model and the wait for changes are shells in `Apps/App` (`AlertPanelController`,
  `AlertModel`, `AlertWakeClient`): no tests; their decisions are the `Alert*` types above
- Public type names: `NameClashTests`, which does not compile on a clash

## Rules that must hold

- One Control API. The CLI, the MCP server and the app are thin clients: each command, tool or
  app action maps onto one call (except `tinybouncer mcp`, and approving in the CLI or the app,
  which reads the proposal first), and none decides policy.
- The caller's role and identity come from the host, never from a request. What a client claims
  about itself (the envelope's `client`) is recorded and never decides anything. The MCP server
  always runs as `agent` and never gets the CLI's role.
- Every change to rules goes through the single write gate in `PolicyGate.swift`: `effect` counts
  a change as widening unless shown otherwise, and only an `AuthorizedChange` reaches
  `PolicyState.apply`. Approving a proposal goes through the gate again. The one exception to
  widening needing a person: with `AgentNarrowAllow` on, an agent's narrow allow
  (`isNarrowAllow`) is made at once and audited with reason `narrowAgentAllow`.
- While agent access is off, every MCP call gets `agentAccessOff`; only a person turns it on.
- The MCP server has no tool that approves or rejects a proposal, switches agent access or agents'
  narrow allows, or lists or answers an alert; those are a person's decisions
  (`noToolApprovesOrRejectsAProposal`, `noToolTurnsAgentAccessOn`, `noToolListsOrAnswersAnAlert`).
- Requests are strict, answers tolerant; rule definitions and rules files are strict both ways.
  Closed types read optional keys with `decodeUnlessAbsent`, never `decodeIfPresent`.
- Attacker-controlled text (hostnames, paths, notes, claimed names) is escaped with `TerminalText`
  before it is shown as text. Standard output of the MCP server carries only MCP messages.
- All MCP SDK use stays in `TinyBouncerMCP/MCPServer.swift`; the SDK stays pinned at 0.12.1 (1.0
  changes the API).
- The store has no third-party dependency and never vendors SQLite; values reach SQL only as
  bound parameters.
- Never skip one unreadable rule: refuse the whole load or file.
- A new public type in ControlAPI, TinyBouncerCore, TinyBouncerService or TinyBouncerStore goes on
  the `Tests/NameClashTests` list.
- Change `README.md`, `docs/` and this file in the same pull request as the code.
- Keep this file compact: add a pointer line, not a paragraph. How things work belongs in doc
  comments, `docs/compatibility.md`, `README.md` and the tests.

## Conventions

Commits, scopes, sign-off and pull requests: `CONTRIBUTING.md`.
