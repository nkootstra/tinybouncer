# Compatibility of the Control API and rules files

A client and the service may come from different releases. The rule that lets them work together:
what flows toward the service is strict, what flows from it is tolerant, and a rule's definition is
strict in both directions. The schema in
[`Schemas/control-api.schema.json`](../Schemas/control-api.schema.json) says the same thing: strict
objects have `"additionalProperties": false`, tolerant ones leave the keyword out.

## Requests are strict

The service refuses what it does not understand rather than ignoring it, so a request never does
less than its sender meant.

- An unknown field, or an unknown value in a known field, is `invalidRequest`. So is an explicit
  `null` for a field that may be left out, such as `query` or a criterion in it: leaving the field
  out is the only way to say it is not set. A `listProposals` query names only statuses this
  version knows. A `listAudit` query names only `since`, `actor`, `session`, `limit` and
  `before`, and a limit outside 1 to 1,000 is `invalidRequest`. `before` is optional, so a request
  from a client that does not page reads as it did; one naming an entry the log does not hold,
  never or no longer, is `notFound`.
- The envelope's optional `client` names only `name` and `version`, each at most 100 Unicode
  scalars. An unknown key, a `null` or a missing field is `invalidRequest`, and so is a longer
  value: this one is checked with the envelope, before the caller's role, unlike the caps on
  `notes` and `rationale`. The call name is still read first, so an unknown call with a bad
  `client` is `unsupportedCall`.
- An unknown call is `{"code": "unsupportedCall", "call": "…"}`, with the name cut to 64 Unicode
  scalars. The service reads the call name before anything else, so an unknown call is never
  reported as a malformed request.
- An envelope for another API version is
  `{"code": "unsupportedVersion", "requested": 2, "supported": [1]}`.
- No request carries a rule record. A rule a client sends is a `RuleDefinition`, inside a write
  such as `addRule`, which names only what the caller may decide: the definition, `lifetime`,
  `enabled`, `notes`, a `rationale` and `dryRun`. An id, origin, author, date, revision, profile or
  approval is an unknown field. `removeRule` names the rule's `id` and `ifRevision`, the revision
  the caller saw, which is required, besides `rationale` and `dryRun`. `updateRule` names the same
  and a `set` holding only the keys it changes: `definition`, which replaces the whole definition,
  `lifetime`, `enabled` and `notes`. A `profile` there is an unknown field, and `null` is not a way
  to leave a field as it is. `notes` may hold at most 1,000 Unicode scalars and `rationale` 500;
  more is `invalidRequest`, checked after the caller's role, and the schema states the same caps
  as `maxLength`. The service keeps at most 10,000 rules, as many as a rules file holds; adding
  one more is `invalidRequest`, also checked after the caller's role. The built-in rules (origin
  `builtIn`) are not among those 10,000. They list and read like any rule, at revision 1 plus the
  number of times they were switched, in every profile and `forever`. Only `enabled` of one can
  change, with `updateRule`; removing one, or setting its definition, lifetime or notes, is
  `invalidRequest`, and a rule whose definition a built-in rule has is `alreadyExists` naming it.
  Switching one needs `editor`: a lower role gets `notPermitted` naming `editor`, never a proposal.
  Below `editor`, a change that leaves an enabled rule of priority `high` in force is filed as a
  proposal whatever its action, so a `high` deny cannot be applied at once to outrank one.
- `explainVerdict` names only `connection`, which names only `codeID`, `path`, `hostname`,
  `address`, `port`, `protocol`, `direction` and `owner`; the last three default to `tcp`,
  `outgoing` and `me`. A `codeID` in none of the forms a rule may name (see below) is
  `invalidRequest` with the envelope. After the caller's role the service refuses as
  `invalidRequest` a connection without a hostname or an address, `tcp` or `udp` without a port,
  `icmp` with one, a `hostname` over 254 Unicode scalars and a `path` over 1,024; the schema
  states the caps. A later version may explain a recorded connection under a key beside
  `connection`.
- `setAgentAccess` names only `agentAccess`, `on` or `off`, besides `rationale` and `dryRun`;
  `setAgentNarrowAllow` names only `agentNarrowAllow`, `on` or `off`, besides the same two.
- `listAlerts` names nothing. `answerAlert` names `id`, `answer` and, optionally, `presenceChecked`;
  `answer` names exactly `verdict`, `server`, `port` and `duration`, a choice and never a rule, so
  no program, host or role can ride along: the service builds the rule from the alert's own facts.
  Both need `admin`. An answer for which `AlertChoice.needsPresence` holds, an allow for a whole
  domain, any server or any port, however long it lasts, is `invalidRequest` without
  `presenceChecked: true`; the service records that claim and cannot check it. A choice whose
  rule cannot be made (an unidentified program, a whole domain with no registrable domain, hours
  outside 1 to 720) is `invalidRequest`, and an alert that is not there is `notFound`.
- `importRules` names `file`, a rules file read as strictly as one on disk (see
  [Rules files](#rules-files)), besides `rationale` and `dryRun`; a profile, origin or anything
  else is an unknown field. The request, file included, must fit in the 64 KiB a request may
  hold, so a file the service exports may be too large to import in one request. Each entry's
  `notes` is capped at 1,000 Unicode scalars as in `addRule`, which the file format itself does
  not cap.

Tests: `requestsWithUnknownOrMissingFieldsAreRefused`, `listAuditRefusesWhatItDoesNotKnow`,
`malformedClaimsAreRefused`, `claimsAreCappedInUnicodeScalars` and
`anUnknownCallIsUnsupportedWhateverTheClaim` in `EnvelopeTests.swift`,
`aClaimOverTheCapIsAnInvalidEnvelope` in `ClaimedClientTests.swift`,
`unknownCallsAreUnsupported`, `addRuleRefusesWhatACallerMayNotSay`,
`removeRuleRefusesWhatACallerMayNotSay`, `updateRuleRefusesWhatACallerMayNotSay` and
`explainVerdictRefusesWhatACallerMayNotSay` and `importRulesRefusesWhatACallerMayNotSay` in
`RequestCodingTests.swift`; `connectionsThatCannotBeExplainedAreRefused` in
`ExplainVerdictTests.swift`; `importTextIsRefusedAtTheCap` in `ImportRulesTests.swift`;
`longTextIsRefusedAtTheCap` and `rulesAreCappedAtWhatAFileHolds`
in `AddRuleTests.swift`, `schemaCapsWhatTheServiceCaps` and `schemaBoundsTheAuditLimit` in
`SchemaTests.swift`;
`malformedRequestEnvelopesAreRefused` and `requestForAnotherAPIVersionIsUnsupported` in
`EnvelopeTests.swift`;
`hostileRequestsGetAnErrorEnvelope` in `PolicyServiceTests.swift`; `noRequestCarriesARuleRecord`
in `CompatibilityTests.swift`.

## Answers are tolerant

A client reads an answer from a newer service as far as it can.

- Fields it does not know are ignored: in the response envelope, the response, every error, the
  status, the version, the capabilities, a rule record, the outcome of a change or an import, a
  proposal, the
  resolution of one, an audit entry, its actor, the caller's identity and each part of it, a
  recorded claim, an explanation and each rule in it, and an export of the rules, though not the
  rules file it holds. The `auditID` of an outcome or a resolution is such a
  field: a client reads an answer without it, from an older service, as it reads one with it.
- A status's `filter`, `mode`, `extensionHealth`, `storeIssue`, `agentAccess`, `agentNarrowAllow` and
  `auditIssue`, the `requiredRole` of `notPermitted`, the `status` of `notPending`, the `status`, `effect`,
  `mode`, `filter`, `agentAccess` and `agentNarrowAllow` of a change's outcome, the `status` and `effect` of an
  import's outcome, a
  proposal's `status` and each of its `changes`, the `role`, `action`, `result`, `beforeMode`,
  `afterMode`, `beforeFilter`, `afterFilter`, `beforeAgentAccess`, `afterAgentAccess`,
  `beforeAgentNarrowAllow`, `afterAgentNarrowAllow` and `reason` of an audit entry, the `kind` of a caller's
  identity, and the `verdict`, `decidedBy`, `mode`, `filter` and `storeIssue` of an explanation
  and the `lostOn` and `inactiveBecause` of each rule in it are
  `Open` values: a value the client does not know, or a
  known kind of value it cannot read, is kept as `unknown` with the JSON as it came, and is
  written back unchanged.
- A newer service adds values to `mode`, `agentAccess`, `agentNarrowAllow`, `extensionHealth`, `storeIssue`,
  `auditIssue`, `requiredRole`, the `status`, `effect`, `mode`, `agentAccess` and `agentNarrowAllow` of an outcome, an
  import's outcome, a proposal or `notPending`, an audit entry's `role`, `action`, `result`,
  `beforeMode`, `afterMode`, `beforeAgentAccess`, `afterAgentAccess`,
  `beforeAgentNarrowAllow`, `afterAgentNarrowAllow` and `reason`, an identity's `kind`, and
  an explanation's `verdict`, `decidedBy`, `mode`, `storeIssue`, `lostOn` and `inactiveBecause`;
  it does not change their type. `alertOnRisk` is such an addition to `mode`: it is not a new API
  version. An older client shows it as unknown and keeps it; an older service refuses `setMode`
  naming it as `invalidRequest`, since requests are strict, and cannot read a store that saved it. An explanation whose known `decidedBy` is `rule` without a `rule`
  cannot be read. An unknown
  value there must be a string. A status whose `mode` or `extensionHealth` is a number, object,
  array, boolean or null cannot be read, and the call fails with `undecodableAnswer`; a
  `notPermitted` error whose `requiredRole`, or a `notPending` error whose `status`, is not a
  string is `unrecognized`, like any error whose details the client cannot read. An outcome whose
  known `status` lacks the field it names (`rule`, `mode`, `filter`, `agentAccess` or `agentNarrowAllow` for `applied`, `rules` for
  an applied import, `proposal` for `proposed`, `effect` for a dry run) cannot be read. A filter
  state, in a status, an outcome, an audit entry or an explanation, and a proposal's changes may
  gain forms of any
  shape, so any JSON value there is kept as `unknown`. The schema says the same: an unknown value
  at a string place is `{"type": "string"}`, an unknown `filter` or change is `{}`.
- An error code the client does not know, or a known one whose details it cannot read, becomes
  `unrecognized` with that code. The codes are `notPermitted`, `notFound`, `alreadyExists`,
  `revisionConflict`, `tooManyProposals`, `notPending`, `invalidRequest`, `unavailable`,
  `storeUnavailable`, `rateLimited`, `agentAccessOff`, `unsupportedVersion` and
  `unsupportedCall`. `unavailable`
  means the extension is not running; `storeUnavailable` means it is running but cannot save
  changes, so a write changed nothing while reads still answer. `rateLimited` means a caller below
  `editor` made 30 write calls, dry runs included, in the last 60 seconds, by its verified kind,
  name and session; the write changed nothing and may be made again at `retryAt`, `retryAfter`
  seconds later, both rounded up to whole seconds. It comes after the role check and before the
  write gate. A newer service may change the numbers; a client reads the time it is given.
  `agentAccessOff` answers every call, reads and `getStatus` included, from a caller the host
  identified as the MCP server (`kind` `mcp`) while agent access is off, right after the
  role check; other callers are unaffected. A change that needs a person is not an error: it is an answer whose
  `status` is `proposed`.
- A status without `agentAccess` comes from a service that does not have the switch; the CLI
  shows it as `not reported`, never as on (`humanOutputForOtherForms` in `CLITests.swift`). The
  same holds for `agentNarrowAllow`: a status without it is not shown as on.
- An audit entry's `reason` is left out except where the gate let an agent's change through on its
  own: `narrowAgentAllow`, an allow made at once because a person turned on agents' narrow allows
  (`aNarrowAllowIsMadeAtOnceAndAudited` in `NarrowAgentAllowTests.swift`). A client that does not
  know a `reason` keeps it as unknown.
- An alert (`ConnectionAlert`), the outcome of answering one (`AlertOutcome`) and the record of
  an answered alert in an audit entry (`AnsweredAlert`) ignore fields they do not know. An
  alert's `kind` and `status` are `Open` values; its `protocol`, `direction` and `owner`, like the
  choice kept in an `AnsweredAlert`, are closed, as a rule's are. The new calls and the audit
  `action` `answerAlert` are additions, and so is the result `expired` on a `removeRule` entry the
  service makes when an `untilQuit` or `untilLogout` rule ends: an older service answers `unsupportedCall` and an older
  client keeps the action as unknown, so the API version stays 1.
- Call names in `getCapabilities` that the client does not know are skipped.
- The answer to `listAudit` is `{"audit": […]}` and, when the service has something to say about
  that part of the log, `"auditPage": {…}` beside it: `nextBefore`, the entry id to send as
  `before` to read older entries, there only when older entries may pass the query, and
  `unreadable`, how many entries in that part cannot be read. A cursor is an entry id rather than
  a position, so it does not move as entries are added or dropped and says nothing of how many
  there are. `auditPage` names no kind of answer, so a client that does not know it still finds
  exactly one kind, `audit`, and reads the entries, the newest page; `auditPage` itself is read
  tolerantly, and a `null` there is refused as anywhere a key may be left out.
- A client reads the error of an envelope before it checks the envelope's version, so a newer
  service's `unsupportedVersion` refusal is reported as such. Any other answer for another version
  is `unsupportedVersion` naming that version as the one the service supports.

Every other enum, such as a rule's `origin`, is closed: an unknown value fails the call. Adding a
value to one is therefore breaking for older clients. Before the first release it is allowed when
marked: `origin` gained `builtIn`, the rules that ship with the product, and an older client fails
a `listRules` that holds one with `undecodableAnswer`. The API version stays 1. No request, rules
file or proposal can make a rule with that origin; only the service does.

Tests: `schemaAndDecoderAgreeOnEveryExtension` in `CompatibilityTests.swift` adds an unknown key to
every object and an unknown value at every enum position of every sample, puts a number, object,
array, null and boolean at every place that keeps unknown values, puts `null` at every key a
strict object may leave out, and checks that the schema and the real decoder agree and that what is
read is the original or keeps the unknown part;
`theAuditPageSitsBesideTheEntries`, `unknownStatusValuesAreKeptAsReceived`,
`statusValuesOfAnotherTypeAreRefused`, `anExplanationByARuleNamesIt`,
`errorsFromANewerServiceAreRead`, `errorsKeepTheirCodes` and
`capabilitiesIgnoreCallsTheClientDoesNotKnow` in `EnvelopeTests.swift`;
`alertCallsRefuseWhatACallerMayNotSay` and `anAnswerWithoutPresenceIsUnchecked` in
`RequestCodingTests.swift`; `noToolListsOrAnswersAnAlert` in `WriteToolTests.swift`;
`anAgentMakesThirtyWritesAMinute`, `theLimitIsPerVerifiedCallerAndSparesPeople` and
`theLimitComesAfterTheRoleAndBeforeTheGate` in `WriteLimitTests.swift`;
`offShutsTheMCPServerOutAndNobodyElse` and `theSwitchComesAfterTheRoleAndBeforeTheLimit` in
`AgentAccessTests.swift`; `offByDefaultAndOnlyAPersonTurnsItOn` and
`anyoneWhoMayWriteTurnsItOff` in `AgentNarrowAllowSettingTests.swift`; `badAnswersSurfaceAsErrors`
and `newCallsInCapabilitiesAreSkipped` in `ControlClientTests.swift`.

## Verified, observed and claimed: who made a change

An audit entry's `actor` says who made the change in three tiers, each under its own key so that
nobody mistakes one for another:

- **Verified** by the host that received the request: `identity.kind`, `identity.name` and
  `identity.session`, always there, and `identity.user` and `identity.code` (the code signature
  of the calling process), there when the host validated them; and `role`.
- **Observed** by the host, best effort: everything under `identity.observed`, the executable's
  path, the process id, the programs that started it (`launchedBy`, nearest first) and whether it
  has a controlling terminal. The host saw these but cannot prove them: a process id can be
  reused, a parent can exit or hide behind a double fork, a path can change after the check, and
  `terminal` does not prove a person is there. Process arguments are never recorded.
- **Claimed** by the client: `claimedClient`, the `name` and `version` from the request
  envelope's `client`, such as what an agent's harness told the MCP server in `initialize`. Any
  caller can claim anything, a role's name or `tinybouncer` included, so the service never uses a
  claim for a decision: not the role, the write gate, a cap, the write limit or an audit query by
  `actor`. It only
  records it, and leaves the key out when nothing was claimed.

The development system extension fills the verified user and code signature from the connection,
the signature being the one its endpoint's requirement checked, and observes only the process id;
the fake extension of `tinybouncer-demo` fills every tier with fictional values. Every string in an identity or a claim may
come from the caller, so clients escape it before showing it, and the types' descriptions leave
those strings out.

`tinybouncer audit` keeps the tiers apart too: the claim has its own column, headed `CLAIMS TO
BE`, and `--verbose` shows each tier under its own heading (`Verified`, `Observed (best effort)`,
`Claimed`).

Tests: `claimedInfoNeverChangesADecision` in `ClaimedClientTests.swift`;
`theClaimIsLabelledAsOne` in `AuditTests.swift`;
`everyWriteOutcomeIsRecordedOnce` in `AuditTests.swift`; `descriptionsWithholdCallerStrings` in
`EnvelopeTests.swift`; `requestsCarryWhatTheHarnessClaimed` in `MCPContractTests.swift`.

## Rule definitions are strict both ways

A rule's `definition`, its criteria and its `lifetime` refuse unknown keys and values in requests
and in answers, and a `null` `via`: a rule without one leaves the key out. A client that showed a
rule without a criterion it did not know would show a broader rule than the one in force. Such a
rule fails the call that returned it with the client-side error `undecodableAnswer`, the whole call
and not just that rule; other calls keep working.

A change in a proposal is closed the same way, at every level, its definition included, and each
kind of change refuses the keys of every other kind; the `set` of an update holds exactly the keys
the caller set. But it does not fail the call: a change with a key or value the client does not know, of any shape, is
kept as `unknown` as a whole. It is never shown as a smaller change than the one a person would
approve, and the rest of the proposal still reads.

A code ID, the `codeID` of a `process` or `via`, takes one of three forms:
`<team id>/<signing id>`, where the team id is ten uppercase ASCII letters and digits;
`apple/<signing id>`; or `cdhash/` and 40 lowercase hexadecimal digits. A signing id is 1 to 255
printable ASCII characters other than space and `/`. Any other string is refused wherever a
rule is read, in a request, an answer, a rules file and the store, and is never corrected to the
form it may have meant: a lowercase team id or uppercase hex names code no process has, and a
deny rule that matches nothing lets its traffic through. A change in a proposal that names one is
kept as `unknown`, like any change a client cannot read. `rules explain --app` takes a path
starting with `/` or a code ID in these forms; anything else is a usage error that spells out
every form. Where the CLI or the MCP server refuses a code ID in a file or a tool argument, it
names the place and spells out every form, whole, without repeating the refused text; the usage
error for `--app` repeats the value in the parser's wording, escaped, as every usage error does.
The schema states the forms as a `pattern`.

Tests: `rejectsUnknownKeysInARuleDefinition`, `rejectsMalformedRuleValues` and
`ignoresUnknownKeysBesideARuleDefinition` in `RuleCodingTests.swift`; `parserRefuses`,
`refusalNamesTheFlaw` and `refusalStatesTheForms` in `CodeIDTests.swift`;
`schemaAndDecoderAgreeOnCodeIDs` and `answersNamingCodeInNoKnownForm` in `SchemaTests.swift`;
`aRequestNamingCodeInNoKnownFormIsRefused` in `PolicyServiceTests.swift`;
`anUnreadableRowFailsTheWholeLoad` in `PolicyStoreTests.swift`;
`explainRefusesAnIncompleteConnection` and `aRefusedAppNamesTheForms` in `ExplainTests.swift`;
`importRefusesAFileItCannotRead` in `RulesFileCommandTests.swift`;
`noArgumentReachesTheTerminalRaw` in `HostileArgumentTests.swift`;
`unreadableFilesAreRefusedBeforeSending` in `RuleWriteTests.swift`; `invalidArgumentsAreRefused` in
`ToolContractTests.swift`;
`changesKeepTheirWireSpelling` in `RequestCodingTests.swift`;
`schemaAndDecoderAgreeOnEveryExtension` in `CompatibilityTests.swift` for changes.

## Rules files

A `.tinybouncer-rules` file may be read by an older release than the one that wrote it, and an
older reader cannot know what a newer key or value would have restricted. So a file is strict at
every level, like a rule definition, and is refused as a whole, never one rule at a time: skipping
a deny rule would let its traffic through.

- The reader checks `format` (`"tinybouncer-rules"`) and then `formatVersion` before anything
  else, so a file from a newer release is refused for its version rather than for the keys it
  added.
- A key this version does not know, at any level, is refused; so is a value it does not accept,
  an explicit `null`, or more than 10,000 rules. The error names the place, such as
  `rules[3].definition.remote`.
- An entry holds only `definition`, `notes`, `enabled` and `lifetime`, and the lifetime is only
  `forever` or `{"until": …}`. An id, origin, author, date, revision, profile, approval or a
  lifetime tied to an app or a login is an unknown key or value, and refused.

Every addition raises `formatVersion`: a new key at any level, a new value, and a new criterion or
value in a rule definition, which a file shares with the Control API. An older reader must refuse
what it does not understand, and the version lets it say why. A change that adds to the Control API
without changing its version therefore still changes the file's. Narrowing a value does not
raise it, as when code IDs were held to their three forms: an older reader accepts every file a
newer one writes.

`exportRules` answers with a rules file under `file`, read as strictly as one on disk: a client
that cannot read it fails the call with `undecodableAnswer` rather than show or save part of it.
The built-in rules are in neither `file` nor `leftOut`, which would list the same ids every time:
the answer's `builtInCount`, an integer a client reads as 0 when it is absent, says how many were
left out. The file's `formatVersion` does not change, since an entry cannot say `builtIn`.
The answer's other fields are tolerant. A file cannot hold a rule of one profile or one that lasts
until an app quits or the user logs out, so those are left out, never widened, and named by id in
`leftOut`. The file holds no more than 10,000 rules; a service holding more refuses the export with
`invalidRequest` rather than cut the file short.

`importRules` only adds. An entry whose definition, lifetime and enabled state a rule has already,
a built-in rule included, or an earlier entry has, is skipped and counted in `skipped`; notes do not count. An entry whose
definition a rule has with another lifetime or enabled state refuses the whole import with
`alreadyExists`, as `addRule` would, and two such entries in one file refuse it with
`invalidRequest`: the import never changes a rule and does not guess which entry is meant. A file
with nothing new is `invalidRequest`, as an update that changes nothing is, and so is one that
would take the rules past 10,000. What is new goes through the write gate as one unit: made in one
step when the caller may make all of it, otherwise filed whole as one proposal, never in part. The
rules it makes have origin `import`, approved or not, and one audit entry records the import with
`action` `importRules` and how many rules were `added` and `skipped`; approving its proposal is
recorded as any approval is, one entry per rule.

Tests: `rulesFilesAreRefusedWhole`, `aFileMayHoldTheMaximumNumberOfRules` and
`entriesWithoutOptionalKeysTakeTheirDefaults` in `RulesFileTests.swift`;
`everyRulesFileDefinitionIsClosed` and `rulesFileSchemaAndDecoderAgreeOnEveryExtension` in
`CompatibilityTests.swift`, which adds an unknown key to every object and an unknown value at every
listed one, `format` and `formatVersion` included, and checks that the schema in
[`Schemas/tinybouncer-rules.schema.json`](../Schemas/tinybouncer-rules.schema.json) and the reader
both refuse each; `schemaAndDecoderAgreeOnEveryExtension` does the same for the file in an export;
`exportHoldsEveryRuleAFileCanHold` and `moreRulesThanAFileHoldsAreNotExported` in
`ExportRulesTests.swift`; `entriesThereAlreadyAreSkipped`, `clashingEntriesRefuseTheWholeImport`,
`anImportThatMayWidenIsProposedWhole` and `exportImportExportRoundTrips` in
`ImportRulesTests.swift`.

## What changes the API version

`apiVersion` changes only when a client of the current version could no longer be served correctly.
New calls, new fields in answers, new values in `Open` fields and new error codes do not change it.
Until the first release it stays 1, and a change that breaks existing clients is marked with `!` and
a `BREAKING CHANGE:` footer in its commit (see [CONTRIBUTING.md](../CONTRIBUTING.md)).

A client finds the calls a service supports with `getCapabilities` instead of comparing versions.

## What clients do with what they do not know

| Answer from a newer service | CLI | MCP server |
| --- | --- | --- |
| Unknown `filter`, `mode` or `extensionHealth` | Exit 0; the table shows `unknown: <JSON>`, escaped; `--json` passes the value on as received | Structured content as received; text marked `unknown`, escaped |
| A `mode` or `extensionHealth` that is not a string | Exit 1, `undecodableAnswer` | Tool error `undecodableAnswer` |
| Unknown fields | Ignored | Ignored |
| Unknown error code | Exit 1, naming the code, escaped | Tool error `unrecognized`, naming the code, escaped |
| A rule with an unknown criterion or value | That call fails: exit 1, `undecodableAnswer` | No tool returns rules yet |
| Unknown `status` of a change's outcome | Exit 1, naming the status, escaped, and saying it cannot tell whether anything changed; `--json` prints the answer as received on standard output | No tool makes changes yet |
| Unknown `effect` of a dry run | Exit 0; the text shows `unknown: <JSON>`, escaped | No tool makes changes yet |
| Unknown `status` of a proposal | Exit 0; the table shows `unknown: <JSON>`, escaped | No tool reads proposals yet |
| A change in a proposal it cannot read | Exit 0; shown as `unknown change` with its JSON, escaped, listed first; `proposals approve` refuses the proposal, exit 1, without approving it | No tool reads proposals yet |
| Unknown `role`, `action` or `result` of an audit entry, or `kind` of its caller | Exit 0; shown as `unknown: <JSON>`, escaped | No tool reads the audit log yet |
| Unknown `verdict`, `decidedBy`, `mode`, `filter`, `lostOn` or `inactiveBecause` of an explanation | Exit 0; shown as `unknown: <JSON>`, escaped | Structured content as received; text marked `unknown`, escaped |
| An answer it cannot read at all | Exit 1, `undecodableAnswer` | Tool error `undecodableAnswer` |
| A refusal of this API version | Exit 1, `unsupportedVersion` | Tool error `unsupportedVersion` |

`undecodableAnswer` and `unrecognized` are made by a client, never sent by the service. In JSON
output they are written as `{"code": "undecodableAnswer"}` and `{"code": "<the code>"}`; a service
that sent `undecodableAnswer` would be read as `unrecognized`.

Tests: `answersFromANewerServiceAreHandledAsDocumented`, `jsonOutputPassesUnknownValuesOnAsReceived`
and `controlErrorsMapToExitCodes` in `CLITests.swift`, `writeOutcomesOnATerminal` and
`writeOutcomesAsJSON` in `RuleWriteTests.swift`, `everyKindOfChangeIsShownInFull`,
`approveRefusesWhatItCannotShow` and `hostileProposalTextIsEscaped` in `ProposalTests.swift`,
`hostileAuditTextIsEscaped` in `AuditTests.swift`, `explanationsFromANewerServiceAreShownEscaped`
in `ExplainTests.swift`; `explainVerdictMarksUnknownValuesAndEscapesThem` in
`ExplainToolTests.swift`, `valuesFromANewerServiceAreMarkedUnknown` and
`controlErrorsAreToolErrors` in `MCPContractTests.swift`.

## Keeping the schema honest

Every definition in the schema is listed as closed or open in `CompatibilityTests.swift`, and
`everyDefinitionIsClosedOrOpen` checks that each one has that shape. A new definition fails the
test until someone decides which it is. Every definition in the rules file's schema must be closed.
