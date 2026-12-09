# Compatibility of the Control API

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
  out is the only way to say it is not set.
- An unknown call is `{"code": "unsupportedCall", "call": "…"}`, with the name cut to 64 Unicode
  scalars. The service reads the call name before anything else, so an unknown call is never
  reported as a malformed request.
- An envelope for another API version is
  `{"code": "unsupportedVersion", "requested": 2, "supported": [1]}`.
- No request carries a rule record. A rule a client sends will be a `RuleDefinition`.

Tests: `requestsWithUnknownOrMissingFieldsAreRefused` and `unknownCallsAreUnsupported` in
`RequestCodingTests.swift`; `malformedRequestEnvelopesAreRefused` and
`requestForAnotherAPIVersionIsUnsupported` in `EnvelopeTests.swift`;
`hostileRequestsGetAnErrorEnvelope` in `PolicyServiceTests.swift`; `noRequestCarriesARuleRecord`
in `CompatibilityTests.swift`.

## Answers are tolerant

A client reads an answer from a newer service as far as it can.

- Fields it does not know are ignored: in the response envelope, the response, every error, the
  status, the version, the capabilities and a rule record.
- A status's `filter`, `mode` and `extensionHealth`, and the `requiredRole` of `notPermitted`, are
  `Open` values: a value the client does not know, or a known kind of value it cannot read, is kept
  as `unknown` with the JSON as it came, and is written back unchanged.
- A newer service adds values to `mode`, `extensionHealth` and `requiredRole`; it does not change
  their type. An unknown value there must be a string. A status whose `mode` or `extensionHealth`
  is a number, object, array, boolean or null cannot be read, and the call fails with
  `undecodableAnswer`; a `notPermitted` error whose `requiredRole` is not a string is
  `unrecognized`, like any error whose details the client cannot read. `filter` may gain forms of
  any shape, so any JSON value there is kept as `unknown`. The schema says the same: an unknown
  `mode`, `extensionHealth` or `requiredRole` is `{"type": "string"}`, an unknown `filter` is `{}`.
- An error code the client does not know, or a known one whose details it cannot read, becomes
  `unrecognized` with that code.
- Call names in `getCapabilities` that the client does not know are skipped.
- A client reads the error of an envelope before it checks the envelope's version, so a newer
  service's `unsupportedVersion` refusal is reported as such. Any other answer for another version
  is `unsupportedVersion` naming that version as the one the service supports.

Every other enum, such as a rule's `origin`, is closed: an unknown value fails the call.

Tests: `schemaAndDecoderAgreeOnEveryExtension` in `CompatibilityTests.swift` adds an unknown key to
every object and an unknown value at every enum position of every sample, puts a number, object,
array, null and boolean at every place that keeps unknown values, puts `null` at every key a
strict object may leave out, and checks that the schema and the real decoder agree and that what is
read is the original or keeps the unknown part;
`unknownStatusValuesAreKeptAsReceived`, `statusValuesOfAnotherTypeAreRefused`,
`errorsFromANewerServiceAreRead` and
`capabilitiesIgnoreCallsTheClientDoesNotKnow` in `EnvelopeTests.swift`; `badAnswersSurfaceAsErrors`
and `newCallsInCapabilitiesAreSkipped` in `ControlClientTests.swift`.

## Rule definitions are strict both ways

A rule's `definition`, its criteria and its `lifetime` refuse unknown keys and values in requests
and in answers, and a `null` `via`: a rule without one leaves the key out. A client that showed a
rule without a criterion it did not know would show a broader rule than the one in force. Such a
rule fails the call that returned it with the client-side error `undecodableAnswer`, the whole call
and not just that rule; other calls keep working.

The rules file will be strict in the same way, refusing the whole file over anything it does not
understand. It is not built yet.

Tests: `rejectsUnknownKeysInARuleDefinition`, `rejectsMalformedRuleValues` and
`ignoresUnknownKeysBesideARuleDefinition` in `RuleCodingTests.swift`.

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
| An answer it cannot read at all | Exit 1, `undecodableAnswer` | Tool error `undecodableAnswer` |
| A refusal of this API version | Exit 1, `unsupportedVersion` | Tool error `unsupportedVersion` |

`undecodableAnswer` and `unrecognized` are made by a client, never sent by the service. In JSON
output they are written as `{"code": "undecodableAnswer"}` and `{"code": "<the code>"}`; a service
that sent `undecodableAnswer` would be read as `unrecognized`.

Tests: `answersFromANewerServiceAreHandledAsDocumented`, `jsonOutputPassesUnknownValuesOnAsReceived`
and `controlErrorsMapToExitCodes` in `CLITests.swift`; `valuesFromANewerServiceAreMarkedUnknown` and
`controlErrorsAreToolErrors` in `MCPContractTests.swift`.

## Keeping the schema honest

Every definition in the schema is listed as closed or open in `CompatibilityTests.swift`, and
`everyDefinitionIsClosedOrOpen` checks that each one has that shape. A new definition fails the
test until someone decides which it is.
