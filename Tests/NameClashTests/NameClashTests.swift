import AppLogic
import ArgumentParser
import ControlAPI
import ExtensionLogic
import Foundation
import Identity
import IdentityResolver
import MCP
import TinyBouncerCore
import TinyBouncerService
import TinyBouncerStore

#if canImport(Network)
  import Network
#endif
#if canImport(SwiftUI)
  import SwiftUI
#endif
#if canImport(NetworkExtension)
  import NetworkExtension
#endif
#if canImport(SystemExtensions)
  import SystemExtensions
#endif

// Every public type of ControlAPI, TinyBouncerCore and TinyBouncerService, named without its
// module next to the modules the clients and the system extension import alongside them. If any of those modules
// declares the same name, the lookup is ambiguous and this target does not compile. Type
// positions, not `.self` expressions: an expression can fall back on one candidate and hide the
// clash.
private typealias UnqualifiedNames = (
  // ControlAPI
  RequestEnvelope, ControlRequest, ControlCall, RuleQuery, CallerRole,
  ResponseEnvelope, ControlResponse, ControlError, FirewallStatus, ExtensionHealth, StoreIssue,
  AgentAccess, AgentNarrowAllow, AuditReason,
  ServiceVersion, ServiceCapabilities, Open<OperationMode>, any ExtensibleValue, JSONValue,
  RulesFile, RulesFileError, RulesExport, ImportOutcome, NewRule, PolicyChange, Proposal,
  ProposalStatus,
  ChangeEffect,
  ChangeStatus, ChangeOutcome, ProposalQuery, ProposalResolution, RuleUpdate,
  AuditEntry, AuditAction, AuditResult, AuditQuery, AuditActor, AuditPage, AuditIssue,
  CallerIdentity, ClaimedClient, DescribedConnection, VerdictSource, ExplainedRule,
  VerdictExplanation, ConnectionAlert, AlertKind, AlertStatus, AlertOutcome, AnsweredAlert,
  // TinyBouncerCore
  Rule, RuleDefinition, RuleAction, RulePriority, RuleLifetime, RuleOrigin, ProcessMatch,
  OwnerMatch,
  RemoteMatch, DNSName, PortMatch, PortRange, ProtocolMatch, DirectionMatch, InternetAddress,
  IPRange, AlertVerdict, AlertServer, AlertPort, AlertDuration, AlertChoice, AlertRule,
  AlertChoiceError, RegistrableDomain,
  ConnectionAttempt, ProcessIdentity, ProcessOwner, NetworkProtocol, Direction, Decision,
  PrecedenceStep, FilterState, OperationMode, PolicySnapshot, Evaluation, CodeID, CDHash,
  // TinyBouncerService
  PolicyService, PolicyState, Caller, ProposalRecord, any PolicyStore, StoredPolicy, PolicyCommit,
  PolicyStoreIssue, InMemoryPolicyStore, StoredAuditPage, PolicyPublication, BuiltInRule,
  BuiltInSwitch, BuiltInSwitches, BuiltInRules, BuiltInID
)

// Every public type of TinyBouncerStore, which the system extension imports alongside the rest.
private typealias UnqualifiedStoreNames = (
  SQLiteLibrary, SQLiteSwitch, StoreDatabase, StoreStatement, StoreValue, StoreError, StoreKind,
  StoreMigration, StoreSchema, StoreOpening, SQLitePolicyStore, StoreProbe
)

// Every public type of Identity, which the system extension imports alongside the rest.
private typealias UnqualifiedIdentityNames = (
  SigningAnchor, CodeIdentity, AuditTokenFields, Resolution, IdentityIssue,
  ScriptInterpreter, IdentityCache, ProcessImage, SignatureFacts, SharedIdentityCache,
  LookupPath, LookupStep, LookupTrace, ExecutablePathError
)

// Every public type of IdentityResolver, which is empty except on macOS.
#if os(macOS)
  private typealias UnqualifiedResolverNames = (
    AuditToken, CodeResolver
  )
#endif

// Every public type of ExtensionLogic, which the system extension imports alongside
// NetworkExtension.
private typealias UnqualifiedExtensionNames = (
  DevelopmentFilter, FlowRecord, FlowVerdict, FlowDirection, FlowIdentity, FlowCounters,
  RecentFlows, DropOldestQueue<Int>, FlowSnapshot, FlowSnapshotError, FlowLine, PeerRequirement,
  ExecutablePlace, ControlPeer, PeerDoor, ControlAccess, ControlGrant, ControlConnection,
  ServedCall, ServiceLog, Eventually<Int>,
  EnforcementStage, FlowPolicy, PolicySnapshotHolder, PolicyReason, PolicyOutcome,
  FlowFacts, FlowPause, PausedFlows<Int, Int>, UnansweredCause,
  AlertLimits, AlertProgram, AlertPlace, AlertKey, BoardAlert<Int>, AlertArrival, AlertBoard<Int>,
  AlertPolicy, AskDecision, AlertHold<Int>, AlertRegistry,
  AlertWaits
)

// Every public type of AppLogic, which the app imports alongside SwiftUI, SystemExtensions and
// NetworkExtension.
private typealias UnqualifiedAppNames = (
  KeepFilterCountdown<ContinuousClock.Instant>, StatusText, StepErrors, FilterSaveFailure,
  SetupProgress, InstallFlow, UninstallFlow, ExtensionRequestFailure, AppLocation, NetworkCheck,
  FlowColumns, VerdictBadge, FlowFilter, HiddenApps, FlowDetail, ConnectionState, ControlSession,
  DetailField, RuleWords, ChangeCard, ProposalCard,
  ProposalWords, ProposalBoard, DecisionOutcome, ControlErrorText, PersonAction, PresenceReason,
  AgentAccessState, NarrowAllowState, AgentAllow, AgentAllowTracker, AgentAllowArrivals,
  AgentAllowNotice,
  StatusSummary, StatusProblem, RuleColumns, RuleList,
  AlertCard, AlertChoices, AlertSelection, AlertWords, AlertQueue, AlertArrivals, AlertNotice,
  AlertLockout, PanelKey, AlertWatchSchedule,
  BuiltInGroup, BuiltInRow,
  BuiltInCatalog,
  BuiltInWords
)
