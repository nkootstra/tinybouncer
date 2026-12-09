import ControlAPI
import Foundation
import Testing

/// Which roles may make each call. Written out cell by cell so that a change to a call's minimum
/// role, or to the role order, shows up here as a deliberate edit.
private let permitted: [ControlCall: Set<CallerRole>] = [
  .getStatus: [.reader, .agent, .operator, .editor, .admin],
  .getVersion: [.reader, .agent, .operator, .editor, .admin],
  .getCapabilities: [.reader, .agent, .operator, .editor, .admin],
  .listRules: [.reader, .agent, .operator, .editor, .admin],
  .getRule: [.reader, .agent, .operator, .editor, .admin],
]

/// One request for each call. The switch has no default, so a new call does not compile until it
/// has a sample here and a row in `permitted`. The schema test encodes these too.
func sampleRequest(for call: ControlCall) -> ControlRequest {
  switch call {
  case .getStatus: .getStatus
  case .getVersion: .getVersion
  case .getCapabilities: .getCapabilities
  case .listRules: .listRules(RuleQuery())
  case .getRule: .getRule(id: UUID())
  }
}

@Test func everyCallHasADecidedMinimumRole() {
  #expect(Set(permitted.keys) == Set(ControlCall.allCases))
}

@Test(arguments: ControlCall.allCases, CallerRole.allCases)
func requestIsPermittedExactlyForItsRoles(call: ControlCall, role: CallerRole) {
  let request = sampleRequest(for: call)
  #expect(request.call == call)
  #expect(request.isPermitted(role: role) == permitted[call, default: []].contains(role))
}

@Test func rolesAreOrderedFromLeastToMostPowerful() {
  let order: [CallerRole] = [.reader, .agent, .operator, .editor, .admin]
  #expect(CallerRole.allCases.sorted() == order)
  for (lower, higher) in zip(order, order.dropFirst()) {
    #expect(lower < higher)
    #expect(!(higher < lower))
  }
}
