import Foundation
import Testing
import TinyBouncerCore

/// A thousand rules of every remote kind, a third of them naming a process, and connections that
/// match one rule, several or none.
private struct GeneratedPolicy {
  let snapshot: PolicySnapshot
  let connections: [ConnectionAttempt]

  init(rules count: Int, connections connectionCount: Int, seed: UInt64) {
    var random = SeededGenerator(state: seed)
    var rules: [Rule] = []
    for index in 0..<count {
      let remote: RemoteMatch =
        switch index % 4 {
        case 0: .host(DNSName("host\(index).example.com"))
        case 1: .domain(DNSName("domain\(index).example"))
        case 2: ipRange("10.\(index / 256 % 256).\(index % 256).0/24")
        default: .any
        }
      let process: ProcessMatch =
        index % 3 == 0 ? .codeID(CodeID("ABCDE12345/com.example.app\(index)")!) : .any
      let ports: PortMatch = index % 4 == 3 ? .only([PortRange(UInt16(1024 + index))]) : .any
      rules.append(
        rule(
          id: random.uuid(), process: process, remote: remote, ports: ports,
          action: index % 2 == 0 ? .deny : .allow))
    }
    snapshot = PolicySnapshot(
      rules: rules, activeProfile: nil, mode: .alert, filter: .running, generation: 1)
    connections = (0..<connectionCount).map { index in
      let target = Int(random.next() % UInt64(count * 2))
      return connection(
        host: index % 2 == 0 ? "host\(target).example.com" : "www.domain\(target).example",
        ip: "10.\(target / 256 % 256).\(target % 256).9",
        port: UInt16(1024 + target % 2048),
        codeID: CodeID("ABCDE12345/com.example.app\(target)")!)
    }
  }
}

/// Evaluates connections against a thousand rules and prints the time each takes: the work the
/// filter does for every new flow. Opt in with `TINYBOUNCER_BENCHMARK=1`, in release for numbers
/// that mean anything: `TINYBOUNCER_BENCHMARK=1 swift test -c release --filter
/// evaluateWithAThousandRules`. It asserts no time, so it cannot be flaky.
@Test(
  .enabled(if: ProcessInfo.processInfo.environment["TINYBOUNCER_BENCHMARK"] == "1"),
  .timeLimit(.minutes(5)))
func evaluateWithAThousandRules() {
  let evaluations = 100_000
  let policy = GeneratedPolicy(rules: 1000, connections: evaluations, seed: 3)
  let now = Date(timeIntervalSince1970: 1_790_000_000)
  var decidedByRule = 0
  let elapsed = ContinuousClock().measure {
    for connection in policy.connections {
      if case .rule = policy.snapshot.evaluate(connection, at: now).reason { decidedByRule += 1 }
    }
  }
  #expect(decidedByRule > 0)
  let (seconds, attoseconds) = elapsed.components
  let nanoseconds = Double(seconds) * 1e9 + Double(attoseconds) / 1e9
  print(
    """
    \(evaluations) evaluations against 1000 rules in \(elapsed): \
    \(Int(nanoseconds / Double(evaluations))) ns each, \(decidedByRule) decided by a rule
    """)
}
