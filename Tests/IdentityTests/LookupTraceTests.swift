import Identity
import Testing

@Test func traceSumsAStepTakenSeveralTimesInARow() {
  var trace = LookupTrace(path: .disk)
  trace.record(.guest, microseconds: 10)
  trace.record(.anchor, microseconds: 3)
  trace.record(.anchor, microseconds: 4)
  trace.record(.onDisk, microseconds: -5)
  #expect(
    trace.timings == [
      .init(step: .guest, microseconds: 10), .init(step: .anchor, microseconds: 7),
      .init(step: .onDisk, microseconds: 0),
    ])
  #expect(trace.stop == nil)
  #expect(
    LookupTrace(
      path: .dynamic,
      timings: [.init(step: .info, microseconds: 1), .init(step: .info, microseconds: 2)]
    )
    .timings == [.init(step: .info, microseconds: 3)])
}

@Test func stepAndPathNamesAreStable() {
  #expect(LookupStep.allCases.map(\.rawValue) == ["guest", "validity", "info", "anchor", "onDisk"])
  #expect(LookupPath.allCases.map(\.rawValue) == ["dynamic", "disk"])
}

@Test func onlyALookupThatStopsAtTheKernelTriesTheKernelsCopyFirst() {
  #expect(LookupPath.order(verifying: .kernelOnly) == [.dynamic, .disk])
  #expect(LookupPath.order(verifying: .kernelSignature) == [.dynamic, .disk])
  #expect(LookupPath.order(verifying: .validatedOnDisk) == [.disk])
}

private let signed = CodeIdentity(
  anchor: .developerID, signingID: "com.example.app", teamID: "ABCDE12345", cdhash: nil)

struct SettleCase: Sendable, CustomTestStringConvertible {
  var label: String
  var resolution: Resolution
  var dynamicSettles: Bool
  var testDescription: String { label }

  init(_ label: String, _ resolution: Resolution, dynamicSettles: Bool) {
    self.label = label
    self.resolution = resolution
    self.dynamicSettles = dynamicSettles
  }
}

let settleCases: [SettleCase] = [
  SettleCase("identity", .resolved(signed, .kernelSignature), dynamicSettles: true),
  SettleCase("invalid signature", .failed(.signatureInvalid), dynamicSettles: true),
  SettleCase("no signature", .failed(.unsigned), dynamicSettles: true),
  // errSecCSNoSuchCode: a process that is gone and a helper the sandbox refused look the same.
  SettleCase("gone", .gone, dynamicSettles: false),
  SettleCase("process gone", .failed(.processGone), dynamicSettles: false),
  SettleCase("EPERM", .failed(.lookupFailed(status: 100_001)), dynamicSettles: false),
  SettleCase("unknown status", .failed(.lookupFailed(status: -1)), dynamicSettles: false),
  SettleCase("unreadable", .failed(.executableUnreadable), dynamicSettles: false),
  SettleCase("kernel and its copy disagree", .failed(.changedOnDisk), dynamicSettles: false),
  SettleCase("no token", .failed(.tokenMissing), dynamicSettles: false),
]

@Test(arguments: settleCases)
func dynamicPathSettlesOnlyWhatDescribesTheRunningCode(_ example: SettleCase) {
  #expect(LookupPath.dynamic.settles(example.resolution) == example.dynamicSettles)
}

@Test(arguments: settleCases)
func diskPathAlwaysSettles(_ example: SettleCase) {
  #expect(LookupPath.disk.settles(example.resolution))
}
