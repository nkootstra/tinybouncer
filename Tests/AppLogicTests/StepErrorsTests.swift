import AppLogic
import Testing

typealias Step = StepErrors.Step

/// For each success, the errors left from one failure of every step.
@Test(arguments: [
  (Step.activateExtension, [Step.enableFilter, .removeFilter, .readFilter]),
  (.deactivateExtension, [.enableFilter, .removeFilter, .readFilter]),
  (
    .lookUpExtension,
    [.activateExtension, .deactivateExtension, .enableFilter, .removeFilter, .readFilter]
  ),
  (.enableFilter, [.activateExtension, .deactivateExtension, .lookUpExtension, .readFilter]),
  (.removeFilter, [.activateExtension, .deactivateExtension, .lookUpExtension, .readFilter]),
  (
    .readFilter,
    [.activateExtension, .deactivateExtension, .lookUpExtension, .enableFilter, .removeFilter]
  ),
])
func aSuccessClearsOnlyTheErrorsItSupersedes(success: Step, left: [Step]) {
  var errors = StepErrors()
  for step in Step.allCases { errors.failed(step, "\(step)") }
  errors.succeeded(success)
  #expect(errors.entries.map(\.step) == left)
}

/// The first install: one save is refused, a later one succeeds; the refusal does not stay.
@Test func aLaterSaveClearsTheFailedOne() {
  var errors = StepErrors()
  errors.failed(.enableFilter, "Could not enable the filter: permission denied")
  errors.succeeded(.enableFilter)
  #expect(errors.messages.isEmpty)
}

@Test func aNewFailureOfAStepReplacesItsOldOneAndGoesLast() {
  var errors = StepErrors()
  errors.failed(.removeFilter, "first")
  errors.failed(.readFilter, "read")
  errors.failed(.removeFilter, "second")
  #expect(errors.messages == ["read", "second"])
}

@Test(arguments: Step.allCases)
func aSuccessClearsItsOwnStep(step: Step) {
  #expect(StepErrors.superseded(by: step).contains(step))
}

@Test(arguments: [
  ("NEFilterErrorDomain", 5, FilterSaveFailure.permissionDenied),
  ("NEFilterErrorDomain", 1, .other(description: "invalid")),
  ("NEVPNErrorDomain", 5, .other(description: "invalid")),
  ("NSCocoaErrorDomain", 5, .other(description: "invalid")),
])
func onlyTheFilterDomainsCodeFiveIsARefusedPermission(
  domain: String, code: Int, failure: FilterSaveFailure
) {
  #expect(FilterSaveFailure(domain: domain, code: code, description: "invalid") == failure)
}

@Test func aRefusedPermissionSaysWhatToDoNotThatItFailed() {
  let sentence = FilterSaveFailure.permissionDenied.sentence
  #expect(sentence.contains("was told not to allow"))
  #expect(sentence.contains("Click Try again"))
  #expect(!sentence.contains("Could not"))
  #expect(FilterSaveFailure.other(description: "x").sentence == "Could not enable the filter: x")
}
