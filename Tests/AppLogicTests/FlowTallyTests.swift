import AppLogic
import ExtensionLogic
import Testing

private func counters(seen: Int, dropped: Int) -> FlowCounters {
  var counters = FlowCounters()
  counters.flowsSeen = seen
  counters.flowsDropped = dropped
  return counters
}

/// Allowed is what was seen and not dropped; what was not read is left out, never zero.
@Test(
  arguments: [
    (counters(seen: 120, dropped: 7), 3, ["Allowed 113", "Dropped 7", "Rules 3"]),
    (counters(seen: 0, dropped: 0), 0, ["Allowed 0", "Dropped 0", "Rules 0"]),
    (nil, 5, ["Rules 5"]),
    (counters(seen: 4, dropped: 1), nil, ["Allowed 3", "Dropped 1"]),
    (nil, nil, []),
  ] as [(FlowCounters?, Int?, [String])])
func onlyWhatWasReadIsCounted(read: FlowCounters?, rules: Int?, shown: [String]) {
  let tally = FlowTally(counters: read, rules: rules)
  #expect(tally.items.map { "\($0.label) \($0.value)" } == shown)
}
