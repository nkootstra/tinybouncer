import ExtensionLogic
import Testing

/// Whichever of the lookup, the timeout and the stop comes first gets the flow; the others get
/// nothing, so no flow is resumed twice.
@Test func aHeldFlowIsTakenExactlyOnce() {
  var flows = PausedFlows<Int, String>()
  let held = flows.hold("first", as: 1)
  let heldAgain = flows.hold("again", as: 1)
  let first = flows.take(1)
  let second = flows.take(1)
  #expect(held && !heldAgain)
  #expect(first == "first" && second == nil)
  #expect(flows.count == 0)
}

/// Beyond its capacity a flow is not held, and the caller decides it at once.
@Test func flowsBeyondTheCapacityAreNotHeld() {
  var flows = PausedFlows<Int, Int>(capacity: 2)
  let held = [flows.hold(1, as: 1), flows.hold(2, as: 2), flows.hold(3, as: 3)]
  _ = flows.take(1)
  let heldOnceThereIsRoom = flows.hold(3, as: 3)
  #expect(held == [true, true, false])
  #expect(heldOnceThereIsRoom)
  #expect(PausedFlows<Int, Int>().capacity == FlowPause.capacity)
  var none = PausedFlows<Int, Int>(capacity: -1)
  let heldByNone = none.hold(1, as: 1)
  #expect(!heldByNone)
}

/// Stopping hands back every held flow once and holds none afterwards.
@Test func stoppingTakesEveryFlowAndHoldsNoMore() {
  var flows = PausedFlows<Int, Int>()
  for key in 1...3 { _ = flows.hold(key * 10, as: key) }
  let first = flows.stop()
  let second = flows.stop()
  let taken = flows.take(1)
  let heldAfterStop = flows.hold(40, as: 4)
  #expect(first.sorted() == [10, 20, 30])
  #expect(second.isEmpty && taken == nil && !heldAfterStop)
  #expect(flows.isStopped)
}

/// The wait stays far below the ten seconds after which the system drops a held UDP flow.
@Test func theWaitIsShort() {
  #expect(FlowPause.timeout <= .milliseconds(250))
  #expect(FlowPause.timeout < .seconds(10))
}
