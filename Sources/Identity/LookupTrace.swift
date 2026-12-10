/// One step of looking up a process's code identity, in the order `CodeResolver` in
/// IdentityResolver takes them. The raw value is the step's name in the extension's log.
public enum LookupStep: String, Hashable, Sendable, CaseIterable {
  /// `SecCodeCopyGuestWithAttributes` with the audit token. Asked for a guest of the kernel, it
  /// also finds the executable by path and opens it on disk, so a sandbox that refuses to read the
  /// file fails here.
  case guest
  /// `SecCodeCheckValidity` with no requirement: the signature, its certificate chain and the
  /// kernel's status.
  case validity
  /// `SecCodeCopySigningInformation`.
  case info
  /// The code-signing requirements that decide the anchor, all of them together.
  case anchor
  /// `SecCodeCopyStaticCode` and `SecStaticCodeCheckValidity`, for `.validatedOnDisk` only.
  case onDisk
}

/// Why a process's executable path could not be read: the `errno`, such as `ESRCH` once the
/// process is gone or `EPERM` when a sandbox refuses.
public struct ExecutablePathError: Error, Hashable, Sendable {
  public var code: Int32

  public init(code: Int32) {
    self.code = code
  }
}

/// Where the time of one lookup went and where it stopped: for the log, never for a decision.
///
/// A value with no clock: the resolver measures and records each step. A step taken several times
/// in a row, such as the requirement checks under `anchor`, is one entry with the time summed.
public struct LookupTrace: Hashable, Sendable {
  /// The time one step took, in microseconds.
  public struct Timing: Hashable, Sendable {
    public var step: LookupStep
    public var microseconds: Int64

    public init(step: LookupStep, microseconds: Int64) {
      self.step = step
      self.microseconds = microseconds
    }
  }

  /// The step whose failure ended a lookup. `status` is what the system returned there, such as
  /// an `OSStatus`, or nil when the step's call succeeded and its answer was refused, such as
  /// signing information without the keys signed code always has.
  public struct Stop: Hashable, Sendable {
    public var step: LookupStep
    public var status: Int32?

    public init(step: LookupStep, status: Int32?) {
      self.step = step
      self.status = status
    }
  }

  /// The steps taken, in order, the one that stopped the lookup included.
  public private(set) var timings: [Timing] = []
  /// The step that failed and ended the lookup, or nil when every step taken succeeded. Set with
  /// an identity only when the last step, `onDisk`, could not read the file and the answer fell
  /// back to `kernelOnly`.
  public var stop: Stop?

  public init(timings: [Timing] = [], stop: Stop? = nil) {
    self.timings = []
    for timing in timings { record(timing.step, microseconds: timing.microseconds) }
    self.stop = stop
  }

  /// Adds the time `step` took, to the last entry when that is the same step.
  public mutating func record(_ step: LookupStep, microseconds: Int64) {
    let microseconds = max(microseconds, 0)
    if let last = timings.indices.last, timings[last].step == step {
      timings[last].microseconds += microseconds
    } else {
      timings.append(Timing(step: step, microseconds: microseconds))
    }
  }
}
