/// Where a lookup reads the code signature of a process from. The raw value is the path's name in
/// the extension's log.
public enum LookupPath: String, Hashable, Sendable, CaseIterable {
  /// The copy of the signature the kernel loaded with the code, read back from the kernel with the
  /// audit token. It needs no read of the executable's file, but needs the system's code-signing
  /// helper service for a bundle's Info.plist, which a sandbox may refuse to reach.
  case dynamic
  /// The signature in the executable's file, which a sandbox may refuse to read.
  case disk

  /// The paths a lookup checked as far as `verification` tries, in order. Hashing the file needs
  /// the file, so `validatedOnDisk` reads only from it; a lookup that stops at the kernel's check
  /// tries the kernel's copy first.
  public static func order(verifying verification: Resolution.Verification) -> [LookupPath] {
    switch verification {
    case .validatedOnDisk: [.disk]
    case .kernelOnly, .kernelSignature: [.dynamic, .disk]
    }
  }

  /// Whether `resolution`, what a lookup along this path gave, is the lookup's answer, or the next
  /// path is tried.
  ///
  /// The file is the last path, so its answer stands. The kernel's copy settles an identity and a
  /// signature that is invalid or missing: those describe the running code whichever path read
  /// them, and trying the file could only overturn a refusal. Anything else means the path could
  /// not answer, not that the code is wrong, and the file is tried: a refused or failed service,
  /// an unknown status, and `gone` too, which the dynamic path cannot tell from a refused helper
  /// (both are `errSecCSNoSuchCode`), so only the file's lookup, which asks the kernel with the
  /// token before it opens anything, may say the process is gone.
  public func settles(_ resolution: Resolution) -> Bool {
    switch (self, resolution) {
    case (.disk, _): true
    case (.dynamic, .resolved), (.dynamic, .failed(.signatureInvalid)),
      (.dynamic, .failed(.unsigned)):
      true
    case (.dynamic, _): false
    }
  }
}

/// One step of looking up a process's code identity, in the order `CodeResolver` in
/// IdentityResolver takes them. The raw value is the step's name in the extension's log.
public enum LookupStep: String, Hashable, Sendable, CaseIterable {
  /// `SecCodeCopyGuestWithAttributes` with the audit token. On the `disk` path it also finds the
  /// executable by path and opens it, so a sandbox that refuses to read the file fails here. On
  /// the `dynamic` path it reads the signature from the kernel, and the step fails, with no status,
  /// when the system used the file instead.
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

/// Where the time of one lookup along one `LookupPath` went and where it stopped: for the log,
/// never for a decision. A lookup that falls back from one path to the next gives one trace for
/// each.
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

  /// Where this lookup read the signature from.
  public var path: LookupPath
  /// The steps taken, in order, the one that stopped the lookup included.
  public private(set) var timings: [Timing] = []
  /// The step that failed and ended the lookup along this path, or nil when every step taken
  /// succeeded. Set with an identity only when the last step, `onDisk`, could not read the file and
  /// the answer fell back to `kernelOnly`. In a trace that the next path followed, the failure
  /// that caused the fallback.
  public var stop: Stop?

  public init(path: LookupPath, timings: [Timing] = [], stop: Stop? = nil) {
    self.path = path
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
