import Foundation

#if canImport(Darwin)
  import Darwin
#elseif canImport(Glibc)
  import Glibc
#elseif canImport(Musl)
  import Musl
#endif

/// Where the CLI writes, and whether a person is likely reading: the only operating-system
/// boundary the commands touch besides the Control API.
public struct Console: Sendable {
  /// Whether standard output is a terminal; when it is not, output defaults to JSON.
  public var isTerminal: Bool
  public var standardOutput: @Sendable (String) -> Void
  public var standardError: @Sendable (String) -> Void

  public init(
    isTerminal: Bool,
    standardOutput: @escaping @Sendable (String) -> Void,
    standardError: @escaping @Sendable (String) -> Void
  ) {
    self.isTerminal = isTerminal
    self.standardOutput = standardOutput
    self.standardError = standardError
  }

  /// The process's own standard output and standard error.
  public static var standard: Console {
    Console(
      isTerminal: isatty(STDOUT_FILENO) == 1,
      standardOutput: { FileHandle.standardOutput.write(Data($0.utf8)) },
      standardError: { FileHandle.standardError.write(Data($0.utf8)) })
  }
}
