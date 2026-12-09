#if os(macOS)
  import Darwin
  import Foundation
  import IdentityResolver
  import Testing

  /// The audit token of the task `task` names.
  func auditToken(ofTask task: mach_port_t) -> AuditToken? {
    var token = audit_token_t()
    var count = mach_msg_type_number_t(
      MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
    let result = withUnsafeMutablePointer(to: &token) {
      $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
        task_info(task, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
      }
    }
    return result == KERN_SUCCESS ? AuditToken(token) : nil
  }

  /// The audit token of this test process.
  func ownAuditToken() throws -> AuditToken {
    try #require(auditToken(ofTask: mach_task_self_))
  }

  /// The audit token of `pid`, read through its task name port, which a process may get for its
  /// own children without privileges.
  func auditToken(ofPid pid: pid_t) -> AuditToken? {
    var name: mach_port_t = 0
    guard task_name_for_pid(mach_task_self_, pid, &name) == KERN_SUCCESS else { return nil }
    defer { mach_port_deallocate(mach_task_self_, name) }
    return auditToken(ofTask: name)
  }

  /// A child process, stopped when the value is dropped. `posix_spawn` returns once the child runs
  /// the new program, so its token names that program from the start.
  final class Child {
    let process = Process()
    let input = Pipe()
    let output = Pipe()

    init(_ path: String, _ arguments: String...) throws {
      process.executableURL = URL(fileURLWithPath: path)
      process.arguments = arguments
      process.standardInput = input
      process.standardOutput = output
      try process.run()
    }

    var pid: pid_t { process.processIdentifier }

    /// Waits for the first byte the child writes, which `waitingProgram` writes once its `main`
    /// runs. Until then the loader may still read the executable's file.
    func waitUntilStarted() throws {
      try #require(try output.fileHandleForReading.read(upToCount: 1)?.count == 1)
    }

    func token() throws -> AuditToken {
      try #require(auditToken(ofPid: pid))
    }

    func stop() {
      guard process.isRunning else { return }
      process.terminate()
      process.waitUntilExit()
    }

    deinit { stop() }
  }

  /// A directory of its own under the temporary directory, removed when the value is dropped.
  final class TemporaryDirectory {
    let url: URL

    init() throws {
      url = FileManager.default.temporaryDirectory.appending(
        path: "tinybouncer-identity-\(UUID().uuidString)", directoryHint: .isDirectory)
      try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
    }

    deinit { try? FileManager.default.removeItem(at: url) }

    /// Compiles `source`, a C program, to an executable named `name`. The linker signs it ad hoc;
    /// nothing here runs `codesign`.
    func compile(_ name: String, _ source: String) throws -> URL {
      let sourceURL = url.appending(path: "\(name).c")
      let output = url.appending(path: name)
      try Data(source.utf8).write(to: sourceURL)
      let compiler = Process()
      compiler.executableURL = URL(fileURLWithPath: "/usr/bin/cc")
      compiler.arguments = [sourceURL.path, "-o", output.path]
      try compiler.run()
      compiler.waitUntilExit()
      try #require(compiler.terminationStatus == 0, "cc failed")
      return output
    }
  }

  /// A C program that writes one byte, waits for its input to close, then exits with `status`.
  func waitingProgram(exitStatus status: Int) -> String {
    """
    #include <unistd.h>
    int main(void) {
      char c = 'r';
      write(1, &c, 1);
      while (read(0, &c, 1) > 0) {}
      return \(status);
    }
    """
  }

  let compilerIsAvailable = FileManager.default.isExecutableFile(atPath: "/usr/bin/cc")
#endif
