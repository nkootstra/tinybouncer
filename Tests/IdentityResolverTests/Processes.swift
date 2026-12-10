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

  /// How long a child may take to exit after SIGKILL, to write its first byte or `exec`, or to
  /// compile, before the test fails instead of waiting on.
  let exitLimit: Duration = .seconds(10)
  let startLimit: Duration = .seconds(10)
  let compileLimit: Duration = .seconds(120)

  /// A child process, killed and reaped when the value is dropped. `posix_spawn` returns once the
  /// child runs the new program, so its token names that program from the start.
  ///
  /// Not `Process`: its `waitUntilExit` runs the calling thread's run loop and, called on a Swift
  /// concurrency thread, sometimes never returns after the child has exited and been reaped. Every
  /// wait here has a limit and fails the test when it passes.
  final class Child {
    let pid: pid_t
    /// The write end of the child's standard input and the read end of its standard output. The
    /// child gets only its own ends: no descriptor of another test's child stays open in it.
    private let input: Int32
    private let output: Int32
    private var stopped = false

    init(_ path: String, _ arguments: String...) throws {
      let stdin = try pipeEnds()
      let stdout = try pipeEnds()
      defer {
        close(stdin.read)
        close(stdout.write)
      }
      do {
        pid = try spawn(path, arguments, stdin: stdin.read, stdout: stdout.write, stderr: nil)
      } catch {
        for end in [stdin.write, stdout.read] { close(end) }
        throw error
      }
      // Writing to a child that has exited fails instead of raising SIGPIPE in the test process.
      _ = fcntl(stdin.write, F_SETNOSIGPIPE, 1)
      input = stdin.write
      output = stdout.read
    }

    /// Waits for the first byte the child writes, which `waitingProgram` writes once its `main`
    /// runs. Until then the loader may still read the executable's file.
    func waitUntilStarted(sourceLocation: SourceLocation = #_sourceLocation) throws {
      var reader = pollfd(fd: output, events: Int16(POLLIN), revents: 0)
      var ready: Int32
      repeat {
        ready = poll(&reader, 1, Int32(startLimit.components.seconds * 1000))
      } while ready == -1 && errno == EINTR
      try #require(
        ready == 1, "the child wrote nothing within \(startLimit)", sourceLocation: sourceLocation)
      var byte: UInt8 = 0
      try #require(
        read(output, &byte, 1) == 1, "the child exited before it started",
        sourceLocation: sourceLocation)
    }

    /// Writes `text` to the child's standard input.
    func send(_ text: String) {
      _ = text.utf8CString.withUnsafeBytes { write(input, $0.baseAddress, $0.count - 1) }
    }

    func token() throws -> AuditToken {
      try #require(auditToken(ofPid: pid))
    }

    /// The token of the image that follows `before`, once the child has run `exec`. While the
    /// kernel replaces the image its task cannot be looked up for a moment, which is no failure.
    func token(after before: AuditToken, sourceLocation: SourceLocation = #_sourceLocation) throws
      -> AuditToken
    {
      let clock = ContinuousClock()
      let deadline = clock.now + startLimit
      while clock.now < deadline {
        if let after = auditToken(ofPid: pid), after.fields.pidVersion != before.fields.pidVersion {
          return after
        }
        usleep(10_000)
      }
      Issue.record("the child did not exec within \(startLimit)", sourceLocation: sourceLocation)
      throw RecordedFailure()
    }

    /// Kills the child and reaps it, so its pid names no process afterwards.
    func stop(sourceLocation: SourceLocation = #_sourceLocation) {
      guard !stopped else { return }
      stopped = true
      kill(pid, SIGKILL)
      reap(pid, within: exitLimit, sourceLocation: sourceLocation)
    }

    deinit {
      stop()
      close(input)
      close(output)
    }
  }

  /// The two ends of a new pipe, both closed on `exec`.
  private func pipeEnds() throws -> (read: Int32, write: Int32) {
    var ends: [Int32] = [-1, -1]
    try #require(pipe(&ends) == 0, "pipe failed: \(String(cString: strerror(errno)))")
    for end in ends { _ = fcntl(end, F_SETFD, FD_CLOEXEC) }
    return (ends[0], ends[1])
  }

  /// Starts `path` with `arguments` and this process's environment. The child inherits only the
  /// descriptors given here, as its standard input, output and error (`/dev/null` for those not
  /// given), and none of this process's others.
  private func spawn(
    _ path: String, _ arguments: [String], stdin: Int32?, stdout: Int32?, stderr: Int32?
  ) throws -> pid_t {
    var actions: posix_spawn_file_actions_t?
    posix_spawn_file_actions_init(&actions)
    defer { posix_spawn_file_actions_destroy(&actions) }
    for (descriptor, target) in [
      (stdin, STDIN_FILENO), (stdout, STDOUT_FILENO), (stderr, STDERR_FILENO),
    ] {
      if let descriptor {
        posix_spawn_file_actions_adddup2(&actions, descriptor, target)
      } else {
        posix_spawn_file_actions_addopen(
          &actions, target, "/dev/null", target == STDIN_FILENO ? O_RDONLY : O_WRONLY, 0)
      }
    }
    var attributes: posix_spawnattr_t?
    posix_spawnattr_init(&attributes)
    defer { posix_spawnattr_destroy(&attributes) }
    posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT))

    let argv = ([path] + arguments).map { strdup($0) } + [nil]
    let envp = ProcessInfo.processInfo.environment.map { strdup("\($0)=\($1)") } + [nil]
    defer { for string in argv + envp { free(string) } }
    var pid: pid_t = 0
    let status = posix_spawn(&pid, path, &actions, &attributes, argv, envp)
    if status != 0 {
      Issue.record("posix_spawn \(path) failed: \(String(cString: strerror(status)))")
      throw RecordedFailure()
    }
    return pid
  }

  /// Reaps the child `pid` once it exits and gives its wait status, or records an issue and gives
  /// `nil` if it has not exited within `limit`.
  @discardableResult
  private func reap(
    _ pid: pid_t, within limit: Duration, sourceLocation: SourceLocation = #_sourceLocation
  ) -> Int32? {
    let clock = ContinuousClock()
    let deadline = clock.now + limit
    var status: Int32 = 0
    while true {
      let result = waitpid(pid, &status, WNOHANG)
      if result == pid { return status }
      if result == -1 && errno != EINTR {
        Issue.record(
          "waitpid \(pid) failed: \(String(cString: strerror(errno)))",
          sourceLocation: sourceLocation)
        return nil
      }
      if clock.now >= deadline {
        Issue.record("child \(pid) has not exited after \(limit)", sourceLocation: sourceLocation)
        return nil
      }
      usleep(1000)
    }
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
      let log = url.appending(path: "\(name).log")
      try Data(source.utf8).write(to: sourceURL)
      let logFile = open(log.path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0o600)
      try #require(logFile >= 0, "cannot write \(log.path)")
      defer { close(logFile) }
      let compiler = try spawn(
        "/usr/bin/cc", [sourceURL.path, "-o", output.path], stdin: nil, stdout: logFile,
        stderr: logFile)
      guard let status = reap(compiler, within: compileLimit) else {
        kill(compiler, SIGKILL)
        reap(compiler, within: exitLimit)
        throw RecordedFailure()
      }
      let said = (try? String(contentsOf: log, encoding: .utf8)) ?? ""
      try #require(status == 0, "cc failed (wait status \(status)): \(said)")
      return output
    }
  }

  /// Runs `path` with `arguments` to its end and gives its wait status and standard output, or
  /// records an issue and throws when it takes longer than `limit`, after killing it.
  func run(_ path: String, _ arguments: [String], within limit: Duration = startLimit) throws
    -> (status: Int32, output: String)
  {
    let stdout = try pipeEnds()
    let pid: pid_t
    do {
      pid = try spawn(path, arguments, stdin: nil, stdout: stdout.write, stderr: nil)
    } catch {
      close(stdout.read)
      close(stdout.write)
      throw error
    }
    close(stdout.write)
    defer { close(stdout.read) }

    let clock = ContinuousClock()
    let deadline = clock.now + limit
    var output: [UInt8] = []
    var buffer = [UInt8](repeating: 0, count: 4096)
    var reader = pollfd(fd: stdout.read, events: Int16(POLLIN), revents: 0)
    while clock.now < deadline {
      let left = Int32(max(1, (deadline - clock.now).components.seconds * 1000))
      let ready = poll(&reader, 1, left)
      if ready == -1 && errno == EINTR { continue }
      guard ready == 1 else { break }
      let count = read(stdout.read, &buffer, buffer.count)
      if count == -1 && errno == EINTR { continue }
      guard count > 0 else {
        // End of output: the program closed it, and exits.
        guard let status = reap(pid, within: exitLimit) else { throw RecordedFailure() }
        return (status, String(decoding: output, as: UTF8.self))
      }
      output += buffer[..<count]
    }
    Issue.record("\(path) did not finish within \(limit)")
    kill(pid, SIGKILL)
    reap(pid, within: exitLimit)
    throw RecordedFailure()
  }

  /// Ends a test whose failure is already recorded as an issue.
  private struct RecordedFailure: Error {}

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
