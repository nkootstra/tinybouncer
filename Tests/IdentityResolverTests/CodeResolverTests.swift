#if os(macOS)
  import Darwin
  import Foundation
  import Identity
  import IdentityResolver
  import Testing
  import TinyBouncerCore

  /// The identity in `resolution`, failing the test when there is none or it was checked to
  /// another depth.
  func identity(
    _ resolution: Resolution, verified expected: Resolution.Verification,
    sourceLocation: SourceLocation = #_sourceLocation
  ) throws -> CodeIdentity {
    guard case .resolved(let identity, let verification) = resolution else {
      Issue.record("expected an identity, got \(resolution)", sourceLocation: sourceLocation)
      throw CancellationError()
    }
    #expect(verification == expected, sourceLocation: sourceLocation)
    return identity
  }

  let depths: [Resolution.Verification] = [.kernelOnly, .validatedOnDisk]

  @Test(arguments: depths)
  func resolvesTheTestProcess(_ depth: Resolution.Verification) throws {
    let found = try identity(
      CodeResolver.lookUp(try ownAuditToken(), verifying: depth), verified: depth)
    #expect(found.cdhash != nil)
    #expect(found.codeID != nil)
    #expect(found.debugged == false)
    #expect(found.executablePath?.isEmpty == false)
  }

  @Test(arguments: depths)
  func platformBinaryHasTheAppleForm(_ depth: Resolution.Verification) throws {
    let child = try Child("/bin/sleep", "60")
    let found = try identity(
      CodeResolver.lookUp(try child.token(), verifying: depth), verified: depth)
    #expect(found.codeID?.text == "apple/com.apple.sleep")
    #expect(found.anchor == .platform)
    #expect(found.platformBinary)
    #expect(found.teamID == nil)
    #expect(found.executablePath == "/bin/sleep")
  }

  /// A shell running a script carries the shell's identity, which the issues call out.
  @Test func shellIsAnInterpreter() throws {
    // A builtin, so zsh itself waits and no grandchild outlives the test.
    let child = try Child("/bin/zsh", "-c", "read -r line; true")
    let resolution = CodeResolver.lookUp(try child.token())
    let found = try identity(resolution, verified: .kernelOnly)
    #expect(found.codeID?.text == "apple/com.apple.zsh")
    #expect(issues(current: resolution, recorded: nil) == [.interpreter(name: "zsh")])
  }

  @Test(arguments: depths)
  func exitedProcessIsGone(_ depth: Resolution.Verification) throws {
    let child = try Child("/bin/sleep", "60")
    let token = try child.token()
    child.stop()
    #expect(CodeResolver.lookUp(token, verifying: depth) == .gone)
  }

  /// `exec` gives the process a new pid version: the old token names nothing, and the new one the
  /// new program.
  @Test func execEndsTheOldImage() throws {
    let child = try Child("/bin/zsh", "-c", "read -r line; exec /bin/sleep 60")
    let before = try child.token()
    #expect(
      try identity(CodeResolver.lookUp(before), verified: .kernelOnly).codeID?.text
        == "apple/com.apple.zsh")
    child.send("go\n")
    let after = try child.token(after: before)
    #expect(after.fields.pid == before.fields.pid)
    #expect(CodeResolver.lookUp(before) == .gone)
    #expect(
      try identity(CodeResolver.lookUp(after), verified: .kernelOnly).codeID?.text
        == "apple/com.apple.sleep")
  }

  @Test(.enabled(if: compilerIsAvailable), arguments: depths)
  func linkerSignedExecutableIsNamedByItsHash(_ depth: Resolution.Verification) throws {
    let directory = try TemporaryDirectory()
    let program = try directory.compile("waiter", waitingProgram(exitStatus: 0))
    let child = try Child(program.path)
    try child.waitUntilStarted()
    let found = try identity(
      CodeResolver.lookUp(try child.token(), verifying: depth), verified: depth)
    #expect(found.anchor == .adHoc)
    #expect(found.signingID == "waiter")
    #expect(found.platformBinary == false)
    let cdhash = try #require(found.cdhash)
    #expect(found.codeID == CodeID(adHoc: cdhash))
  }

  /// After the file is replaced, its signature describes other code: the running code has no
  /// identity the resolver will vouch for, at either depth.
  @Test(.enabled(if: compilerIsAvailable), arguments: depths)
  func replacedExecutableHasChangedOnDisk(_ depth: Resolution.Verification) throws {
    let directory = try TemporaryDirectory()
    let program = try directory.compile("waiter", waitingProgram(exitStatus: 0))
    let other = try directory.compile("other", waitingProgram(exitStatus: 1))
    let child = try Child(program.path)
    try child.waitUntilStarted()
    let token = try child.token()
    try FileManager.default.removeItem(at: program)
    try FileManager.default.copyItem(at: other, to: program)
    #expect(CodeResolver.lookUp(token, verifying: depth) == .failed(.changedOnDisk))
  }

  /// A byte changed inside the executable, where its signature still matches: only hashing the
  /// file finds it, so the dynamic check alone must not claim the file was checked.
  @Test(.enabled(if: compilerIsAvailable))
  func executableChangedInPlaceIsFoundOnlyOnDisk() throws {
    let directory = try TemporaryDirectory()
    let program = try directory.compile("waiter", waitingProgram(exitStatus: 0))
    let child = try Child(program.path)
    try child.waitUntilStarted()
    let token = try child.token()
    // Padding between the load commands and the code, in the first page the signature hashes.
    let file = try FileHandle(forUpdating: program)
    try file.seek(toOffset: 0x1000)
    try file.write(contentsOf: Data([0x5a]))
    try file.close()
    let kernelOnly = try identity(CodeResolver.lookUp(token), verified: .kernelOnly)
    #expect(kernelOnly.signingID == "waiter")
    #expect(CodeResolver.lookUp(token, verifying: .validatedOnDisk) == .failed(.changedOnDisk))
  }

  @Test(.enabled(if: compilerIsAvailable), arguments: depths)
  func removedExecutableCannotBeRead(_ depth: Resolution.Verification) throws {
    let directory = try TemporaryDirectory()
    let program = try directory.compile("waiter", waitingProgram(exitStatus: 0))
    let child = try Child(program.path)
    try child.waitUntilStarted()
    let token = try child.token()
    try FileManager.default.removeItem(at: program)
    #expect(CodeResolver.lookUp(token, verifying: depth) == .failed(.executableUnreadable))
  }

  /// The second resolution comes from the cache: it still answers after the process exits, when a
  /// lookup no longer can.
  @Test func secondResolutionComesFromTheCache() throws {
    let resolver = CodeResolver()
    let child = try Child("/bin/sleep", "60")
    let token = try child.token()
    let first = resolver.resolve(token)
    #expect(try identity(first, verified: .kernelOnly).codeID?.text == "apple/com.apple.sleep")
    child.stop()
    #expect(CodeResolver.lookUp(token) == .gone)
    #expect(resolver.resolve(token) == first)
  }

  /// The cache never answers for a later image of the same pid.
  @Test func execIsResolvedAfresh() throws {
    let resolver = CodeResolver()
    let child = try Child("/bin/zsh", "-c", "read -r line; exec /bin/sleep 60")
    let before = try child.token()
    let zsh = resolver.resolve(before)
    child.send("go\n")
    let after = try child.token(after: before)
    #expect(
      try identity(resolver.resolve(after), verified: .kernelOnly).codeID?.text
        == "apple/com.apple.sleep")
    #expect(resolver.resolve(before) == zsh, "the old image keeps its answer")
  }

  /// Many flows at once, from a few processes, each through the cache and around it: every answer
  /// for a process is the same.
  @Test func concurrentResolutionsAgree() async throws {
    let resolver = CodeResolver()
    let children = try (0..<3).map { _ in try Child("/bin/sleep", "60") }
    let tokens = try children.map { try $0.token() } + [try ownAuditToken()]
    let expected = tokens.map { CodeResolver.lookUp($0) }
    let answers = await withTaskGroup(of: (Int, Resolution, Resolution).self) { group in
      for round in 0..<64 {
        let index = round % tokens.count
        let token = tokens[index]
        group.addTask { (index, resolver.resolve(token), CodeResolver.lookUp(token)) }
      }
      return await group.reduce(into: []) { $0.append($1) }
    }
    for (index, cached, looked) in answers {
      #expect(cached == expected[index])
      #expect(looked == expected[index])
    }
  }

  @Test func tokenReadsBackFromItsBytes() throws {
    let token = try ownAuditToken()
    let copy = try #require(AuditToken(token.data))
    #expect(copy.fields == token.fields)
    #expect(token.fields.pid == getpid())
    #expect(token.fields.effectiveUserID == geteuid())
    #expect(AuditToken(token.data.dropLast()) == nil)
    #expect(AuditToken(token.data + [0]) == nil)
    #expect(AuditToken(Data()) == nil)
  }

  /// A lookup that gives an identity times each step it took, in order, and stops at none.
  @Test(arguments: depths)
  func tracedLookupTimesEachStep(_ depth: Resolution.Verification) throws {
    let child = try Child("/bin/sleep", "60")
    let (resolution, trace) = CodeResolver.lookUpTraced(try child.token(), verifying: depth)
    _ = try identity(resolution, verified: depth)
    let expected: [LookupStep] =
      [.guest, .validity, .info, .anchor] + (depth == .validatedOnDisk ? [.onDisk] : [])
    #expect(trace.timings.map(\.step) == expected)
    #expect(trace.stop == nil)
  }

  /// Finding the guest already opens the executable: one that is gone from disk fails there.
  @Test(.enabled(if: compilerIsAvailable))
  func unreadableExecutableStopsAtTheGuestStep() throws {
    let directory = try TemporaryDirectory()
    let program = try directory.compile("waiter", waitingProgram(exitStatus: 0))
    let child = try Child(program.path)
    try child.waitUntilStarted()
    let token = try child.token()
    try FileManager.default.removeItem(at: program)
    let (resolution, trace) = CodeResolver.lookUpTraced(token)
    #expect(resolution == .failed(.executableUnreadable))
    #expect(trace.stop?.step == .guest)
    #expect(trace.stop?.status == 100_000 + ENOENT)
    #expect(trace.timings.map(\.step) == [.guest])
  }

  @Test func resolverTracesOnlyTheLookupsItMakes() throws {
    let resolver = CodeResolver()
    let token = try ownAuditToken()
    let first = resolver.resolveTraced(token)
    #expect(first.trace?.timings.first?.step == .guest)
    let second = resolver.resolveTraced(token)
    #expect(second.resolution == first.resolution)
    #expect(second.trace == nil)
  }

  @Test func executablePathComesFromTheToken() throws {
    let child = try Child("/bin/sleep", "60")
    let token = try child.token()
    #expect(try token.executablePath().get() == "/bin/sleep")
    child.stop()
    #expect(throws: ExecutablePathError(code: ESRCH)) { try token.executablePath().get() }
  }

#endif
