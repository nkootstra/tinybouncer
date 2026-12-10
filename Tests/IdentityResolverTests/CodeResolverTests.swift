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

  /// The depth a lookup asked for `depth` answers at when nothing stands in its way: the kernel's
  /// copy of the signature answers a lookup that stops at the kernel's check.
  func answer(to depth: Resolution.Verification) -> Resolution.Verification {
    depth == .validatedOnDisk ? .validatedOnDisk : .kernelSignature
  }

  @Test(arguments: depths)
  func resolvesTheTestProcess(_ depth: Resolution.Verification) throws {
    let found = try identity(
      CodeResolver.lookUp(try ownAuditToken(), verifying: depth), verified: answer(to: depth))
    #expect(found.cdhash != nil)
    #expect(found.codeID != nil)
    #expect(found.debugged == false)
    #expect(found.executablePath?.isEmpty == false)
  }

  @Test(arguments: depths)
  func platformBinaryHasTheAppleForm(_ depth: Resolution.Verification) throws {
    let child = try Child("/bin/sleep", "60")
    let found = try identity(
      CodeResolver.lookUp(try child.token(), verifying: depth), verified: answer(to: depth))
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
    let found = try identity(resolution, verified: .kernelSignature)
    #expect(found.codeID?.text == "apple/com.apple.zsh")
    #expect(issues(current: resolution, recorded: nil) == [.interpreter(name: "zsh")])
  }

  /// Only the file's lookup says a process is gone: the kernel's copy, which cannot tell a gone
  /// process from a refused helper, falls back to it.
  @Test(arguments: depths)
  func exitedProcessIsGone(_ depth: Resolution.Verification) throws {
    let child = try Child("/bin/sleep", "60")
    let token = try child.token()
    child.stop()
    let (resolution, attempts) = CodeResolver.lookUpTraced(token, verifying: depth)
    #expect(resolution == .gone)
    #expect(attempts.map(\.path) == LookupPath.order(verifying: depth))
    #expect(attempts.last?.stop?.step == .guest)
  }

  /// `exec` gives the process a new pid version: the old token names nothing, and the new one the
  /// new program. The kernel's copy of the signature is asked for with the token too, so the old
  /// token never reads the new program's.
  @Test func execEndsTheOldImage() throws {
    let child = try Child("/bin/zsh", "-c", "read -r line; exec /bin/sleep 60")
    let before = try child.token()
    #expect(
      try identity(CodeResolver.lookUp(before), verified: .kernelSignature).codeID?.text
        == "apple/com.apple.zsh")
    child.send("go\n")
    let after = try child.token(after: before)
    #expect(after.fields.pid == before.fields.pid)
    let (stale, attempts) = CodeResolver.lookUpTraced(before)
    #expect(stale == .gone)
    #expect(attempts.map(\.path) == [.dynamic, .disk])
    #expect(attempts.first?.stop?.step == .guest)
    #expect(
      try identity(CodeResolver.lookUp(after), verified: .kernelSignature).codeID?.text
        == "apple/com.apple.sleep")
  }

  @Test(.enabled(if: compilerIsAvailable), arguments: depths)
  func linkerSignedExecutableIsNamedByItsHash(_ depth: Resolution.Verification) throws {
    let directory = try TemporaryDirectory()
    let program = try directory.compile("waiter", waitingProgram(exitStatus: 0))
    let child = try Child(program.path)
    try child.waitUntilStarted()
    let found = try identity(
      CodeResolver.lookUp(try child.token(), verifying: depth), verified: answer(to: depth))
    #expect(found.anchor == .adHoc)
    #expect(found.signingID == "waiter")
    #expect(found.platformBinary == false)
    let cdhash = try #require(found.cdhash)
    #expect(found.codeID == CodeID(adHoc: cdhash))
  }

  /// After the file is replaced, its signature describes other code. The kernel's copy still
  /// names the running code; the file's does not, and a lookup that reads it refuses.
  @Test(.enabled(if: compilerIsAvailable))
  func replacedExecutableIsStillNamedByTheKernelsCopy() throws {
    let directory = try TemporaryDirectory()
    let program = try directory.compile("waiter", waitingProgram(exitStatus: 0))
    let other = try directory.compile("other", waitingProgram(exitStatus: 1))
    let child = try Child(program.path)
    try child.waitUntilStarted()
    let token = try child.token()
    let before = try identity(CodeResolver.lookUp(token), verified: .kernelSignature)
    try FileManager.default.removeItem(at: program)
    try FileManager.default.copyItem(at: other, to: program)
    let after = try identity(CodeResolver.lookUp(token), verified: .kernelSignature)
    #expect(after.cdhash == before.cdhash)
    #expect(after.signingID == "waiter")
    #expect(CodeResolver.lookUp(token, verifying: .validatedOnDisk) == .failed(.changedOnDisk))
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
    let kernelOnly = try identity(CodeResolver.lookUp(token), verified: .kernelSignature)
    #expect(kernelOnly.signingID == "waiter")
    #expect(CodeResolver.lookUp(token, verifying: .validatedOnDisk) == .failed(.changedOnDisk))
  }

  /// Code signing reads the executable's path even for the kernel's copy, and a removed file has
  /// none, so that path falls back to the file's, which cannot read it.
  @Test(.enabled(if: compilerIsAvailable), arguments: depths)
  func removedExecutableCannotBeRead(_ depth: Resolution.Verification) throws {
    let directory = try TemporaryDirectory()
    let program = try directory.compile("waiter", waitingProgram(exitStatus: 0))
    let child = try Child(program.path)
    try child.waitUntilStarted()
    let token = try child.token()
    try FileManager.default.removeItem(at: program)
    let (resolution, attempts) = CodeResolver.lookUpTraced(token, verifying: depth)
    #expect(resolution == .failed(.executableUnreadable))
    #expect(attempts.map(\.path) == LookupPath.order(verifying: depth))
  }

  /// The second resolution comes from the cache: it still answers after the process exits, when a
  /// lookup no longer can.
  @Test func secondResolutionComesFromTheCache() throws {
    let resolver = CodeResolver()
    let child = try Child("/bin/sleep", "60")
    let token = try child.token()
    let first = resolver.resolve(token)
    #expect(try identity(first, verified: .kernelSignature).codeID?.text == "apple/com.apple.sleep")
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
      try identity(resolver.resolve(after), verified: .kernelSignature).codeID?.text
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

  /// A lookup that gives an identity times each step it took, in order, along the one path that
  /// answered, and stops at none.
  @Test(arguments: depths)
  func tracedLookupTimesEachStep(_ depth: Resolution.Verification) throws {
    let child = try Child("/bin/sleep", "60")
    let (resolution, attempts) = CodeResolver.lookUpTraced(try child.token(), verifying: depth)
    _ = try identity(resolution, verified: answer(to: depth))
    let expected: [LookupStep] =
      [.guest, .validity, .info, .anchor] + (depth == .validatedOnDisk ? [.onDisk] : [])
    #expect(attempts.map(\.path) == [depth == .validatedOnDisk ? .disk : .dynamic])
    #expect(attempts.first?.timings.map(\.step) == expected)
    #expect(attempts.first?.stop == nil)
  }

  /// The kernel's copy and the file's signature name the same code the same way, from the same
  /// signature: the depth is all that differs.
  @Test(.enabled(if: compilerIsAvailable))
  func kernelsCopyAgreesWithTheFile() throws {
    let directory = try TemporaryDirectory()
    let program = try directory.compile("waiter", waitingProgram(exitStatus: 0))
    let waiter = try Child(program.path)
    try waiter.waitUntilStarted()
    let children = [try Child("/bin/sleep", "60"), waiter]
    for token in try children.map({ try $0.token() }) + [try ownAuditToken()] {
      let fromKernel = try identity(CodeResolver.lookUp(token), verified: .kernelSignature)
      let fromFile = try identity(
        CodeResolver.lookUp(token, verifying: .validatedOnDisk), verified: .validatedOnDisk)
      #expect(fromKernel == fromFile)
    }
  }

  /// Finding the guest on the file's path already opens the executable: one that is gone from
  /// disk fails there.
  @Test(.enabled(if: compilerIsAvailable))
  func unreadableExecutableStopsAtTheGuestStep() throws {
    let directory = try TemporaryDirectory()
    let program = try directory.compile("waiter", waitingProgram(exitStatus: 0))
    let child = try Child(program.path)
    try child.waitUntilStarted()
    let token = try child.token()
    try FileManager.default.removeItem(at: program)
    let (resolution, attempts) = CodeResolver.lookUpTraced(token, verifying: .validatedOnDisk)
    #expect(resolution == .failed(.executableUnreadable))
    #expect(attempts.map(\.path) == [.disk])
    #expect(attempts.first?.stop == LookupTrace.Stop(step: .guest, status: 100_000 + ENOENT))
    #expect(attempts.first?.timings.map(\.step) == [.guest])
  }

  @Test func resolverTracesOnlyTheLookupsItMakes() throws {
    let resolver = CodeResolver()
    let token = try ownAuditToken()
    let first = resolver.resolveTraced(token)
    #expect(first.attempts?.first?.timings.first?.step == .guest)
    let second = resolver.resolveTraced(token)
    #expect(second.resolution == first.resolution)
    #expect(second.attempts == nil)
  }

  @Test func executablePathComesFromTheToken() throws {
    let child = try Child("/bin/sleep", "60")
    let token = try child.token()
    #expect(try token.executablePath().get() == "/bin/sleep")
    child.stop()
    #expect(throws: ExecutablePathError(code: ESRCH)) { try token.executablePath().get() }
  }

#endif
