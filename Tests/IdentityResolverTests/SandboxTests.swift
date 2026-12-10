#if os(macOS)
  import Darwin
  import Foundation
  import Identity
  import IdentityResolver
  import Testing

  /// The resolver inside a sandbox, as in the system extension: `identity-probe` looks the
  /// processes up under `sandbox-exec` with a profile that refuses what the extension's sandbox is
  /// known or feared to refuse. `sandbox-exec` approximates the App Sandbox; it is not it.

  private final class BundleMarker {}

  /// `identity-probe`, built next to the test bundle.
  private let probe = Bundle(for: BundleMarker.self).bundleURL.deletingLastPathComponent()
    .appending(path: "identity-probe").path

  private let sandboxExec = "/usr/bin/sandbox-exec"

  /// Whether `sandbox-exec` runs here at all: it is deprecated, and a process already in a sandbox
  /// cannot apply another.
  private let sandboxIsUsable: Bool = {
    guard FileManager.default.isExecutableFile(atPath: sandboxExec),
      FileManager.default.isExecutableFile(atPath: probe),
      let ran = try? run(sandboxExec, ["-p", "(version 1)(allow default)", "/usr/bin/true"])
    else { return false }
    return ran.status == 0
  }()

  /// A profile that allows everything except reading below `folders` and, with `helper: false`,
  /// reaching the system's code-signing helper service.
  private func profile(denyingReadsBelow folders: [String], helper: Bool = true) -> String {
    "(version 1)(allow default)"
      + folders.map { "(deny file-read* (subpath \"\($0)\"))" }.joined()
      + (helper ? "" : "(deny mach-lookup (global-name \"com.apple.CodeSigningHelper\"))")
  }

  /// What the probe said about `token` under `profile`: the resolution, and each path tried.
  private func probed(
    _ token: AuditToken, under profile: String, disk: Bool = false,
    sourceLocation: SourceLocation = #_sourceLocation
  ) throws -> (resolution: String, paths: String) {
    let hex = token.data.map { String(format: "%02x", $0) }.joined()
    let ran = try run(sandboxExec, ["-p", profile, probe] + (disk ? ["--disk"] : []) + [hex])
    try #require(ran.status == 0, "the probe failed: \(ran)", sourceLocation: sourceLocation)
    let fields = ran.output.trimmingCharacters(in: .newlines).split(separator: "\t")
    try #require(
      fields.count == 2, "unexpected output: \(ran.output)", sourceLocation: sourceLocation)
    return (String(fields[0]), String(fields[1]))
  }

  /// An executable in a folder the sandbox may not read, started and waiting.
  private func unreadableWaiter() throws -> (TemporaryDirectory, Child, folder: String) {
    let directory = try TemporaryDirectory()
    let program = try directory.compile("waiter", waitingProgram(exitStatus: 0))
    let child = try Child(program.path)
    try child.waitUntilStarted()
    // The sandbox matches the path the kernel resolved, so /var must be spelled /private/var.
    let folder = try #require(
      realpath(directory.url.path, nil).map { pointer in
        defer { free(pointer) }
        return String(cString: pointer)
      })
    return (directory, child, folder)
  }

  /// The case the extension met: the file cannot be read, so the file's lookup fails with
  /// `EPERM`, and the kernel's copy still names the code exactly as it does unsandboxed.
  @Test(.enabled(if: sandboxIsUsable && compilerIsAvailable))
  func kernelsCopyNamesCodeTheSandboxMayNotRead() throws {
    let (directory, child, folder) = try unreadableWaiter()
    defer { withExtendedLifetime(directory) {} }
    let token = try child.token()
    let deny = profile(denyingReadsBelow: [folder])
    let unsandboxed = try identity(CodeResolver.lookUp(token), verified: .kernelSignature)
    let codeID = try #require(unsandboxed.codeID?.text)

    #expect(
      try probed(token, under: deny, disk: true) == (
        "failed lookupFailed(status: 100001)", "disk:guest/100001"
      ))
    #expect(try probed(token, under: deny) == ("resolved kernelSignature \(codeID)", "dynamic:ok"))
  }

  /// With the helper refused, the kernel's copy cannot be checked, and the lookup falls back to
  /// the file, which the sandbox may read here.
  @Test(.enabled(if: sandboxIsUsable))
  func refusedHelperFallsBackToTheFile() throws {
    let child = try Child("/bin/sleep", "60")
    let token = try child.token()
    let noHelper = profile(denyingReadsBelow: [], helper: false)
    #expect(
      try probed(token, under: noHelper)
        == ("resolved kernelOnly apple/com.apple.sleep", "dynamic:validity/-67065,disk:ok"))
  }

  /// A process that exited is gone only on the file's word, which the kernel gives for the token
  /// before any file is opened, so a sandbox that may not read the file does not hide it.
  @Test(.enabled(if: sandboxIsUsable && compilerIsAvailable))
  func goneInsideTheSandboxIsToldByTheFilesLookup() throws {
    let (directory, child, folder) = try unreadableWaiter()
    defer { withExtendedLifetime(directory) {} }
    let token = try child.token()
    child.stop()
    let result = try probed(token, under: profile(denyingReadsBelow: [folder], helper: false))
    #expect(result.resolution == "gone")
    // ESRCH (100003) or errSecCSNoSuchCode (-67065), at the step that asks the kernel.
    #expect(result.paths.hasPrefix("dynamic:"))
    #expect(result.paths.contains(",disk:guest/"))
  }
#endif
