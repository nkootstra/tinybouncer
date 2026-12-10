import ExtensionLogic
import Identity
import Testing

@Test(arguments: [
  ("/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder", ExecutablePlace.system),
  ("/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/x", .system),
  ("/System/Volumes/Data/Users/example/bin/tool", .home),
  ("/Library/Application Support/Example/helper", .library),
  ("/Applications/Example.app/Contents/MacOS/Example", .applications),
  ("/usr/bin/curl", .bin),
  ("/usr/sbin/mDNSResponder", .bin),
  ("/bin/zsh", .bin),
  ("/sbin/ping", .bin),
  ("/usr/libexec/nsurlsessiond", .libexec),
  ("/usr/local/bin/tool", .usrLocal),
  ("/opt/homebrew/bin/node", .opt),
  ("/Users/example/.local/bin/tool", .home),
  ("/var/root/tool", .home),
  ("/private/var/root/tool", .home),
  (
    "/private/var/folders/ab/xyz/T/AppTranslocation/1234/d/Example.app/Contents/MacOS/Example",
    .translocated
  ),
  ("/private/var/folders/ab/xyz/T/tool", .temporary),
  ("/private/tmp/tool", .temporary),
  ("/tmp/tool", .temporary),
  ("/Volumes/Example/Example.app/Contents/MacOS/Example", .volumes),
  ("/Applications2/tool", .other),
  ("/Applications", .other),
  ("/usr/lib/tool", .other),
  ("/Applications/../Users/example/tool", .other),
  ("relative/tool", .other),
  ("", .other),
])
func executablePlaces(_ path: String, _ place: ExecutablePlace) {
  #expect(ExecutablePlace(path: path) == place)
}

/// The kernel's copy could not be checked, so the file was tried, and the sandbox refused it.
@Test func fallbackNamesBothPathsAndWhatCausedIt() {
  let attempts = [
    LookupTrace(
      path: .dynamic,
      timings: [.init(step: .guest, microseconds: 310), .init(step: .validity, microseconds: 902)],
      stop: .init(step: .validity, status: -67065)),
    LookupTrace(
      path: .disk, timings: [.init(step: .guest, microseconds: 1210)],
      stop: .init(step: .guest, status: 100_001)),
  ]
  #expect(
    FlowLine.lookup(attempts, pid: 812, executable: .success("/Users/example/.local/bin/tool"))
      == "path=disk dynamic=guest:0.310ms,validity:0.902ms fallbackStep=validity"
      + " fallbackStatus=-67065 disk=guest:1.210ms step=guest status=100001 pid=812 place=home"
      + " exe=tool")
}

@Test func successfulLookupTimesEachStep() {
  let trace = LookupTrace(
    path: .dynamic,
    timings: [
      .init(step: .guest, microseconds: 8329), .init(step: .validity, microseconds: 14135),
      .init(step: .info, microseconds: 393), .init(step: .anchor, microseconds: 40),
      .init(step: .anchor, microseconds: 12),
    ])
  #expect(
    FlowLine.lookup(
      [trace], pid: 7, executable: .success("/Applications/Example.app/Contents/MacOS/Example"))
      == "path=dynamic dynamic=guest:8.329ms,validity:14.135ms,info:0.393ms,anchor:0.052ms pid=7"
      + " place=applications exe=Example")
}

@Test func lookupLineWithoutPathOrSteps() {
  let attempts = [
    LookupTrace(path: .dynamic, stop: .init(step: .guest, status: nil)),
    LookupTrace(
      path: .disk,
      timings: [.init(step: .guest, microseconds: 1), .init(step: .validity, microseconds: 2)],
      stop: .init(step: .validity, status: nil)),
  ]
  #expect(
    FlowLine.lookup(attempts, pid: 3, executable: .failure(ExecutablePathError(code: 3)))
      == "path=disk dynamic=none fallbackStep=guest fallbackStatus=none"
      + " disk=guest:0.001ms,validity:0.002ms step=validity status=none pid=3 pathError=3")
  #expect(FlowLine.lookup([], pid: 3, executable: nil) == "path=none pid=3")
}

/// A file name is whatever the file's author chose: it must not forge a field, start a line or
/// fill the log.
@Test func executableNameCannotForgeFields() {
  let trace = [LookupTrace(path: .disk, stop: .init(step: .guest, status: 1))]
  let line = FlowLine.lookup(
    trace, pid: 1, executable: .success("/Users/example/x step=info status=0\n\u{1B}[2J"))
  #expect(
    line
      == #"path=disk disk=none step=guest status=1 pid=1 place=home exe=x\u{20}step\u{3D}info\u{20}status\u{3D}0\u{A}\u{1B}[2J"#
  )
  let long = FlowLine.lookup(
    trace, pid: 1, executable: .success("/tmp/" + String(repeating: "a", count: 500)))
  #expect(long.hasSuffix("exe=" + String(repeating: "a", count: FlowLine.nameLimit) + "…"))
}

@Test func privatePathIsEscapedAndCapped() {
  #expect(FlowLine.path("/Users/example/a\nb") == #"/Users/example/a\u{A}b"#)
  #expect(
    FlowLine.path(String(repeating: "a", count: 5000)).unicodeScalars.count
      == FlowLine.pathLimit + 1)
}
