import ExtensionLogic
import Testing

@Test(
  arguments: [
    ("ABCDE12345.com.tinybouncer.extension", "ABCDE12345"),
    // An unsigned build expands the team prefix to nothing.
    (".com.tinybouncer.extension", nil),
    ("com.tinybouncer.extension", nil),
    ("abcde12345.com.tinybouncer.extension", nil),
    ("ABCDE1234.com.tinybouncer.extension", nil),
    ("ABCDE12345.com.tinybouncer.other", nil),
    ("ABCDE12345.com.tinybouncer.extension.more", nil),
    ("ABCDE12345", nil),
    ("", nil),
  ] as [(String, String?)])
func teamFromTheMachServiceName(name: String, teamID: String?) {
  #expect(PeerRequirement.teamID(fromMachServiceName: name) == teamID)
}

@Test func requirementNamesTheAppAndTheTeam() {
  #expect(
    PeerRequirement.text(teamID: "ABCDE12345")
      == #"anchor apple generic and identifier "com.tinybouncer.app""#
      + #" and certificate leaf[subject.OU] = "ABCDE12345""#)
}

/// Nothing that could close a quoted string reaches the requirement.
@Test(arguments: [
  ("ABCDE1234\"", "com.tinybouncer.app"),
  ("", "com.tinybouncer.app"),
  ("ABCDE12345", "com.tinybouncer.app\" or anchor apple"),
  ("ABCDE12345", "com.tinybouncer.app\\"),
  ("ABCDE12345", ""),
])
func requirementRefusesWhatCouldEscapeItsQuotes(teamID: String, identifier: String) {
  #expect(PeerRequirement.text(teamID: teamID, identifier: identifier) == nil)
}
