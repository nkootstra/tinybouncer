import Identity
import Testing
import TinyBouncerCore

let hashA = CDHash(hex: "0123456789abcdef0123456789abcdef01234567")!
let hashB = CDHash(hex: "fedcba9876543210fedcba9876543210fedcba98")!

/// A code identity with the given anchor and identifiers, all flags off.
func code(
  _ anchor: SigningAnchor, _ signingID: String? = nil, team teamID: String? = nil,
  cdhash: CDHash? = hashA
) -> CodeIdentity {
  CodeIdentity(anchor: anchor, signingID: signingID, teamID: teamID, cdhash: cdhash)
}

struct FormationCase: Sendable, CustomTestStringConvertible {
  let name: String
  let identity: CodeIdentity
  let codeID: String?

  init(_ name: String, _ identity: CodeIdentity, _ codeID: String?) {
    self.name = name
    self.identity = identity
    self.codeID = codeID
  }

  var testDescription: String { name }
}

let teamAnchors = SigningAnchor.allCases.filter(\.isTeamSigned)

@Test(
  arguments: [
    FormationCase(
      "operating-system code", code(.platform, "com.apple.Safari"), "apple/com.apple.Safari"),
    FormationCase(
      "Apple code outside the system keeps the apple form",
      code(.platform, "com.apple.python3", team: "ABCDE12345"), "apple/com.apple.python3"),
    FormationCase("Apple code without a signing id", code(.platform), nil),
    FormationCase("Apple code with a bad signing id", code(.platform, "com.apple.a b"), nil),
    FormationCase("ad-hoc code is named by its hash", code(.adHoc, "tool"), "cdhash/\(hashA.hex)"),
    FormationCase(
      "ad-hoc code calling itself com.apple is still named by its hash",
      code(.adHoc, "com.apple.Safari"), "cdhash/\(hashA.hex)"),
    FormationCase("ad-hoc code without a hash", code(.adHoc, "tool", cdhash: nil), nil),
    FormationCase(
      "unsigned code has no codeID", code(.unsigned, "tool", team: "ABCDE12345"), nil),
  ]
    + teamAnchors.flatMap { anchor in
      [
        FormationCase(
          "\(anchor) code", code(anchor, "com.example.app", team: "ABCDE12345"),
          "ABCDE12345/com.example.app"),
        FormationCase("\(anchor) code without a team id", code(anchor, "com.example.app"), nil),
        FormationCase(
          "\(anchor) code with a lowercase team id",
          code(anchor, "com.example.app", team: "abcde12345"), nil),
        FormationCase(
          "\(anchor) code without a signing id", code(anchor, team: "ABCDE12345"), nil),
        FormationCase(
          "\(anchor) code with a slash in its signing id",
          code(anchor, "com.example/app", team: "ABCDE12345"), nil),
      ]
    })
func codeIDIsFormedFromTheAnchor(_ formation: FormationCase) {
  let codeID = formation.identity.codeID
  #expect(codeID?.text == formation.codeID)
  if let codeID {
    #expect(CodeID(codeID.text) == codeID, "parsing the formed text gives the same value")
  }
}

/// Only Apple's anchor yields `apple/…`, whatever the signing id says.
@Test(arguments: SigningAnchor.allCases.filter { $0 != .platform })
func appleSigningIDOnOtherCodeNeverGivesTheAppleForm(_ anchor: SigningAnchor) {
  for team in [nil, "ABCDE12345"] {
    for signingID in ["com.apple.Safari", "com.apple.", "COM.APPLE.Safari"] {
      let text = code(anchor, signingID, team: team).codeID?.text
      #expect(text?.hasPrefix("apple/") != true, "\(anchor) \(signingID)")
    }
  }
}
