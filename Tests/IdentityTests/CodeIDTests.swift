import Identity
import Testing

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

@Test(arguments: [
  "ABCDE12345/com.example.app",
  "0123456789/a",
  "ABCDE12345/com.example.app-helper_2+x~!",
  "apple/com.apple.Safari",
  "apple/com.tcltk.tclsh",
  "cdhash/0123456789abcdef0123456789abcdef01234567",
  "ABCDE12345/" + String(repeating: "a", count: 255),
])
func acceptedTextRoundTrips(_ text: String) throws {
  let codeID = try #require(CodeID(text))
  #expect(codeID.text == text)
  #expect(CodeID(codeID.text) == codeID)
}

@Test func parsedFormsHaveTheirParts() {
  #expect(
    CodeID("ABCDE12345/com.example.app")?.form
      == .team(teamID: "ABCDE12345", signingID: "com.example.app"))
  #expect(CodeID("apple/com.apple.zsh")?.form == .platform(signingID: "com.apple.zsh"))
  #expect(CodeID("cdhash/\(hashA.hex)")?.form == .adHoc(hashA))
}

@Test(arguments: [
  "", "/", "apple/", "cdhash/", "apple", "ABCDE12345", "ABCDE12345/", "/com.example.app",
  // Team ids: ten uppercase letters or digits.
  "ABCDE1234/com.example.app", "ABCDE123456/com.example.app", "abcde12345/com.example.app",
  "ABCDE-2345/com.example.app", "Apple/com.apple.Safari", "APPLE/com.apple.Safari",
  "ABCDE1234\u{C9}/com.example.app", "ABCDE12345\u{301}/com.example.app",
  // Signing ids: printable ASCII, no slash, at most 255 bytes.
  "ABCDE12345/com.example/app", "ABCDE12345//com.example.app", "ABCDE12345/com example",
  "ABCDE12345/com.example.app\n", "ABCDE12345/com.example.app\t", "ABCDE12345/com.example\0app",
  "ABCDE12345/com.\u{435}xample.app", "ABCDE12345/com.example.app\u{202E}",
  "ABCDE12345/" + String(repeating: "a", count: 256), "apple/com.apple.x/y", "apple/ com.apple.x",
  // Hashes: 40 lowercase hex digits.
  "cdhash/0123456789abcdef0123456789abcdef0123456",
  "cdhash/0123456789abcdef0123456789abcdef012345678",
  "cdhash/0123456789ABCDEF0123456789ABCDEF01234567",
  "cdhash/0123456789abcdef0123456789abcdef0123456g",
  "cdhash/0123456789abcdef0123456789abcdef01234567/",
  "CDHASH/0123456789abcdef0123456789abcdef01234567",
])
func parserRefuses(_ text: String) {
  #expect(CodeID(text) == nil)
}

@Test func hashHasExactlyTwentyBytes() {
  #expect(
    CDHash(bytes: Array(repeating: 0xab, count: 20))?.hex == String(repeating: "ab", count: 20))
  #expect(CDHash(bytes: Array(repeating: 0, count: 19)) == nil)
  #expect(CDHash(bytes: Array(repeating: 0, count: 21)) == nil)
  #expect(CDHash(bytes: hashA.bytes) == hashA)
}
