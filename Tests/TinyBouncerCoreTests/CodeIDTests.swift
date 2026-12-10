import Foundation
import Testing
import TinyBouncerCore

private let hash = CDHash(hex: "0123456789abcdef0123456789abcdef01234567")!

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
  let json = try JSONEncoder().encode(codeID)
  #expect(try JSONDecoder().decode(String.self, from: json) == text, "JSON holds the text")
  #expect(try JSONDecoder().decode(CodeID.self, from: json) == codeID)
}

@Test func parsedFormsHaveTheirParts() {
  #expect(
    CodeID("ABCDE12345/com.example.app")?.form
      == .team(teamID: "ABCDE12345", signingID: "com.example.app"))
  #expect(CodeID("apple/com.apple.zsh")?.form == .platform(signingID: "com.apple.zsh"))
  #expect(CodeID("cdhash/\(hash.hex)")?.form == .adHoc(hash))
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
func parserRefuses(_ text: String) throws {
  #expect(CodeID(text) == nil)
  let json = try JSONEncoder().encode(text)
  #expect(throws: DecodingError.self, "decoding refuses it too") {
    try JSONDecoder().decode(CodeID.self, from: json)
  }
}

/// A refusal says which part is wrong, so a person can fix the rule.
@Test(arguments: [
  ("cdhash/ABC", "40 lowercase hexadecimal digits"),
  ("apple/a b", "printable ASCII"),
  ("TEAMID/com.example.app", "a team id is 10 uppercase"),
  ("ABCDE12345/a b", "printable ASCII"),
  ("com.example.app", "<team id>/<signing id>"),
])
func refusalNamesTheFlaw(text: String, reason: String) throws {
  let json = try JSONEncoder().encode(text)
  do {
    _ = try JSONDecoder().decode(CodeID.self, from: json)
    Issue.record("decoded \(text)")
  } catch DecodingError.dataCorrupted(let context) {
    #expect(context.debugDescription.contains(reason), "\(context.debugDescription)")
    #expect(context.underlyingError is CodeID.Refusal, "so a reader can name the forms")
  }
}

/// What a reader shows for a refused code ID names every form and never the refused text.
@Test func refusalStatesTheForms() {
  #expect(
    CodeID.Refusal().description
      == "Not a code ID: write <team id>/<signing id> with a team id of 10 uppercase letters "
      + "and digits, apple/<signing id>, or cdhash/ and 40 lowercase hexadecimal digits")
}

@Test func hashHasExactlyTwentyBytes() {
  #expect(
    CDHash(bytes: Array(repeating: 0xab, count: 20))?.hex == String(repeating: "ab", count: 20))
  #expect(CDHash(bytes: Array(repeating: 0, count: 19)) == nil)
  #expect(CDHash(bytes: Array(repeating: 0, count: 21)) == nil)
  #expect(CDHash(bytes: hash.bytes) == hash)
}
