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
func parserRefuses(_ text: String) {
  #expect(CodeID(text) == nil)
}

@Test func hashHasExactlyTwentyBytes() {
  #expect(
    CDHash(bytes: Array(repeating: 0xab, count: 20))?.hex == String(repeating: "ab", count: 20))
  #expect(CDHash(bytes: Array(repeating: 0, count: 19)) == nil)
  #expect(CDHash(bytes: Array(repeating: 0, count: 21)) == nil)
  #expect(CDHash(bytes: hash.bytes) == hash)
}
