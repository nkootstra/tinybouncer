/// The stable text a rule names code by, in one of three forms that cannot be mistaken for each
/// other:
///
/// - `ABCDE12345/com.example.app`: a team id and signing id, for code a team's certificate vouches
///   for.
/// - `apple/com.apple.Safari`: a signing id under Apple's own anchor. A team id is ten uppercase
///   letters and digits, so the lowercase `apple` can never be one.
/// - `cdhash/<40 lowercase hex digits>`: the code directory hash of ad-hoc signed code.
///
/// Every value is valid: the initializers refuse what the forms do not allow, and `text` spells
/// each value one way only, so parsing `text` gives back the same value and `text` of a parsed
/// string is that string.
///
/// Validation works on UTF-8 bytes, never on `Character`: a `/` followed by a combining mark is one
/// `Character` that is not `/`, and canonical equivalence would let two spellings compare equal.
///
/// In JSON it is its `text`. Decoding refuses any other string, a non-canonical spelling such as
/// uppercase hex included, rather than correcting it: a rule naming code that no process can have
/// would silently match nothing.
public struct CodeID: Hashable, Sendable, CustomStringConvertible {
  /// The most UTF-8 bytes a signing id may hold.
  public static let maximumSigningIDLength = 255
  /// The number of characters in a team id.
  public static let teamIDLength = 10

  /// The forms, for a person who wrote something else: fixed text, short enough to be shown
  /// whole after a place in a file.
  public static let forms =
    "<team id>/<signing id> with a team id of \(teamIDLength) uppercase letters and digits, "
    + "apple/<signing id>, or cdhash/ and 40 lowercase hexadecimal digits"

  /// The underlying error when decoding refuses a code ID, so a reader can say `forms` without
  /// repeating the decoder's message, which quotes the refused text.
  public struct Refusal: Error, Hashable, Sendable, CustomStringConvertible {
    public init() {}
    public var description: String { "Not a code ID: write \(CodeID.forms)" }
  }

  /// Which form the identifier takes, with its parts.
  public enum Form: Hashable, Sendable {
    case team(teamID: String, signingID: String)
    case platform(signingID: String)
    case adHoc(CDHash)
  }

  public let form: Form

  /// Fails unless `teamID` and `signingID` pass `isValidTeamID` and `isValidSigningID`.
  public init?(teamID: String, signingID: String) {
    guard Self.isValidTeamID(teamID), Self.isValidSigningID(signingID) else { return nil }
    form = .team(teamID: teamID, signingID: signingID)
  }

  /// For code under Apple's anchor only; Identity's `CodeIdentity.codeID` checks the anchor. Fails unless
  /// `signingID` passes `isValidSigningID`.
  public init?(platformSigningID signingID: String) {
    guard Self.isValidSigningID(signingID) else { return nil }
    form = .platform(signingID: signingID)
  }

  public init(adHoc cdhash: CDHash) {
    form = .adHoc(cdhash)
  }

  /// Parses `text`, refusing anything that is not exactly one of the three forms.
  public init?(_ text: String) {
    let bytes = text.utf8
    if let signingID = Self.suffix(of: bytes, after: Self.platformPrefix) {
      self.init(platformSigningID: signingID)
    } else if let hex = Self.suffix(of: bytes, after: Self.adHocPrefix) {
      guard let cdhash = CDHash(hex: hex) else { return nil }
      self.init(adHoc: cdhash)
    } else {
      guard let slash = bytes.firstIndex(of: Self.slash) else { return nil }
      self.init(
        teamID: String(text[..<slash]), signingID: String(text[bytes.index(after: slash)...]))
    }
  }

  /// The identifier as rules spell it.
  public var text: String {
    switch form {
    case .team(let teamID, let signingID): "\(teamID)/\(signingID)"
    case .platform(let signingID): "apple/\(signingID)"
    case .adHoc(let cdhash): "cdhash/\(cdhash.hex)"
    }
  }

  public var description: String { text }

  /// Exactly ten characters, each an ASCII uppercase letter or digit.
  public static func isValidTeamID(_ teamID: String) -> Bool {
    teamID.utf8.count == teamIDLength
      && teamID.utf8.allSatisfy {
        (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains($0)
          || (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0)
      }
  }

  /// One to `maximumSigningIDLength` bytes of printable ASCII other than space and `/`.
  ///
  /// Narrower than what a signature can hold: non-ASCII letters are refused too, because a signing
  /// id that only looks like another (a Cyrillic `е` for a Latin `e`) must not read as the same
  /// code to the person approving a rule. Code with such an id has no codeID; a path still names
  /// it.
  public static func isValidSigningID(_ signingID: String) -> Bool {
    let bytes = signingID.utf8
    return (1...maximumSigningIDLength).contains(bytes.count)
      && bytes.allSatisfy { (0x21...0x7e).contains($0) && $0 != slash }
  }

  private static let slash = UInt8(ascii: "/")
  private static let platformPrefix = Array("apple/".utf8)
  private static let adHocPrefix = Array("cdhash/".utf8)

  private static func suffix(of bytes: String.UTF8View, after prefix: [UInt8]) -> String? {
    guard bytes.starts(with: prefix) else { return nil }
    return String(Substring(bytes.dropFirst(prefix.count)))
  }
}

extension CodeID: Codable {
  public init(from decoder: any Decoder) throws {
    let container = try decoder.singleValueContainer()
    let text = try container.decode(String.self)
    guard let codeID = CodeID(text) else {
      throw DecodingError.dataCorrupted(
        .init(
          codingPath: container.codingPath, debugDescription: "\(Self.flaw(in: text)): \(text)",
          underlyingError: Refusal()))
    }
    self = codeID
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.singleValueContainer()
    try container.encode(text)
  }

  /// Why `text`, which `init(_:)` refused, is not a code ID, judged by the form its prefix picks.
  private static func flaw(in text: String) -> String {
    let bytes = text.utf8
    let signingIDRule =
      "a signing id is 1 to \(maximumSigningIDLength) printable ASCII characters other than "
      + "space and '/'"
    if bytes.starts(with: adHocPrefix) {
      return "Not a cdhash code ID: it takes exactly 40 lowercase hexadecimal digits"
    }
    if bytes.starts(with: platformPrefix) { return "Not an apple code ID: \(signingIDRule)" }
    guard let slashIndex = bytes.firstIndex(of: slash) else {
      return Refusal().description
    }
    guard isValidTeamID(String(text[..<slashIndex])) else {
      return "Not a code ID: a team id is \(teamIDLength) uppercase ASCII letters and digits"
    }
    return "Not a code ID: \(signingIDRule)"
  }
}
