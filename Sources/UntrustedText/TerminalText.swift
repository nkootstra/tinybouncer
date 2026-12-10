/// Text for a person's terminal or an agent's context, built from strings that may come from an
/// attacker: a rule's hostname, process path or notes can hold anything its author wanted.
package enum TerminalText {
  /// Longest cell, in Unicode scalars, before it is cut off with "…".
  package static let cellLimit = 64

  /// `text` with control, format and line-separator characters spelled out as `\u{…}`, so it
  /// cannot move the cursor, change the terminal, reorder text or start a new line; and cut off
  /// after `limit` scalars.
  package static func sanitized(_ text: String, limit: Int = cellLimit) -> String {
    var result = ""
    var length = 0
    for scalar in text.unicodeScalars {
      let piece =
        isSafe(scalar)
        ? String(scalar) : "\\u{\(String(scalar.value, radix: 16, uppercase: true))}"
      length += piece.unicodeScalars.count
      guard length <= limit else { return result + "…" }
      result += piece
    }
    return result
  }

  /// `text` sanitized line by line, whole: its line feeds are kept, everything else `sanitized`
  /// spells out is spelled out, and nothing is cut off. For text a program composed in lines,
  /// such as a parser's error, that may repeat a value it was given; a line feed inside that value
  /// is kept too, so sanitize the value itself where it can hold one.
  package static func sanitizedLines(_ text: String) -> String {
    text.unicodeScalars.split(separator: "\n", omittingEmptySubsequences: false)
      .map { sanitized(String(Substring($0)), limit: .max) }
      .joined(separator: "\n")
  }

  /// Encoded JSON with the characters `sanitized` spells out written as `\uXXXX` escapes, which
  /// decode to the same value. The encoder already escapes C0 controls but passes DEL, C1
  /// controls such as CSI, and bidi and line separators through raw; below DEL, only the JSON's
  /// own whitespace is left.
  package static func escapingJSON(_ json: String) -> String {
    var result = ""
    for scalar in json.unicodeScalars {
      if scalar.value < 0x7F || isSafe(scalar) {
        result.unicodeScalars.append(scalar)
      } else {
        for unit in String(scalar).utf16 {
          let hex = String(unit, radix: 16, uppercase: true)
          result += "\\u" + String(repeating: "0", count: 4 - hex.count) + hex
        }
      }
    }
    return result
  }

  private static func isSafe(_ scalar: Unicode.Scalar) -> Bool {
    switch scalar.properties.generalCategory {
    case .control, .format, .lineSeparator, .paragraphSeparator: false
    default: true
    }
  }

  /// Rows of equally many cells, sanitized, with every column padded to its widest cell and two
  /// spaces between columns; one line per row, without trailing spaces.
  package static func table(_ rows: [[String]]) -> String {
    let cells = rows.map { $0.map { sanitized($0) } }
    let widths = (cells.first ?? []).indices.map { column in
      cells.map { $0[column].count }.max() ?? 0
    }
    return cells.map { row in
      var line = zip(row, widths).map { cell, width in
        cell + String(repeating: " ", count: width - cell.count + 2)
      }.joined()
      while line.last == " " { line.removeLast() }
      return line + "\n"
    }.joined()
  }
}
