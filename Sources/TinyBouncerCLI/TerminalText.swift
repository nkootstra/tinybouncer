/// Text for a person's terminal, built from strings that may come from an attacker: a rule's
/// hostname, process path or notes can hold anything its author wanted.
enum TerminalText {
  /// Longest cell, in Unicode scalars, before it is cut off with "…".
  static let cellLimit = 64

  /// `text` with control, format and line-separator characters spelled out as `\u{…}`, so it
  /// cannot move the cursor, change the terminal, reorder text or start a new line; and cut off
  /// after `limit` scalars.
  static func sanitized(_ text: String, limit: Int = cellLimit) -> String {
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

  private static func isSafe(_ scalar: Unicode.Scalar) -> Bool {
    switch scalar.properties.generalCategory {
    case .control, .format, .lineSeparator, .paragraphSeparator: false
    default: true
    }
  }

  /// Rows of equally many cells, sanitized, with every column padded to its widest cell and two
  /// spaces between columns; one line per row, without trailing spaces.
  static func table(_ rows: [[String]]) -> String {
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
