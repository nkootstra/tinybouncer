import Testing
import UntrustedText

/// Text and what `sanitizedLines` makes of it: line feeds stay, every other character a terminal
/// would act on is spelled out, and nothing is cut off. Looped over in the test rather than passed
/// as arguments, so the test runner never prints the raw text to the terminal running the tests.
private let escapes = [
  ("Error: '\u{1B}[2J'\nUsage: x", "Error: '\\u{1B}[2J'\nUsage: x"),
  ("\u{1B}]0;title\u{07}", "\\u{1B}]0;title\\u{7}"),
  ("a\r\nb", "a\\u{D}\nb"),
  ("back\u{08}space", "back\\u{8}space"),
  ("nul\u{0}", "nul\\u{0}"),
  ("tab\tdel\u{7F}", "tab\\u{9}del\\u{7F}"),
  ("csi\u{9B}31m", "csi\\u{9B}31m"),
  ("right\u{202E}left", "right\\u{202E}left"),
  ("line\u{2028}paragraph\u{2029}", "line\\u{2028}paragraph\\u{2029}"),
  ("\u{1B}" + String(repeating: "a", count: 100), "\\u{1B}" + String(repeating: "a", count: 100)),
]

@Test func sanitizedLinesKeepsOnlyLineFeeds() {
  for (text, expected) in escapes {
    #expect(TerminalText.sanitizedLines(text) == expected, "\(expected)")
  }
}

/// Text with nothing to escape comes back byte for byte, empty lines and a final line feed
/// included, however long it is.
@Test(arguments: [
  "",
  "\n",
  "USAGE: tool <subcommand>\n\nOPTIONS:\n  --json  Print JSON.\n",
  "Error: The value 'x' is invalid.\nUsage: tool\n  See 'tool --help' for more information.",
  "naïve café 東京 \u{1F600}",
  String(repeating: "long line ", count: 20),
])
func sanitizedLinesLeavesSafeTextAlone(text: String) {
  #expect(TerminalText.sanitizedLines(text) == text)
}
