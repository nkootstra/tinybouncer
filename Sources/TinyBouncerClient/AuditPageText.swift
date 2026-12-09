import ControlAPI

extension AuditPage {
  /// What `tinybouncer audit` and the MCP server's `list_audit` say below the entries about the
  /// part of the log they come from, one line each, such as entries that cannot be read; empty
  /// when there is nothing to say. Holds no text from the service.
  package var note: String {
    guard let unreadable else { return "" }
    return unreadable == 1
      ? "1 entry in this part of the log cannot be read and is not shown.\n"
      : "\(unreadable) entries in this part of the log cannot be read and are not shown.\n"
  }
}
