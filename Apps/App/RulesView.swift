import AppLogic
import SwiftUI

/// The rules the extension holds, read only, oldest first: what is in force. Read when the tab
/// opens, when the connection comes up or goes, and on Refresh. Every cell a caller could have
/// chosen is escaped in AppLogic and shown verbatim.
struct RulesView: View {
  let policy: PolicyModel

  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack(alignment: .firstTextBaseline) {
        Text(
          policy.rulesProblem
            ?? (policy.connection.isConnected
              ? "The rules the extension holds, oldest first. Read only."
              : policy.connectionWords.headline)
        )
        .foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
        Spacer()
        Button {
          Task { await policy.refreshRules() }
        } label: {
          Label("Refresh", systemImage: "arrow.clockwise")
        }
      }
      Table(policy.rules) {
        TableColumn("Action") { Text(verbatim: $0.action) }
          .width(min: 60, ideal: 80, max: 110)
        // Cut in the middle when narrow, so a path's file name and a host's domain stay in sight.
        TableColumn("Program") {
          Text(verbatim: $0.program).font(.callout.monospaced()).truncationMode(.middle)
        }
        .width(min: 140, ideal: 220)
        TableColumn("Remote") {
          Text(verbatim: $0.remote).font(.callout.monospaced()).truncationMode(.middle)
        }
        .width(min: 100, ideal: 160)
        TableColumn("Traffic") { Text(verbatim: $0.traffic) }
          .width(min: 100, ideal: 150)
        TableColumn("Lasts") { Text(verbatim: $0.lasts) }
          .width(min: 70, ideal: 100)
        TableColumn("State") { Text(verbatim: $0.state) }
          .width(min: 40, ideal: 70)
        TableColumn("Notes") { Text(verbatim: $0.notes).font(.callout.monospaced()) }
          .width(min: 80, ideal: 160)
      }
    }
    .padding(.top, 8)
    // Read again when the connection comes up or goes, so the tab follows the header.
    .task(id: policy.connection.isConnected) { await policy.refreshRules() }
  }
}
