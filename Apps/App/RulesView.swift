import AppLogic
import SwiftUI

/// The rules the extension holds: the person's own, read only, oldest first, and below them the
/// built-in rules, each with an On/Off switch and nothing else to change. Read when the page opens,
/// when the connection comes up or goes, and on Refresh. Every cell a caller could have chosen is
/// escaped in AppLogic and shown verbatim.
struct RulesView: View {
  let policy: PolicyModel
  let router: WindowRouter

  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack(alignment: .firstTextBaseline) {
        Text(
          policy.rulesProblem
            ?? (policy.connection.isConnected
              ? BuiltInWords.yoursTitle + ", oldest first. Read only."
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
      if policy.connection.isConnected, policy.rulesProblem == nil,
        let empty = EmptyState.rules(
          own: policy.rules.count, builtIn: policy.builtInGroups.flatMap(\.rows).count)
      {
        EmptyStateView(state: empty) { _ = router.perform($0) }
          .frame(maxHeight: 220)
      } else {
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
        .frame(minHeight: 120)
      }
      if policy.connection.isConnected {
        BuiltInSection(policy: policy)
      }
    }
    .padding(.top, 8)
    // Read again when the connection comes up or goes, so the page follows the toolbar.
    .task(id: policy.connection.isConnected) { await policy.refreshRules() }
  }
}

/// The "Built in" section: a lock, one plain sentence and a switch for each rule, under the
/// headings the app keeps (`BuiltInCatalog`). Switching off asks for a confirming sentence first;
/// switching on goes through the owner's Touch ID or password unless the service calls it
/// tightening, as every change a person makes does.
private struct BuiltInSection: View {
  let policy: PolicyModel
  @State private var switchingOff: BuiltInRow?

  var body: some View {
    VStack(alignment: .leading, spacing: 6) {
      Label(BuiltInWords.title, systemImage: "lock.fill")
        .font(.headline)
      Text(BuiltInWords.explainer)
        .font(.callout)
        .foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
      if policy.builtInGroups.isEmpty {
        Text(BuiltInWords.none)
          .foregroundStyle(.secondary)
      } else {
        List {
          ForEach(policy.builtInGroups) { group in
            Section(group.title) {
              ForEach(group.rows) { row in
                BuiltInRowView(row: row, disabled: policy.isChanging) { on in
                  if on {
                    Task { await policy.switchBuiltIn(row, on: true) }
                  } else {
                    switchingOff = row
                  }
                }
              }
            }
          }
        }
        .frame(minHeight: 100, maxHeight: 240)
      }
      if let outcome = policy.changeOutcome {
        DecisionLine(outcome: outcome)
      }
    }
    .confirmationDialog(
      switchingOff.map(BuiltInWords.confirmOff) ?? "",
      isPresented: Binding(
        get: { switchingOff != nil }, set: { if !$0 { switchingOff = nil } }),
      titleVisibility: .visible,
      presenting: switchingOff
    ) { row in
      Button(BuiltInWords.offButton, role: .destructive) {
        Task { await policy.switchBuiltIn(row, on: false) }
      }
      Button("Cancel", role: .cancel) {}
    } message: { _ in
      Text(BuiltInWords.offConsequence)
    }
  }
}

private struct BuiltInRowView: View {
  let row: BuiltInRow
  let disabled: Bool
  /// Called with what the person asked for; the switch itself shows the service's state, read
  /// again afterwards.
  let choose: @MainActor @Sendable (Bool) -> Void

  var body: some View {
    HStack(alignment: .firstTextBaseline, spacing: 10) {
      Image(systemName: "lock")
        .foregroundStyle(.secondary)
        .accessibilityHidden(true)
      VStack(alignment: .leading, spacing: 2) {
        Text(verbatim: row.sentence)
        Text(verbatim: "\(row.columns.program), \(row.columns.traffic)")
          .font(.caption.monospaced())
          .foregroundStyle(.secondary)
          .truncationMode(.middle)
      }
      Spacer()
      Toggle(
        isOn: Binding(get: { row.isOn }, set: choose)
      ) {
        Text(verbatim: row.sentence)
      }
      .labelsHidden()
      .disabled(disabled)
      .accessibilityValue(row.state)
    }
  }
}
