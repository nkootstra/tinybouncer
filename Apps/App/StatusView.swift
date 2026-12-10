import AppLogic
import SwiftUI

/// What the extension reports about the policy, and the switch for agent access. Read when the
/// tab opens, on Refresh, and every `ProposalsView.interval` while it is open.
struct StatusView: View {
  let policy: PolicyModel

  var body: some View {
    VStack(alignment: .leading, spacing: 0) {
      HStack(alignment: .firstTextBaseline) {
        Text("What the extension reports, and who may use it.")
          .foregroundStyle(.secondary)
        Spacer()
        Button {
          Task { await policy.refresh() }
        } label: {
          Label("Refresh", systemImage: "arrow.clockwise")
        }
        .disabled(policy.isRefreshing)
      }
      .padding(.top, 8)
      Form {
        Section("Connection") {
          ConnectionLine(state: policy.connection)
        }
        if let status = policy.status {
          AgentAccessSection(policy: policy, state: AgentAccessState(status))
        }
      }
      .formStyle(.grouped)
    }
    .task {
      while !Task.isCancelled {
        await policy.refresh()
        try? await Task.sleep(for: ProposalsView.interval)
      }
    }
  }
}

/// The agent access switch. It shows what the service last reported, never what was clicked, so
/// a cancelled Touch ID prompt leaves it off.
private struct AgentAccessSection: View {
  let policy: PolicyModel
  let state: AgentAccessState

  var body: some View {
    Section {
      Toggle(
        isOn: Binding(
          get: { state.isOn },
          set: { on in Task { await policy.setAgentAccess(on: on) } })
      ) {
        VStack(alignment: .leading, spacing: 2) {
          Text("Agent access")
          Text(state.sentence)
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }
      }
      .disabled(!state.canSwitch || policy.isSwitchingAgentAccess)
      .accessibilityHint(
        state.isOn
          ? "Turns it off at once." : "Asks for Touch ID or your password, then turns it on.")
      if let outcome = policy.agentAccessOutcome {
        Label(
          outcome.message,
          systemImage: outcome.succeeded ? "checkmark.circle" : "exclamationmark.triangle"
        )
        .font(.callout)
        .foregroundStyle(outcome.succeeded ? Color.secondary : Color.red)
      }
    } footer: {
      Text("Turning it on asks for Touch ID or your password first; turning it off does not.")
        .font(.footnote)
        .foregroundStyle(.secondary)
    }
  }
}
