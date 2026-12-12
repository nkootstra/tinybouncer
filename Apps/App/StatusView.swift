import AppLogic
import SwiftUI

/// What the extension reports about the policy: the connection, any problem in plain words with
/// what the person can do, the filter and mode, and the switch for agent access. Read when the page
/// opens, on Refresh, and while the app runs (`PolicyModel.startWatching`).
struct StatusView: View {
  let policy: PolicyModel
  let router: WindowRouter
  let showingSetup: Bool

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
      if policy.status == nil,
        let empty = EmptyState.overview(
          policy.connectionWords, state: policy.connection, showingSetup: showingSetup)
      {
        EmptyStateView(state: empty) { action in
          if action == .refresh {
            Task { await policy.refresh() }
          } else {
            _ = router.perform(action)
          }
        }
      } else {
        Form {
          Section("Connection") {
            ConnectionLine(state: policy.connection, words: policy.connectionWords)
          }
          if let status = policy.status {
            let summary = StatusSummary(status)
            ForEach(summary.problems, id: \.self) { problem in
              Section {
                ProblemView(problem: problem)
              }
            }
            Section("Policy") {
              // One row per field, so a value that wraps grows its own row. The values are the
              // app's own words (the profile is a name the person chose, escaped already), so they
              // use the system font, not the monospaced one of `FieldGrid`.
              ForEach(Array(summary.fields.enumerated()), id: \.offset) { _, field in
                LabeledContent(field.label) {
                  Text(verbatim: field.value)
                    .multilineTextAlignment(.trailing)
                    .textSelection(.enabled)
                }
              }
            }
            AgentAccessSection(
              policy: policy, state: AgentAccessState(status), narrowAllow: NarrowAllowState(status)
            )
          }
        }
        .formStyle(.grouped)
      }
    }
    .onAppear { policy.lookNow() }
  }
}

/// Something wrong with the policy: what, what it means, and what the person can do.
struct ProblemView: View {
  let problem: StatusProblem

  var body: some View {
    VStack(alignment: .leading, spacing: 6) {
      Label(problem.title, systemImage: "exclamationmark.triangle.fill")
        .symbolRenderingMode(.multicolor)
        .font(.headline)
      Text(problem.meaning)
        .fixedSize(horizontal: false, vertical: true)
      Text(problem.remedy)
        .foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
    }
    .padding(.vertical, 2)
    .accessibilityElement(children: .combine)
  }
}

/// The agent access switch, in Overview and the menu-bar item. It shows what the service
/// last reported, never what was clicked, so a cancelled Touch ID prompt leaves it off.
struct AgentAccessToggle: View {
  let policy: PolicyModel
  let state: AgentAccessState

  var body: some View {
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
  }
}

/// The switch for narrow allows by agents, in Overview and the menu-bar item. Like agent
/// access it shows what the service last reported, and turning it on asks for Touch ID or the
/// password first.
struct NarrowAllowToggle: View {
  let policy: PolicyModel
  let state: NarrowAllowState

  var body: some View {
    Toggle(
      isOn: Binding(
        get: { state.isOn },
        set: { on in Task { await policy.setNarrowAllow(on: on) } })
    ) {
      VStack(alignment: .leading, spacing: 2) {
        Text("Agents may allow narrowly")
        Text(state.sentence)
          .font(.callout)
          .foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
    .disabled(!state.canSwitch || policy.isSwitchingNarrowAllow)
    .accessibilityHint(
      state.isOn
        ? "Turns it off at once." : "Asks for Touch ID or your password, then turns it on.")
  }
}

/// The agent access switch with what came of its last use.
private struct AgentAccessSection: View {
  let policy: PolicyModel
  let state: AgentAccessState
  let narrowAllow: NarrowAllowState

  var body: some View {
    Section {
      AgentAccessToggle(policy: policy, state: state)
      if let outcome = policy.agentAccessOutcome {
        Label(
          outcome.message,
          systemImage: outcome.succeeded ? "checkmark.circle" : "exclamationmark.triangle"
        )
        .font(.callout)
        .foregroundStyle(outcome.succeeded ? Color.secondary : Color.red)
      }
      NarrowAllowToggle(policy: policy, state: narrowAllow)
      if let outcome = policy.narrowAllowOutcome {
        Label(
          outcome.message,
          systemImage: outcome.succeeded ? "checkmark.circle" : "exclamationmark.triangle"
        )
        .font(.callout)
        .foregroundStyle(outcome.succeeded ? Color.secondary : Color.red)
      }
    } footer: {
      Text("Turning either on asks for Touch ID or your password first; turning it off does not.")
        .font(.footnote)
        .foregroundStyle(.secondary)
    }
  }
}
