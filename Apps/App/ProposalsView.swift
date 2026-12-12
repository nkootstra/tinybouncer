import AppLogic
import SwiftUI

/// The changes waiting for a person, newest first, each with everything needed to decide it, and
/// the latest resolved ones below. Read when the page opens, on Refresh, and while the app runs
/// at the waits `PollingSchedule` gives (`PolicyModel.startWatching`).
///
/// Text a caller chose is shown only as `DetailField` values and the reason, escaped in AppLogic,
/// set in a monospaced font apart from the app's own words, and never in a button, title or
/// accessibility label.
struct ProposalsView: View {
  let policy: PolicyModel
  /// Its `focus` is the proposal brought into view and outlined, such as one a notification or
  /// the menu-bar item asked for.
  let router: WindowRouter

  /// Brings the proposal the router asked for into view, once it is listed.
  private func scroll(_ reader: ScrollViewProxy) {
    guard let focus = router.focus,
      policy.board?.pending.contains(where: { $0.id == focus }) == true
    else { return }
    withAnimation { reader.scrollTo(focus, anchor: .top) }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack(alignment: .firstTextBaseline) {
        Text("Changes that agents and tools asked for and a person has to decide.")
          .foregroundStyle(.secondary)
        Spacer()
        Button {
          Task { await policy.refreshProposals() }
        } label: {
          Label("Refresh", systemImage: "arrow.clockwise")
        }
        .disabled(policy.isReadingProposals)
      }
      // Approving is refused while the saved policy is not read; say so before anyone tries.
      if let summary = policy.status.map(StatusSummary.init), summary.isDegraded,
        let problem = summary.problems.first
      {
        ProblemView(problem: problem)
      }
      if let decision = policy.lastDecision {
        Label(
          decision.message,
          systemImage: decision.succeeded ? "checkmark.circle" : "exclamationmark.triangle"
        )
        .foregroundStyle(decision.succeeded ? Color.secondary : Color.red)
      }
      content
    }
    .padding(.top, 8)
    .onAppear { policy.lookNow() }
  }

  @ViewBuilder private var content: some View {
    if let board = policy.board {
      ScrollViewReader { reader in
        ScrollView {
          LazyVStack(alignment: .leading, spacing: 14) {
            if board.pending.isEmpty {
              EmptyStateView(
                state: EmptyState.requests(
                  agentAccessOn: policy.status.map { AgentAccessState($0).isOn },
                  lastResolved: board.resolved.max {
                    ($0.resolvedAt ?? .distantPast) < ($1.resolvedAt ?? .distantPast)
                  }, mcpAvailable: MCPCopy.available)
              ) { _ = router.perform($0) }
            }
            ForEach(board.pending) { card in
              ProposalCardView(card: card, policy: policy)
                .id(card.id)
                .overlay {
                  if router.focus == card.id {
                    RoundedRectangle(cornerRadius: 8).strokeBorder(Color.accentColor, lineWidth: 2)
                      .accessibilityHidden(true)
                  }
                }
            }
            if !board.resolved.isEmpty {
              DisclosureGroup("Resolved (\(board.resolved.count))") {
                ForEach(board.resolved) { card in
                  ResolvedRow(card: card)
                }
              }
            }
          }
          .padding(.vertical, 4)
        }
        .onAppear { scroll(reader) }
        .onChange(of: router.focus) { scroll(reader) }
        .onChange(of: board) { scroll(reader) }
      }
    } else if let problem = policy.boardProblem {
      ContentUnavailableView(
        "Proposals Not Read", systemImage: "exclamationmark.triangle",
        description: Text(problem))
    } else if policy.connection.isConnected || policy.connectionWords.isConnecting {
      ProgressView("Reading proposals…")
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    } else {
      ContentUnavailableView(
        policy.connectionWords.headline, systemImage: "bolt.horizontal.circle",
        description: Text(policy.connectionWords.detail ?? ""))
    }
  }
}

/// One waiting proposal: what it would change, who asked and how sure that is, when, its effect,
/// the requester's reason, and the decisions.
private struct ProposalCardView: View {
  let card: ProposalCard
  let policy: PolicyModel
  @State private var confirming = false

  var body: some View {
    GroupBox {
      VStack(alignment: .leading, spacing: 12) {
        HStack(alignment: .firstTextBaseline) {
          Text(card.summary).font(.headline)
          Spacer()
          Text("Asked \(card.createdAt, format: .dateTime.day().month().hour().minute())")
            .foregroundStyle(.secondary)
        }
        if let limit = card.timeLimit {
          TimeLimitLabel(limit: limit)
        }
        Text(
          "Expires \(card.expiresAt, format: .relative(presentation: .named)) if nobody decides."
        )
        .font(.callout)
        .foregroundStyle(.secondary)

        ForEach(Array(card.changes.enumerated()), id: \.offset) { index, change in
          VStack(alignment: .leading, spacing: 4) {
            Text(card.changes.count > 1 ? "\(index + 1). \(change.title)" : change.title)
              .fontWeight(.semibold)
            FieldGrid(fields: change.fields)
            if let note = change.note {
              Text(note).font(.callout).fixedSize(horizontal: false, vertical: true)
            }
          }
        }

        Label(card.effect, systemImage: "arrow.up.forward.circle")
          .font(.callout)
          .fixedSize(horizontal: false, vertical: true)

        Divider()
        RequesterSection(card: card)

        if let reason = card.reason {
          VStack(alignment: .leading, spacing: 4) {
            Text("Reason given by the requester, in its own words; nothing checks it:")
              .font(.callout)
              .foregroundStyle(.secondary)
            UntrustedBlock(text: reason)
          }
        }

        Divider()
        DecisionBar(card: card, policy: policy, onApprove: { confirming = true })
      }
      .padding(6)
    }
    .sheet(isPresented: $confirming) {
      ApprovalSheet(card: card, policy: policy)
    }
    .accessibilityElement(children: .contain)
    .accessibilityLabel("Proposal: \(card.summary)")
  }
}

/// Who asked, in two parts kept apart: what the extension verified, and what the requester only
/// claimed about itself.
private struct RequesterSection: View {
  let card: ProposalCard

  var body: some View {
    VStack(alignment: .leading, spacing: 6) {
      Text("Requested by, as the extension verified it").font(.subheadline.weight(.semibold))
      FieldGrid(fields: card.verified)
      if let note = card.auditNote {
        Text(note).font(.footnote).foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
      }
      Text("Claimed by the requester, not checked").font(.subheadline.weight(.semibold))
      if card.claimed.isEmpty {
        Text(card.auditNote == nil ? "Nothing." : "Not known.")
          .foregroundStyle(.secondary)
      } else {
        FieldGrid(fields: card.claimed)
      }
    }
  }
}

/// Approve and Reject for one proposal. The labels are the app's own words only.
private struct DecisionBar: View {
  let card: ProposalCard
  let policy: PolicyModel
  let onApprove: () -> Void

  var body: some View {
    HStack {
      if let blocked = card.approvalBlocked {
        Text(blocked).font(.callout).foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
      }
      Spacer()
      if policy.deciding == card.id { ProgressView().controlSize(.small) }
      Button("Reject") {
        Task { await policy.reject(card.id) }
      }
      .disabled(policy.deciding != nil)
      .accessibilityLabel("Reject this proposal")
      .accessibilityHint("Closes it without changing anything.")
      Button("Approve…", action: onApprove)
        .disabled(policy.deciding != nil || card.approvalBlocked != nil)
        .accessibilityLabel("Approve this proposal")
        .accessibilityHint("Shows what approving allows, then asks for Touch ID or your password.")
        .help("Shows what approving allows, then asks for Touch ID or your password")
    }
  }
}

/// What approving would allow, before Touch ID: the checklist, the outcome in one sentence, and
/// Approve… (which then asks for Touch ID or the password and sends the one call) or Cancel.
/// Every line is decided in `ApprovalChecks`; text a caller chose is escaped there.
private struct ApprovalSheet: View {
  let card: ProposalCard
  let policy: PolicyModel
  @Environment(\.dismiss) private var dismiss

  var body: some View {
    let now = Date()
    VStack(alignment: .leading, spacing: 14) {
      Text("Approve this proposal?").font(.title3.weight(.semibold))
      VStack(alignment: .leading, spacing: 6) {
        ForEach(Array(card.approval.lines(now: now).enumerated()), id: \.offset) { _, line in
          Label {
            Text(verbatim: line.text).fixedSize(horizontal: false, vertical: true)
          } icon: {
            switch line.level {
            case .check:
              Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
            case .caution:
              Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
            }
          }
          .accessibilityElement(children: .combine)
          .accessibilityLabel((line.level == .check ? "Fine: " : "Caution: ") + line.text)
        }
      }
      if let outcome = card.approval.outcome(now: now) {
        Text(verbatim: outcome)
          .font(.callout.weight(.semibold))
          .fixedSize(horizontal: false, vertical: true)
          .frame(maxWidth: .infinity, alignment: .leading)
          .padding(8)
          .background(.quaternary, in: RoundedRectangle(cornerRadius: 6))
      }
      HStack {
        Spacer()
        Button("Cancel", role: .cancel) { dismiss() }
          .keyboardShortcut(.cancelAction)
        Button("Approve…") {
          dismiss()
          Task { await policy.approve(card.id) }
        }
        .keyboardShortcut(.defaultAction)
        .accessibilityHint("Asks for Touch ID or your password, then makes every change.")
      }
    }
    .padding(20)
    .frame(width: 460)
  }
}

/// A resolved proposal in one line: what it held and how it ended.
private struct ResolvedRow: View {
  let card: ProposalCard

  var body: some View {
    VStack(alignment: .leading, spacing: 2) {
      Text(card.summary + ": " + card.status)
      FieldGrid(fields: card.resolved)
    }
    .padding(.vertical, 4)
    .accessibilityElement(children: .combine)
  }
}

/// Labelled values: the label in the app's words, the value, which may be text a caller chose,
/// escaped already, in a monospaced font so it never reads as the app's own wording.
struct FieldGrid: View {
  let fields: [DetailField]

  var body: some View {
    Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 10, verticalSpacing: 3) {
      ForEach(Array(fields.enumerated()), id: \.offset) { _, field in
        GridRow {
          Text(field.label)
            .foregroundStyle(.secondary)
            .gridColumnAlignment(.trailing)
          Text(verbatim: field.value)
            .font(.callout.monospaced())
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
      }
    }
  }
}

/// Text a caller chose, escaped already, in a box of its own so it stands apart from the app's
/// wording.
struct UntrustedBlock: View {
  let text: String

  var body: some View {
    Text(verbatim: text)
      .font(.callout.monospaced())
      .textSelection(.enabled)
      .fixedSize(horizontal: false, vertical: true)
      .frame(maxWidth: .infinity, alignment: .leading)
      .padding(8)
      .background(.quaternary, in: RoundedRectangle(cornerRadius: 6))
  }
}
