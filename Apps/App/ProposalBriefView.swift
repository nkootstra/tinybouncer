import AppLogic
import SwiftUI

/// Above every tab while proposals wait: how many, the newest in short with its decisions, and
/// Show All, which goes to the Proposals tab.
struct WaitingProposalsSection: View {
  let policy: PolicyModel
  let router: WindowRouter

  var body: some View {
    let glance = ProposalGlance(policy.board)
    if let headline = glance.headline, let newest = glance.newest {
      VStack(alignment: .leading, spacing: 10) {
        HStack(alignment: .firstTextBaseline) {
          Label {
            Text(headline).font(.headline)
          } icon: {
            Image(systemName: "exclamationmark.bubble.fill").foregroundStyle(.orange)
          }
          Spacer()
          if router.tab != .proposals {
            Button("Show All") { router.show(.proposals) }
              .accessibilityHint("Opens the Proposals tab with every waiting proposal.")
          }
        }
        ProposalBriefView(brief: newest, policy: policy) {
          Task { await policy.approve(newest.id) }
        }
        if router.tab != .proposals, let decision = policy.lastDecision {
          DecisionLine(outcome: decision)
        }
      }
      .padding(12)
      .background(.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
      .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(.orange.opacity(0.35)))
      .accessibilityElement(children: .contain)
      .accessibilityLabel(headline)
    }
  }
}

/// One waiting proposal in short: what it would change, every field it acts on, who asked as the
/// extension verified it, and Reject and Approve…. A proposal of several changes, or one that
/// cannot be approved, offers Reject only and is approved from the Proposals tab.
///
/// Text a caller chose is shown only as `FieldGrid` values, never in a button, heading or
/// accessibility label.
struct ProposalBriefView: View {
  let brief: ProposalBrief
  let policy: PolicyModel
  /// Whether Approve… opens the proposal in the window, to be approved there, instead of asking
  /// for Touch ID itself: in the menu-bar popover. A proposal that cannot be approved in short
  /// then offers Show… instead, which does the same.
  var approveOpensWindow = false
  /// What Approve… does: in the window it asks for Touch ID and sends; in the popover it opens
  /// the proposal in the window.
  let approve: () -> Void

  var body: some View {
    VStack(alignment: .leading, spacing: 6) {
      Text(brief.title ?? brief.summary).font(.subheadline.weight(.semibold))
      if let limit = brief.timeLimit {
        TimeLimitLabel(limit: limit)
      }
      Text("Expires \(brief.expiresAt, format: .relative(presentation: .named)) if nobody decides.")
        .font(.callout)
        .foregroundStyle(.secondary)
      if !brief.fields.isEmpty {
        FieldGrid(fields: brief.fields)
      }
      if let note = brief.note {
        Text(note).font(.callout).fixedSize(horizontal: false, vertical: true)
      }
      Text("Requested by, as the extension verified it")
        .font(.callout)
        .foregroundStyle(.secondary)
      FieldGrid(fields: brief.verified)
      HStack {
        if !brief.canApproveHere && !approveOpensWindow {
          Text("Open it under Proposals to see every change and approve it.")
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }
        Spacer()
        if policy.deciding == brief.id { ProgressView().controlSize(.small) }
        Button("Reject") {
          Task { await policy.reject(brief.id) }
        }
        .disabled(policy.deciding != nil)
        .accessibilityLabel("Reject this proposal")
        .accessibilityHint("Closes it without changing anything.")
        if brief.canApproveHere && !approveOpensWindow {
          Button("Approve…", action: approve)
            .disabled(policy.deciding != nil)
            .accessibilityLabel("Approve this proposal")
            .accessibilityHint(
              "Asks for Touch ID or your password, then makes the change it holds."
            )
            .help("Asks for Touch ID or your password first")
        } else if approveOpensWindow {
          Button(brief.canApproveHere ? "Approve…" : "Show…", action: approve)
            .accessibilityLabel(
              brief.canApproveHere ? "Approve this proposal" : "Show this proposal"
            )
            .accessibilityHint(
              "Opens it in the Tiny Bouncer window, where approving asks for Touch ID or your"
                + " password."
            )
            .help("Opens it in the Tiny Bouncer window")
        }
      }
    }
    .accessibilityElement(children: .contain)
    .accessibilityLabel("Proposal: \(brief.summary)")
  }
}

/// How long what a proposal allows lasts, set apart so a time-limited allowance is recognised at
/// a glance.
struct TimeLimitLabel: View {
  let limit: TimeLimit

  var body: some View {
    TimelineView(.everyMinute) { context in
      Label {
        Text(limit.words(now: context.date, calendar: .autoupdatingCurrent))
          .font(.callout.weight(.semibold))
      } icon: {
        Image(systemName: "clock.badge.checkmark").foregroundStyle(.green)
      }
      .accessibilityElement(children: .combine)
      .accessibilityLabel(
        "Time-limited. \(limit.words(now: context.date, calendar: .autoupdatingCurrent))")
    }
  }
}

/// What came of the person's last decision, in the app's words.
struct DecisionLine: View {
  let outcome: DecisionOutcome

  var body: some View {
    Label(
      outcome.message,
      systemImage: outcome.succeeded ? "checkmark.circle" : "exclamationmark.triangle"
    )
    .font(.callout)
    .foregroundStyle(outcome.succeeded ? Color.secondary : Color.red)
    .fixedSize(horizontal: false, vertical: true)
  }
}
