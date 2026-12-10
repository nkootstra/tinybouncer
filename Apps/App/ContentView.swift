import AppLogic
import SwiftUI

struct ContentView: View {
  let controller: FilterController
  let flows: RecentFlowsModel
  @State private var confirmsUninstall = false

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text(
        "Development build. The filter drops connections to example.com and allows everything else."
      )
      .fixedSize(horizontal: false, vertical: true)

      if !controller.location.canActivate {
        GroupBox {
          VStack(alignment: .leading, spacing: 8) {
            Text(AppLocation.elsewhereSentence)
              .fixedSize(horizontal: false, vertical: true)
            Button("Show in Finder") { controller.showInFinder() }
          }
          .frame(maxWidth: .infinity, alignment: .leading)
        }
      }

      HStack {
        Button("Install filter") { controller.install() }
          .disabled(!controller.location.canActivate)
        Button("Remove filter") { controller.removeFilter() }
        Button("Uninstall Tiny Bouncer…") { confirmsUninstall = true }
          .disabled(controller.uninstalling.isRunning)
      }
      .confirmationDialog("Uninstall Tiny Bouncer?", isPresented: $confirmsUninstall) {
        Button("Uninstall", role: .destructive) { controller.uninstall() }
      } message: {
        Text(
          "This removes the filter, so the network is unfiltered at once, and then the system"
            + " extension. Afterwards you can move the app to the Trash.")
      }

      if let seconds = controller.secondsLeft {
        GroupBox {
          VStack(alignment: .leading, spacing: 8) {
            Text("The filter is on. If other sites still load, keep it.")
            Text("It will be removed in \(seconds) seconds.")
              .monospacedDigit()
            Button("Keep filter") { controller.keep() }
              .keyboardShortcut(.defaultAction)
          }
          .frame(maxWidth: .infinity, alignment: .leading)
        }
      }

      Divider()

      SetupStepsView(progress: controller.progress)
      if controller.awaitsApproval {
        Button("Open Login Items & Extensions") { controller.openApprovalSettings() }
      }
      if controller.progress.offersTryAgain {
        Button("Try again") { controller.tryAgain() }
      }

      VStack(alignment: .leading, spacing: 4) {
        if controller.filterState == .on && !controller.awaitsConfirmation {
          Text("The filter stays on, also when this app is closed, until you click Remove filter.")
        }
        if let check = controller.networkCheck.sentence {
          Text(check)
        }
        if let result = controller.lastResult {
          Text(result)
        }
        if let uninstall = controller.uninstalling.sentence {
          Text(uninstall)
        }
        ForEach(Array(controller.errors.messages.enumerated()), id: \.offset) { _, message in
          Text(message)
            .foregroundStyle(.red)
        }
      }
      .textSelection(.enabled)
      .fixedSize(horizontal: false, vertical: true)

      Divider()

      RecentFlowsView(flows: flows)
    }
    .padding(20)
    .frame(width: 640, alignment: .leading)
  }
}

/// The first-run steps, one line each with its status, and a sentence under the one that needs it.
struct SetupStepsView: View {
  let progress: SetupProgress

  var body: some View {
    VStack(alignment: .leading, spacing: 6) {
      ForEach(progress.steps, id: \.title) { step in
        HStack(alignment: .firstTextBaseline, spacing: 8) {
          Image(systemName: Self.symbol(step.status))
            .foregroundStyle(Self.color(step.status))
            .accessibilityLabel(Self.label(step.status))
          VStack(alignment: .leading, spacing: 2) {
            Text(step.title)
              .fontWeight(step.status == .current ? .semibold : .regular)
            if let detail = step.detail {
              Text(detail)
                .font(.callout)
                .foregroundStyle(.secondary)
            }
          }
        }
      }
    }
    .textSelection(.enabled)
    .fixedSize(horizontal: false, vertical: true)
  }

  private static func symbol(_ status: SetupProgress.Status) -> String {
    switch status {
    case .pending: "circle"
    case .current: "arrow.right.circle.fill"
    case .done: "checkmark.circle.fill"
    case .failed: "xmark.circle.fill"
    }
  }

  private static func color(_ status: SetupProgress.Status) -> Color {
    switch status {
    case .pending: .secondary
    case .current: .accentColor
    case .done: .green
    case .failed: .red
    }
  }

  private static func label(_ status: SetupProgress.Status) -> String {
    switch status {
    case .pending: "Not yet"
    case .current: "Now"
    case .done: "Done"
    case .failed: "Failed"
    }
  }
}

/// The extension's recent flows, newest first, read only; fetched when Refresh is clicked.
struct RecentFlowsView: View {
  let flows: RecentFlowsModel

  var body: some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack {
        Text("Recent flows").font(.headline)
        Spacer()
        Button("Refresh") { flows.refresh() }
          .disabled(flows.isRefreshing)
      }
      if let message = flows.message {
        Text(message)
          .fixedSize(horizontal: false, vertical: true)
      }
      ForEach(flows.counters, id: \.self) { line in
        Text(line).font(.callout.monospaced())
      }
      if !flows.rows.isEmpty {
        ScrollView {
          LazyVStack(alignment: .leading, spacing: 4) {
            ForEach(flows.rows) { row in
              HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(row.time, format: .dateTime.hour().minute().second())
                  .monospacedDigit()
                Text(row.line)
              }
              .font(.caption.monospaced())
            }
          }
          .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(height: 240)
      }
    }
    .textSelection(.enabled)
  }
}
