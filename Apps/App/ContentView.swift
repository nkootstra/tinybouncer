import SwiftUI

struct ContentView: View {
  let controller: FilterController
  let flows: RecentFlowsModel

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text(
        "Development build. The filter drops connections to example.com and allows everything else."
      )
      .fixedSize(horizontal: false, vertical: true)

      HStack {
        Button("Install filter") { controller.install() }
        Button("Remove filter") { controller.removeFilter() }
        Button("Uninstall extension") { controller.uninstall() }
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

      VStack(alignment: .leading, spacing: 4) {
        Text("Extension: \(controller.extensionState)")
        if controller.awaitsApproval {
          Button("Open Login Items & Extensions") { controller.openApprovalSettings() }
        }
        Text("Filter: \(controller.filterState)")
        if controller.filterState == "On" && !controller.awaitsConfirmation {
          Text("The filter stays on, also when this app is closed, until you click Remove filter.")
        }
        if let result = controller.lastResult {
          Text(result)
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
