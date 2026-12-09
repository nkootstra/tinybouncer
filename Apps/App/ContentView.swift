import SwiftUI

struct ContentView: View {
  let controller: FilterController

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
        Text("Filter: \(controller.filterState)")
        if let result = controller.lastResult {
          Text(result)
        }
        if let error = controller.lastError {
          Text("Last error: \(error)")
            .foregroundStyle(.red)
        }
      }
      .textSelection(.enabled)
      .fixedSize(horizontal: false, vertical: true)
    }
    .padding(20)
    .frame(width: 480, alignment: .leading)
  }
}
