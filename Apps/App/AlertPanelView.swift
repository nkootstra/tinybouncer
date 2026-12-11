import AppLogic
import ControlAPI
import SwiftUI
import TinyBouncerCore

/// What the alert panel shows: who wants to reach what, what the person may pick, and Deny and
/// Allow. Everything a program chose is escaped (`AlertCard`); the buttons ignore input for the
/// first second each alert is shown; no button is the default, so Return answers nothing.
struct AlertPanelView: View {
  let model: AlertModel

  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      if let card = model.queue.current, let selection = model.selection {
        header(card)
        details(card)
        if card.canAnswer { choices(card, selection) }
        buttons(selection)
        if let outcome = model.outcome, !outcome.succeeded {
          Text(outcome.message).font(.caption).foregroundStyle(.secondary)
        }
      }
    }
    .padding(14)
    .frame(width: 380)
  }

  private func header(_ card: AlertCard) -> some View {
    VStack(alignment: .leading, spacing: 2) {
      Text(card.headline).font(.headline)
      Text(card.waiting).font(.subheadline).foregroundStyle(.secondary)
      if let queued = model.queue.queueWords {
        Text(queued).font(.caption).foregroundStyle(.secondary)
      }
    }
  }

  private func details(_ card: AlertCard) -> some View {
    VStack(alignment: .leading, spacing: 3) {
      ForEach(
        card.programFields + [card.host, card.port, card.networkProtocol] + card.issues, id: \.self
      ) {
        field in
        HStack(alignment: .firstTextBaseline) {
          Text(field.label).foregroundStyle(.secondary).frame(width: 80, alignment: .leading)
          Text(field.value).textSelection(.enabled).lineLimit(3).truncationMode(.middle)
        }
        .font(.callout)
      }
    }
  }

  private func choices(_ card: AlertCard, _ selection: AlertSelection) -> some View {
    let choices = selection.choices
    return VStack(alignment: .leading, spacing: 6) {
      Picker(
        "Server", selection: Binding(get: { selection.server }, set: { model.set(server: $0) })
      ) {
        ForEach(choices.servers, id: \.self) {
          Text(AlertWords.server($0, choices: choices)).tag($0)
        }
      }
      if choices.ports.count > 1 {
        Picker("Port", selection: Binding(get: { selection.port }, set: { model.set(port: $0) })) {
          ForEach(choices.ports, id: \.self) {
            Text(AlertWords.port($0, alert: card.alert)).tag($0)
          }
        }
      }
      if choices.durations.count > 1 {
        Picker(
          "For", selection: Binding(get: { selection.duration }, set: { model.set(duration: $0) })
        ) {
          ForEach(choices.durations, id: \.self) { Text(AlertWords.duration($0)).tag($0) }
        }
      }
    }
    .pickerStyle(.menu)
    .disabled(!model.buttonsEnabled || model.isAnswering)
  }

  private func buttons(_ selection: AlertSelection) -> some View {
    var allowing = selection
    allowing.set(verdict: .allow)
    return VStack(alignment: .leading, spacing: 6) {
      HStack {
        Button("Deny") { model.answer(.deny) }
        Button("Allow") { model.answer(.allow) }
        Spacer()
        if model.isAnswering { ProgressView().controlSize(.small) }
      }
      .disabled(!model.buttonsEnabled || model.isAnswering || !selection.canSend)
      if allowing.needsPresence {
        Text("Allowing this asks for Touch ID or your password.")
          .font(.caption).foregroundStyle(.secondary)
      }
    }
  }
}
