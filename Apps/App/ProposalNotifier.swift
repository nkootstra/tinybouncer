import AppKit
import AppLogic
import Foundation
@preconcurrency import UserNotifications

/// Posts a system notification for each new proposal (`ProposalNotice`) while the window is not
/// in front, and opens the window on that proposal when one is clicked. It asks for permission
/// the first time it has something to say, never at launch. Local notifications need no
/// entitlement, the sandbox included; a person who declines gets none, and the window, the Dock
/// badge and the menu-bar item still show what waits. A notice carries no action: approving
/// needs Touch ID or the password in the app.
@MainActor
final class ProposalNotifier: NSObject, UNUserNotificationCenterDelegate {
  private nonisolated static let proposalKey = "proposal"
  private let router: WindowRouter

  init(router: WindowRouter) {
    self.router = router
    super.init()
  }

  /// Becomes the notification center's delegate; called before launching finishes, so a click
  /// that launched the app is delivered.
  func register() {
    UNUserNotificationCenter.current().delegate = self
  }

  /// Whether the window is in front, where the person sees new proposals without a notice.
  private var windowIsInFront: Bool {
    NSApp.isActive && NSApp.keyWindow.map { !($0 is NSPanel) } == true
  }

  /// Posts `notices`, unless the window is in front; asks for permission first if never asked.
  func post(_ notices: [ProposalNotice]) {
    guard !notices.isEmpty, !windowIsInFront else { return }
    let center = UNUserNotificationCenter.current()
    Task {
      let settings = await center.notificationSettings()
      switch settings.authorizationStatus {
      case .notDetermined:
        guard (try? await center.requestAuthorization(options: [.alert, .sound])) == true
        else { return }
      case .authorized, .provisional, .ephemeral:
        break
      case .denied:
        return
      @unknown default:
        return
      }
      for notice in notices {
        let content = UNMutableNotificationContent()
        content.title = notice.title
        content.body = notice.body
        content.sound = .default
        if let id = notice.proposalID {
          content.userInfo = [Self.proposalKey: id.uuidString]
        }
        let request = UNNotificationRequest(
          identifier: notice.proposalID?.uuidString ?? UUID().uuidString, content: content,
          trigger: nil)
        try? await center.add(request)
      }
    }
  }

  nonisolated func userNotificationCenter(
    _ center: UNUserNotificationCenter, willPresent notification: UNNotification
  ) async -> UNNotificationPresentationOptions {
    [.banner, .sound]
  }

  /// A click opens the window on the proposal, or on the Proposals tab for a notice about
  /// several.
  nonisolated func userNotificationCenter(
    _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse
  ) async {
    let id = (response.notification.request.content.userInfo[Self.proposalKey] as? String)
      .flatMap(UUID.init(uuidString:))
    await MainActor.run {
      router.present(.proposals, focus: id)
    }
  }
}
