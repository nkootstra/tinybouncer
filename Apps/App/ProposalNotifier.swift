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
  private nonisolated static let allowRuleKey = "allowRule"
  private nonisolated static let allowRevisionKey = "allowRevision"
  private nonisolated static let allowCategory = "agentAllow"
  private nonisolated static let undoAction = "undo"
  private let router: WindowRouter
  /// Removes the narrow allow a notification's Undo names: rule and revision.
  var undo: (@MainActor (UUID, Int) -> Void)?

  init(router: WindowRouter) {
    self.router = router
    super.init()
  }

  /// Becomes the notification center's delegate; called before launching finishes, so a click
  /// that launched the app is delivered.
  func register() {
    let center = UNUserNotificationCenter.current()
    center.delegate = self
    // Undo removes a rule, which only takes traffic away, so it asks for no authentication.
    center.setNotificationCategories([
      UNNotificationCategory(
        identifier: Self.allowCategory,
        actions: [UNNotificationAction(identifier: Self.undoAction, title: "Undo", options: [])],
        intentIdentifiers: [])
    ])
  }

  /// Posts a notice for each narrow allow an agent made without asking, whatever is in front: a
  /// person did not approve it, and the window does not list it. Asks for permission first if
  /// never asked.
  func post(_ notices: [AgentAllowNotice]) {
    guard !notices.isEmpty else { return }
    let center = UNUserNotificationCenter.current()
    Task {
      guard await Self.mayPost(center) else { return }
      for notice in notices {
        let content = UNMutableNotificationContent()
        content.title = notice.title
        content.body = notice.body
        content.sound = .default
        if let rule = notice.rule, let revision = notice.revision {
          content.categoryIdentifier = Self.allowCategory
          content.userInfo = [
            Self.allowRuleKey: rule.uuidString, Self.allowRevisionKey: revision,
          ]
        }
        try? await center.add(
          UNNotificationRequest(
            identifier: notice.rule?.uuidString ?? UUID().uuidString, content: content,
            trigger: nil))
      }
    }
  }

  private nonisolated static func mayPost(_ center: UNUserNotificationCenter) async -> Bool {
    switch await center.notificationSettings().authorizationStatus {
    case .notDetermined:
      return (try? await center.requestAuthorization(options: [.alert, .sound])) == true
    case .authorized, .provisional, .ephemeral:
      return true
    case .denied:
      return false
    @unknown default:
      return false
    }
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
      guard await Self.mayPost(center) else { return }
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

  /// Posts a notice for each new connection alert, for when the panel cannot be seen. Asks for
  /// permission first if never asked. A click opens the window; the alert is answered in the
  /// panel, never from a notice.
  func post(_ notices: [AlertNotice]) {
    guard !notices.isEmpty else { return }
    let center = UNUserNotificationCenter.current()
    Task {
      guard await Self.mayPost(center) else { return }
      for notice in notices {
        let content = UNMutableNotificationContent()
        content.title = notice.title
        content.body = notice.body
        content.sound = .default
        try? await center.add(
          UNNotificationRequest(
            identifier: notice.alertID?.uuidString ?? UUID().uuidString, content: content,
            trigger: nil))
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
    let info = response.notification.request.content.userInfo
    let id = (info[Self.proposalKey] as? String).flatMap(UUID.init(uuidString:))
    let allow = (info[Self.allowRuleKey] as? String).flatMap(UUID.init(uuidString:))
    let revision = info[Self.allowRevisionKey] as? Int
    await MainActor.run {
      if response.actionIdentifier == Self.undoAction, let allow, let revision {
        undo?(allow, revision)
      } else if allow != nil {
        router.present()
      } else {
        router.present(.proposals, focus: id)
      }
    }
  }
}
