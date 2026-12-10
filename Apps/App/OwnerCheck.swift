import Foundation
import LocalAuthentication

/// Asks macOS to confirm that the Mac's owner is at it before the app sends something that can
/// widen access (`PersonAction.requiresPresence`): Touch ID, or the account password where there
/// is no Touch ID or the person chooses it (`deviceOwnerAuthentication`; Apple's documentation
/// also lets a paired Apple Watch satisfy it, which has not been tried). The SDK's headers name
/// no entitlement for it; that the prompt appears from this sandboxed app has not been tried on a
/// Mac yet, and if it cannot, the check fails closed and nothing is approved.
///
/// It gates this app's own buttons, nothing more. It does not prove a person to the extension,
/// which trusts every `admin` connection; only code signed as this app by the same team gets one.
enum OwnerCheck {
  /// True only when the owner confirmed. Fails closed: a Mac that cannot evaluate the policy, a
  /// cancel, a failed attempt or any other error is false. A fresh context each time, so an
  /// earlier success is never reused for a later decision.
  ///
  /// - Parameter reason: The app's own words, never a caller's; macOS shows it as the end of
  ///   "“Tiny Bouncer” is trying to …".
  nonisolated static func confirm(_ reason: String) async -> Bool {
    let context = LAContext()
    var problem: NSError?
    guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &problem) else {
      return false
    }
    do {
      return try await context.evaluatePolicy(
        .deviceOwnerAuthentication, localizedReason: reason)
    } catch {
      return false
    }
  }
}
