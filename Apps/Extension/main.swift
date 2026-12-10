import Foundation
import NetworkExtension

// The system starts this process and asks it for the providers its Info.plist names under
// NetworkExtension > NEProviderClasses.
NEProvider.startSystemExtensionMode()
// Serves the recent flows to the app and the Control API, from the policy service `ServiceHost`
// starts making in the background now, to the app and the embedded tools; held here for the life
// of the process.
let flowLog = FlowLogListener.start(host: .shared)
dispatchMain()
