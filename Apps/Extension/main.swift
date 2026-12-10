import Foundation
import NetworkExtension

// The system starts this process and asks it for the providers its Info.plist names under
// NetworkExtension > NEProviderClasses.
NEProvider.startSystemExtensionMode()
// Serves the recent flows to the app; held here for the life of the process.
let flowLog = FlowLogListener.start()
// Opens the policy store once, in the background, and logs what it found.
StoreSpike.start()
dispatchMain()
