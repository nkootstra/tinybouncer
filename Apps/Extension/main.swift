import Foundation
import NetworkExtension

// The system starts this process and asks it for the providers its Info.plist names under
// NetworkExtension > NEProviderClasses.
NEProvider.startSystemExtensionMode()
dispatchMain()
