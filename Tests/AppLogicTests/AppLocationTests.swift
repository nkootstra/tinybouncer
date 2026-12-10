import AppLogic
import Testing

@Test(arguments: [
  ("/Applications/Tiny Bouncer.app", AppLocation.applications),
  ("/Applications/Utilities/Tiny Bouncer.app", .applications),
  ("/Users/someone/Applications/Tiny Bouncer.app", .elsewhere),
  ("/Users/someone/Code/tinybouncer/DerivedData/Build/Products/Debug/Tiny Bouncer.app", .elsewhere),
  ("/Volumes/Tiny Bouncer/Tiny Bouncer.app", .elsewhere),
  ("/private/var/folders/xy/abc/T/AppTranslocation/1234/d/Tiny Bouncer.app", .elsewhere),
  ("/ApplicationsOld/Tiny Bouncer.app", .elsewhere),
  ("/Applications", .elsewhere),
  ("/Applications/", .elsewhere),
  ("/Applications/../tmp/Tiny Bouncer.app", .elsewhere),
  ("/Applications/./Tiny Bouncer.app", .elsewhere),
  ("/Applications//Tiny Bouncer.app", .elsewhere),
  ("Applications/Tiny Bouncer.app", .elsewhere),
  ("", .elsewhere),
])
func onlyTheApplicationsFolderCounts(path: String, location: AppLocation) {
  #expect(AppLocation(bundlePath: path) == location)
  #expect(location.canActivate == (location == .applications))
}

@Test func outsideApplicationsNothingIsActivatedEvenWhenAnApprovalWaits() {
  var flow = InstallFlow(installPendingFromLastRun: true, canActivate: false)
  #expect(flow.found(awaitingApproval: true, uninstalling: false) == nil)
  #expect(flow.installClicked() == nil)
  #expect(flow.becameEnabled() == nil)
}

@Test(arguments: [
  ("OSSystemExtensionErrorDomain", 3, ExtensionRequestFailure.unsupportedLocation),
  ("NEFilterErrorDomain", 3, .other(description: "x")),
])
func codeThreeIsTheWrongFolder(domain: String, code: Int, failure: ExtensionRequestFailure) {
  #expect(ExtensionRequestFailure(domain: domain, code: code, description: "x") == failure)
}
