import ExtensionLogic
import Testing

@Test(arguments: [
  ("example.com", true),
  ("www.example.com", true),
  ("a.b.example.com", true),
  ("EXAMPLE.com.", true),
  ("notexample.com", false),
  ("example.com.evil.test", false),
  ("example.org", false),
  ("com", false),
  ("", false),
])
func developmentFilterDropsOnlyTheBlockedDomain(hostname: String, drops: Bool) {
  #expect(DevelopmentFilter.shouldDrop(remoteHostname: hostname) == drops)
}

/// The system reports no hostname for flows not opened by name; the filter must let them through.
@Test func developmentFilterAllowsAFlowWithoutAHostname() {
  #expect(!DevelopmentFilter.shouldDrop(remoteHostname: nil))
}
