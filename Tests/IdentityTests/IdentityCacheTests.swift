import Identity
import Testing
import TinyBouncerCore

func image(_ pid: Int32, version: Int32 = 1) -> ProcessImage {
  ProcessImage(pid: pid, pidVersion: version)
}

let found = resolved(app)

/// The images among `images` the cache still holds, read without changing their order.
func held(_ cache: IdentityCache, _ images: [ProcessImage]) -> [ProcessImage] {
  var copy = cache
  return images.filter { copy.resolution(for: $0) != nil }
}

@Test func storedResolutionIsFoundAndOthersMiss() {
  var cache = IdentityCache(imageCapacity: 4, hashCapacity: 4)
  #expect(cache.resolution(for: image(10)) == nil)
  cache.remember(found, for: image(10))
  #expect(cache.resolution(for: image(10)) == found)
  #expect(cache.resolution(for: image(11)) == nil)
}

@Test func newPidVersionForTheSamePidMisses() {
  var cache = IdentityCache(imageCapacity: 4, hashCapacity: 4)
  cache.remember(found, for: image(10, version: 1))
  #expect(cache.resolution(for: image(10, version: 2)) == nil)
}

@Test(arguments: [Resolution.gone, .failed(.processGone)])
func goneProcessIsNotStored(_ gone: Resolution) {
  var cache = IdentityCache(imageCapacity: 4, hashCapacity: 4)
  cache.remember(gone, for: image(10))
  #expect(cache.resolution(for: image(10)) == nil)
  #expect(cache.imageCount == 0)
}

@Test func failedLookupIsStored() {
  var cache = IdentityCache(imageCapacity: 4, hashCapacity: 4)
  cache.remember(.failed(.signatureInvalid), for: image(10))
  #expect(cache.resolution(for: image(10)) == .failed(.signatureInvalid))
}

@Test func leastRecentlyUsedImageIsEvicted() {
  let all = [image(1), image(2), image(3), image(4)]
  var cache = IdentityCache(imageCapacity: 3, hashCapacity: 0)
  for item in all.prefix(3) { cache.remember(found, for: item) }
  cache.remember(found, for: all[3])
  #expect(held(cache, all) == [image(2), image(3), image(4)], "the oldest goes first")

  // Reading image 2 makes it the newest, so image 3 goes next.
  _ = cache.resolution(for: image(2))
  cache.remember(found, for: image(5))
  #expect(held(cache, all + [image(5)]) == [image(2), image(4), image(5)])

  // Storing image 4 again does too, so image 2 goes next.
  cache.remember(.failed(.debugged), for: image(4))
  cache.remember(found, for: image(6))
  #expect(held(cache, all + [image(5), image(6)]) == [image(4), image(5), image(6)])
  #expect(cache.resolution(for: image(4)) == .failed(.debugged))
  #expect(cache.imageCount == 3)
}

@Test func capacityZeroStoresNothing() {
  var cache = IdentityCache(imageCapacity: 0, hashCapacity: 0)
  cache.remember(found, for: image(1))
  cache.remember(SignatureFacts(of: app), for: hashA)
  #expect(cache.resolution(for: image(1)) == nil)
  #expect(cache.facts(for: hashA) == nil)
  #expect(cache.imageCount == 0 && cache.hashCount == 0)
}

@Test func capacityOneKeepsTheLatest() {
  var cache = IdentityCache(imageCapacity: 1, hashCapacity: 1)
  cache.remember(found, for: image(1))
  cache.remember(.failed(.unsigned), for: image(2))
  #expect(cache.resolution(for: image(1)) == nil)
  #expect(cache.resolution(for: image(2)) == .failed(.unsigned))
  cache.remember(found, for: image(2))
  #expect(cache.resolution(for: image(2)) == found)
  #expect(cache.imageCount == 1)
}

@Test func factsAreKeptByHashApartFromImages() {
  var cache = IdentityCache(imageCapacity: 1, hashCapacity: 2)
  let hashC = CDHash(bytes: Array(repeating: 0xcc, count: 20))!
  let appFacts = SignatureFacts(of: app)
  let zshFacts = SignatureFacts(of: zsh)
  #expect(cache.facts(for: hashA) == nil)
  cache.remember(appFacts, for: hashA)
  cache.remember(zshFacts, for: hashB)
  cache.remember(found, for: image(1))
  cache.remember(found, for: image(2))
  #expect(cache.facts(for: hashA) == appFacts, "evicting an image leaves the hashes")
  cache.remember(appFacts, for: hashC)
  #expect(cache.facts(for: hashB) == nil, "hash B was used least recently")
  #expect(cache.facts(for: hashA) == appFacts)
  #expect(cache.facts(for: hashC) == appFacts)
}

@Test func factsLeaveOutWhatBelongsToOneProcess() {
  let running = with(app) {
    $0.debugged = true
    $0.executablePath = "/Applications/Example.app/Contents/MacOS/Example"
    $0.hardenedRuntime = true
  }
  #expect(
    SignatureFacts(of: running)
      == SignatureFacts(
        anchor: .developerID, signingID: "com.example.app", teamID: "ABCDE12345",
        hardenedRuntime: true, platformBinary: false))
}

@Test func tokenNamesItsImage() {
  let token = AuditTokenFields(
    pid: 42, pidVersion: 7, effectiveUserID: 501, realUserID: 501, effectiveGroupID: 20,
    realGroupID: 20, auditUserID: 501, auditSessionID: 100_001)
  #expect(token.image == image(42, version: 7))
}
