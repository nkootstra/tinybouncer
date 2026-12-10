import Identity
import Synchronization
import Testing

let checkedByKernel = Resolution.resolved(app, .kernelOnly)
let checkedOnDisk = Resolution.resolved(app, .validatedOnDisk)

/// Resolves `image` through `cache`, answering a lookup with `answer`, and says whether it looked
/// up.
func resolve(
  _ cache: SharedIdentityCache, _ image: ProcessImage,
  _ verification: Resolution.Verification = .kernelOnly, answer: Resolution = checkedByKernel
) -> (Resolution, lookedUp: Bool) {
  var lookedUp = false
  let resolution = cache.resolution(for: image, verifying: verification) {
    lookedUp = true
    return answer
  }
  return (resolution, lookedUp)
}

@Test func secondResolutionOfAnImageDoesNoLookup() {
  let cache = SharedIdentityCache(imageCapacity: 4)
  #expect(resolve(cache, image(10)) == (checkedByKernel, true))
  #expect(resolve(cache, image(10), answer: .gone) == (checkedByKernel, false))
}

@Test func newPidVersionIsLookedUp() {
  let cache = SharedIdentityCache(imageCapacity: 4)
  _ = resolve(cache, image(10, version: 1))
  #expect(resolve(cache, image(10, version: 2), answer: .gone) == (.gone, true))
}

@Test func identityCheckedByTheKernelDoesNotAnswerForTheDisk() {
  let cache = SharedIdentityCache(imageCapacity: 4)
  _ = resolve(cache, image(10))
  #expect(
    resolve(cache, image(10), .validatedOnDisk, answer: checkedOnDisk) == (checkedOnDisk, true))
  #expect(resolve(cache, image(10)) == (checkedOnDisk, false), "on disk answers both")
}

/// An identity read from the kernel's copy of the signature answers a lookup that stops at the
/// kernel's check, at either name, never one that asks for the file, and never replaces one
/// checked on disk.
@Test func identityFromTheKernelsCopyAnswersOnlyForTheKernel() {
  let fromKernel = Resolution.resolved(app, .kernelSignature)
  let cache = SharedIdentityCache(imageCapacity: 4)
  #expect(resolve(cache, image(10), answer: fromKernel) == (fromKernel, true))
  #expect(resolve(cache, image(10), .kernelSignature) == (fromKernel, false))
  #expect(
    resolve(cache, image(10), .validatedOnDisk, answer: checkedOnDisk) == (checkedOnDisk, true))

  let first = cache.resolution(for: image(11), verifying: .kernelOnly) {
    _ = cache.resolution(for: image(11), verifying: .validatedOnDisk) { checkedOnDisk }
    return fromKernel
  }
  #expect(first == fromKernel)
  #expect(resolve(cache, image(11), .validatedOnDisk) == (checkedOnDisk, false))
}

/// Two lookups of one image overlap, and the one checked on disk is stored first.
@Test func identityCheckedOnDiskIsNotReplacedByALesserOne() {
  let cache = SharedIdentityCache(imageCapacity: 4)
  let first = cache.resolution(for: image(10), verifying: .kernelOnly) {
    // Lookups run outside the lock, so another caller can finish in the meantime.
    _ = cache.resolution(for: image(10), verifying: .validatedOnDisk) { checkedOnDisk }
    return checkedByKernel
  }
  #expect(first == checkedByKernel)
  #expect(resolve(cache, image(10), .validatedOnDisk) == (checkedOnDisk, false))
}

@Test(arguments: [
  Resolution.failed(.signatureInvalid), .failed(.changedOnDisk), .failed(.unsigned),
])
func lastingFailureAnswersEveryDepth(_ failure: Resolution) {
  let cache = SharedIdentityCache(imageCapacity: 4)
  _ = resolve(cache, image(10), .validatedOnDisk, answer: failure)
  #expect(resolve(cache, image(10)) == (failure, false))
  #expect(resolve(cache, image(10), .validatedOnDisk) == (failure, false))
}

@Test(arguments: [
  Resolution.gone, .failed(.processGone), .failed(.executableUnreadable),
  .failed(.lookupFailed(status: 100_001)), .failed(.tokenMissing),
])
func passingFailureIsLookedUpAgain(_ failure: Resolution) {
  let cache = SharedIdentityCache(imageCapacity: 4)
  _ = resolve(cache, image(10), answer: failure)
  #expect(resolve(cache, image(10)) == (checkedByKernel, true))
  #expect(cache.imageCount == 1)
}

@Test func cachedResolutionAnswersWithoutALookup() {
  let cache = SharedIdentityCache(imageCapacity: 4)
  #expect(cache.cachedResolution(for: image(10), verifying: .kernelOnly) == nil)
  _ = resolve(cache, image(10))
  #expect(cache.cachedResolution(for: image(10), verifying: .kernelOnly) == checkedByKernel)
  #expect(cache.cachedResolution(for: image(10), verifying: .validatedOnDisk) == nil)
  #expect(cache.cachedResolution(for: image(10, version: 2), verifying: .kernelOnly) == nil)
  _ = resolve(cache, image(11), answer: .gone)
  #expect(cache.cachedResolution(for: image(11), verifying: .kernelOnly) == nil, "gone is not kept")
}

@Test func capacityBoundsTheImagesKept() {
  let cache = SharedIdentityCache(imageCapacity: 2)
  for pid in Int32(1)...3 { _ = resolve(cache, image(pid)) }
  #expect(cache.imageCount == 2)
  #expect(resolve(cache, image(1)).lookedUp, "the oldest went")
}

/// Many threads at once see one answer per image, and once it is stored, no more lookups.
@Test func concurrentResolutionsAgree() async {
  let cache = SharedIdentityCache(imageCapacity: 16)
  let lookups = Atomic(0)
  let results = await withTaskGroup(of: Resolution.self) { group in
    for _ in 0..<200 {
      group.addTask {
        cache.resolution(for: image(7), verifying: .kernelOnly) {
          lookups.add(1, ordering: .relaxed)
          return checkedByKernel
        }
      }
    }
    return await group.reduce(into: []) { $0.append($1) }
  }
  #expect(results.allSatisfy { $0 == checkedByKernel })
  let before = lookups.load(ordering: .relaxed)
  #expect((1...200).contains(before))
  #expect(resolve(cache, image(7)) == (checkedByKernel, false))
}
