import Synchronization

/// An `IdentityCache` many threads can share, such as the system extension's flows, which arrive
/// on whatever threads the system picks. A second flow from the same process image is answered
/// from the cache, with no lookup.
///
/// Lookups run outside the lock, so a slow one never holds up the others; two threads that miss on
/// the same image at once both look it up.
///
/// Only answers that hold for the whole life of a process image are kept: an identity, and a
/// signature that is invalid, missing or no longer matches the file. A process that is gone, an
/// executable that could not be read and an unnamed error are looked up again next time. The
/// cache's hashes are not used: a hash is known only after the check that costs the most.
public final class SharedIdentityCache: Sendable {
  private let cache: Mutex<IdentityCache>

  /// `imageCapacity` is how many process images to keep; zero or less keeps none.
  public init(imageCapacity: Int) {
    cache = Mutex(IdentityCache(imageCapacity: imageCapacity, hashCapacity: 0))
  }

  public var imageCount: Int { cache.withLock { $0.imageCount } }

  /// The resolution for `image`, checked at least as far as `verification`.
  ///
  /// A stored failure answers any request, and a stored identity answers one for the depth it was
  /// checked to or less. Otherwise `lookUp` gives the answer, which is stored if it lasts; it never
  /// replaces an identity checked on disk with one checked less far.
  public func resolution(
    for image: ProcessImage, verifying verification: Resolution.Verification,
    lookUp: () -> Resolution
  ) -> Resolution {
    if let stored = cachedResolution(for: image, verifying: verification) { return stored }
    let found = lookUp()
    guard Self.lasts(found) else { return found }
    cache.withLock { cache in
      if case .resolved(_, let depth) = found, depth != .validatedOnDisk,
        let stored = cache.resolution(for: image), case .resolved(_, .validatedOnDisk) = stored
      {
        return
      }
      cache.remember(found, for: image)
    }
    return found
  }

  /// The stored resolution for `image` that answers a request checked as far as `verification`,
  /// or nil; never looks up. For a caller that must not wait, such as a flow being decided.
  public func cachedResolution(
    for image: ProcessImage, verifying verification: Resolution.Verification
  ) -> Resolution? {
    guard let stored = cache.withLock({ $0.resolution(for: image) }),
      Self.answers(stored, verification)
    else { return nil }
    return stored
  }

  private static func answers(_ stored: Resolution, _ verification: Resolution.Verification)
    -> Bool
  {
    switch stored {
    case .resolved(_, .validatedOnDisk), .failed: true
    case .resolved(_, .kernelOnly), .resolved(_, .kernelSignature):
      verification != .validatedOnDisk
    case .gone: false
    }
  }

  private static func lasts(_ resolution: Resolution) -> Bool {
    switch resolution {
    case .resolved, .failed(.signatureInvalid), .failed(.changedOnDisk), .failed(.unsigned): true
    default: false
    }
  }
}
