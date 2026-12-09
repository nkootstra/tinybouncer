import TinyBouncerCore

/// One process image: a pid together with the version the kernel gave it. See `AuditTokenFields`.
public struct ProcessImage: Hashable, Sendable {
  public var pid: Int32
  public var pidVersion: Int32

  public init(pid: Int32, pidVersion: Int32) {
    self.pid = pid
    self.pidVersion = pidVersion
  }
}

extension AuditTokenFields {
  /// The process image the token names.
  public var image: ProcessImage { ProcessImage(pid: pid, pidVersion: pidVersion) }
}

/// What a code directory hash fixes about code: the hash covers the code directory, which holds
/// the signing id, team id and flags, and the anchor follows from the signature over it. Nothing
/// that belongs to one running process, such as a debugger or the path, is here.
public struct SignatureFacts: Hashable, Sendable {
  public var anchor: SigningAnchor
  public var signingID: String?
  public var teamID: String?
  public var hardenedRuntime: Bool
  public var platformBinary: Bool

  public init(
    anchor: SigningAnchor, signingID: String?, teamID: String?, hardenedRuntime: Bool,
    platformBinary: Bool
  ) {
    self.anchor = anchor
    self.signingID = signingID
    self.teamID = teamID
    self.hardenedRuntime = hardenedRuntime
    self.platformBinary = platformBinary
  }

  /// The facts of `identity` that its hash fixes.
  public init(of identity: CodeIdentity) {
    self.init(
      anchor: identity.anchor, signingID: identity.signingID, teamID: identity.teamID,
      hardenedRuntime: identity.hardenedRuntime, platformBinary: identity.platformBinary)
  }
}

/// Lookups already done, so a process that opens many connections is looked up once.
///
/// Two bounded maps, each dropping the entry used least recently when full:
///
/// - Process image to `Resolution`. Keyed by (pid, pidVersion), never by pid alone, so a reused
///   pid or an `exec` misses. A process that is gone is never stored, whether the lookup said
///   `.gone` or `.failed(.processGone)`: there is nothing left to answer for. A stored resolution
///   keeps `debugged` as it was at lookup time.
/// - Code directory hash to `SignatureFacts`, which do not change for a hash, so a new process
///   running the same code can skip validating its signature again.
///
/// A value with no locks: it is not safe to share between concurrent callers by itself, and is
/// meant to be owned by one isolation domain, such as the system extension's flow handling. A
/// copy has its own entries. Reading an entry counts as using it, so reads are `mutating`.
public struct IdentityCache: Sendable {
  private var images: LeastRecentlyUsed<ProcessImage, Resolution>
  private var hashes: LeastRecentlyUsed<CDHash, SignatureFacts>

  /// Capacities are entry counts; zero or less stores nothing.
  public init(imageCapacity: Int, hashCapacity: Int) {
    images = LeastRecentlyUsed(capacity: imageCapacity)
    hashes = LeastRecentlyUsed(capacity: hashCapacity)
  }

  public var imageCount: Int { images.count }
  public var hashCount: Int { hashes.count }

  /// The resolution stored for `image`, which becomes the most recently used.
  public mutating func resolution(for image: ProcessImage) -> Resolution? {
    images.value(for: image)
  }

  /// Stores `resolution` for `image`, unless the process is gone.
  public mutating func remember(_ resolution: Resolution, for image: ProcessImage) {
    switch resolution {
    case .gone, .failed(.processGone): return
    case .resolved, .failed: images.set(resolution, for: image)
    }
  }

  /// The facts stored for `cdhash`, which becomes the most recently used.
  public mutating func facts(for cdhash: CDHash) -> SignatureFacts? {
    hashes.value(for: cdhash)
  }

  public mutating func remember(_ facts: SignatureFacts, for cdhash: CDHash) {
    hashes.set(facts, for: cdhash)
  }
}

/// A map that holds at most `capacity` entries and, when full, replaces the one used least
/// recently. Entries form a doubly linked list through array indices, most recent first, so every
/// operation is constant time and nothing is allocated once the map is full.
struct LeastRecentlyUsed<Key: Hashable & Sendable, Value: Sendable>: Sendable {
  private struct Entry: Sendable {
    var key: Key
    var value: Value
    var newer: Int?
    var older: Int?
  }

  let capacity: Int
  private var entries: [Entry] = []
  private var indices: [Key: Int] = [:]
  private var newest: Int?
  private var oldest: Int?

  init(capacity: Int) {
    self.capacity = max(0, capacity)
  }

  var count: Int { entries.count }

  mutating func value(for key: Key) -> Value? {
    guard let index = indices[key] else { return nil }
    moveToFront(index)
    return entries[index].value
  }

  mutating func set(_ value: Value, for key: Key) {
    if let index = indices[key] {
      entries[index].value = value
      moveToFront(index)
    } else if entries.count < capacity {
      entries.append(Entry(key: key, value: value))
      let index = entries.count - 1
      indices[key] = index
      link(index)
    } else if let index = oldest {
      indices[entries[index].key] = nil
      entries[index].key = key
      entries[index].value = value
      indices[key] = index
      moveToFront(index)
    }
  }

  private mutating func moveToFront(_ index: Int) {
    guard newest != index else { return }
    let newer = entries[index].newer
    let older = entries[index].older
    if let newer { entries[newer].older = older }
    if let older { entries[older].newer = newer } else { oldest = newer }
    link(index)
  }

  /// Makes the entry at `index`, not in the list, its newest.
  private mutating func link(_ index: Int) {
    entries[index].newer = nil
    entries[index].older = newest
    if let newest { entries[newest].newer = index }
    newest = index
    if oldest == nil { oldest = index }
  }
}
