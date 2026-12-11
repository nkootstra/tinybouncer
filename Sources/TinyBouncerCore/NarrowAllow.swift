import Foundation

/// What makes an allow rule narrow enough for an agent to make on its own, when a person has
/// allowed that.
///
/// Narrow means one program (by code ID) reaching one remote host on one port over one protocol,
/// outgoing, for at most an hour: a rule that lets almost nothing through and soon ends. It is the
/// shape of the rule alone; whether a person allowed agents to make such rules, and whether a deny
/// rule already covers the connection, are for the write gate. Fails closed: a rule is narrow only
/// when every field is one of the values listed on `RuleDefinition.isNarrowAllow(lifetime:at:)`.
package enum NarrowAllow {
  /// The longest a narrow allow may last, counted from the request.
  package static let maximumLifetime: TimeInterval = 60 * 60
}

extension RuleDefinition {
  /// Whether a rule with this definition and `lifetime`, asked for at `now`, is a narrow allow.
  ///
  /// Every one of these holds, and anything else, a case added later included, is not narrow:
  ///
  /// - the action is `allow` and the priority `normal`;
  /// - the process is a code ID, and there is no `via`, so not any program, a path or an
  ///   unidentified one;
  /// - the owner is `me` or `system`, not `anyone`; the direction is `outgoing`;
  /// - the remote is one exact hostname, or one address (a range as long as the address);
  ///   never `any`, `localNetwork`, a domain or a wider range;
  /// - the ports are exactly one port, and the protocol is `tcp` or `udp`;
  /// - the lifetime is `until` a date that is later than `now` and at most
  ///   `NarrowAllow.maximumLifetime` after it. The date is judged as the rule stores it, in whole
  ///   seconds rounded down.
  package func isNarrowAllow(lifetime: RuleLifetime, at now: Date) -> Bool {
    guard action == .allow, priority == .normal, via == nil else { return false }
    guard case .codeID = process else { return false }
    switch owner {
    case .me, .system: break
    case .anyone: return false
    }
    guard direction == .outgoing else { return false }
    switch remote {
    case .host: break
    case .ip(let range): guard range.prefixLength == range.network.bitWidth else { return false }
    case .any, .localNetwork, .domain: return false
    }
    guard let ranges = ports.ranges, ranges.count == 1, ranges[0].lowerBound == ranges[0].upperBound
    else { return false }
    switch `protocol` {
    case .tcp, .udp: break
    case .any, .icmp: return false
    }
    guard case .until(let end) = lifetime else { return false }
    let stored = end.wholeSeconds
    return stored > now && stored <= now.addingTimeInterval(NarrowAllow.maximumLifetime)
  }
}

extension RuleDefinition {
  /// Whether a rule with this definition may cover a connection that `narrow`, a narrow allow,
  /// lets through. Conservative: true unless some criterion makes the two disjoint for certain.
  ///
  /// Where this rule asks about something the narrow allow does not pin down, a path, a helper,
  /// or an address when the allow names a host (and a name when it names an address), a real
  /// connection can carry both, so the two may meet and the answer is true. A narrow allow
  /// outranks a broader rule on the remote's kind, so a deny or ask rule that may cover it must
  /// be known before the allow is made. Closed over every case: a new one does not compile until
  /// it is decided here.
  package func mayCover(narrowAllow narrow: RuleDefinition) -> Bool {
    switch (process, narrow.process) {
    case (.any, _), (.path, _), (.codeID, .any), (.codeID, .path): break
    case (.codeID(let mine), .codeID(let theirs)): if mine != theirs { return false }
    }
    switch (owner, narrow.owner) {
    case (.anyone, _), (_, .anyone): break
    case (.me, .me), (.system, .system): break
    case (.me, .system), (.system, .me): return false
    }
    switch (direction, narrow.direction) {
    case (.both, _), (_, .both): break
    case (.outgoing, .outgoing), (.incoming, .incoming): break
    case (.outgoing, .incoming), (.incoming, .outgoing): return false
    }
    if `protocol` != .any, narrow.protocol != .any, `protocol` != narrow.protocol { return false }
    if let mine = ports.ranges, let theirs = narrow.ports.ranges,
      !mine.contains(where: { a in
        theirs.contains { b in a.lowerBound <= b.upperBound && b.lowerBound <= a.upperBound }
      })
    {
      return false
    }
    return remote.mayMeet(narrow.remote)
  }
}

extension RemoteMatch {
  /// Whether one connection may match both `self` and `other`, as above.
  fileprivate func mayMeet(_ other: RemoteMatch) -> Bool {
    switch (self, other) {
    case (.any, _), (_, .any): true
    // A connection to a host may have any address and one to an address may have any name, and
    // a name or address may lie in the local network.
    case (.localNetwork, _), (_, .localNetwork): true
    case (.host(let a), .host(let b)): Hostname.equal(a.text, b.text)
    case (.host(let host), .domain(let domain)), (.domain(let domain), .host(let host)):
      Hostname.isWithin(host.text, domain: domain.text)
    case (.domain(let a), .domain(let b)):
      Hostname.isWithin(a.text, domain: b.text) || Hostname.isWithin(b.text, domain: a.text)
    case (.ip(let a), .ip(let b)):
      a.network.bitWidth != b.network.bitWidth || a.contains(anyFormOf: b.network)
        || b.contains(anyFormOf: a.network)
    case (.host, .ip), (.ip, .host), (.domain, .ip), (.ip, .domain): true
    }
  }
}
