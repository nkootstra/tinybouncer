import TinyBouncerCore

/// Who the system extension serves its recent flows to: the development app, signed by the same
/// team as the extension, and nothing else.
///
/// The team comes from the extension's own Mach service name, which the build writes into its
/// signed Info.plist as `<team id>.com.tinybouncer.extension`. An unsigned build has no team there,
/// so it serves nobody.
public enum PeerRequirement {
  /// The development app's bundle identifier, which Xcode also makes its signing identifier.
  public static let appIdentifier = "com.tinybouncer.app"
  /// What follows the team id and a dot in the extension's Mach service name.
  public static let machServiceSuffix = "com.tinybouncer.extension"

  /// The team id at the front of `machServiceName`, or nil unless the name is exactly
  /// `<team id>.com.tinybouncer.extension` with a team id `CodeID` accepts.
  public static func teamID(fromMachServiceName machServiceName: String) -> String? {
    let parts = machServiceName.split(
      separator: ".", maxSplits: 1, omittingEmptySubsequences: false)
    guard parts.count == 2, parts[1] == machServiceSuffix else { return nil }
    let teamID = String(parts[0])
    return CodeID.isValidTeamID(teamID) ? teamID : nil
  }

  /// The code-signing requirement a peer must satisfy: signed through Apple's developer program
  /// by `teamID`, with the app's identifier. Nil unless `teamID` and `identifier` are valid, which
  /// also keeps quotes and backslashes out of the requirement.
  public static func text(teamID: String, identifier: String = appIdentifier) -> String? {
    guard CodeID.isValidTeamID(teamID), CodeID.isValidSigningID(identifier),
      !identifier.contains(where: { $0 == "\"" || $0 == "\\" })
    else { return nil }
    return "anchor apple generic and identifier \"\(identifier)\""
      + " and certificate leaf[subject.OU] = \"\(teamID)\""
  }
}
