#if os(macOS)
  import Foundation

  /// What the system extension serves on its Mach service: a door that hands a peer an endpoint
  /// for the signing identifier it names, the app's recent flows or the Control API as an access
  /// it asks for. The names only choose: each endpoint requires the code it is for, so naming
  /// another identifier gets a peer nothing it can use, and an access above what that code may
  /// have gets no endpoint at all. Here so the extension, the app and the tools build one
  /// interface.
  @objc public protocol ExtensionDoorService {
    /// Replies with the recent-flows endpoint for `signingIdentifier`, or nil when it names
    /// nothing served there.
    func endpoint(
      forIdentifier signingIdentifier: String,
      reply: @escaping @Sendable (NSXPCListenerEndpoint?) -> Void)

    /// Replies with the Control API endpoint that serves `signingIdentifier` as `access`, such as
    /// `command` or `mcp`, or nil when that code may not be served so.
    func controlEndpoint(
      forIdentifier signingIdentifier: String, access: String,
      reply: @escaping @Sendable (NSXPCListenerEndpoint?) -> Void)
  }

  /// What a Control API endpoint serves: an encoded request envelope in, the encoded response
  /// envelope out, the same bytes `PolicyService.handle` takes and gives. Who the caller is comes
  /// from the endpoint the system checked the connection against, never from the bytes.
  @objc public protocol ControlXPCService {
    func handle(_ request: Data, reply: @escaping @Sendable (Data) -> Void)
  }
#endif
