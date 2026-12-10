#if os(macOS)
  import Foundation

  /// What the system extension serves on its Mach service: a door that hands a peer the endpoint
  /// for the signing identifier it names, the app's recent flows or a tool's Control API. The name
  /// only chooses: each endpoint requires the code it is for, so naming another identifier gets a
  /// peer nothing it can use. Here so the extension, the app and the tools build one interface.
  @objc public protocol ExtensionDoorService {
    /// Replies with the endpoint for `signingIdentifier`, or nil when it names nothing served.
    func endpoint(
      forIdentifier signingIdentifier: String,
      reply: @escaping @Sendable (NSXPCListenerEndpoint?) -> Void)
  }

  /// What a tool's endpoint serves: an encoded Control API request envelope in, the encoded
  /// response envelope out, the same bytes `PolicyService.handle` takes and gives. Who the caller
  /// is comes from the endpoint the system checked the connection against, never from the bytes.
  @objc public protocol ControlXPCService {
    func handle(_ request: Data, reply: @escaping @Sendable (Data) -> Void)
  }
#endif
