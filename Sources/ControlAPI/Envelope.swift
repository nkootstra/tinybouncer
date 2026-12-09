import TinyBouncerCore

/// The version of the Control API this module speaks, carried in every request and response
/// envelope.
///
/// It changes only when a client of this version could no longer be served correctly. New calls,
/// fields, values and error codes do not change it: clients find new calls through
/// `getCapabilities` and read what they do not know as unknown.
public let apiVersion = 1

/// A request as it travels to the service: `{"apiVersion": 1, "request": {…}}`, and
/// `"client": {"name": …, "version": …}` when the client says what it is.
///
/// The envelope never says who the caller is or what it may do: the host decides that. `client`
/// is a claim the service records and never acts on.
public struct RequestEnvelope: Hashable, Sendable {
  public var request: ControlRequest
  /// What the client says about itself; untrusted.
  public var client: ClaimedClient?

  public init(_ request: ControlRequest, client: ClaimedClient? = nil) {
    self.request = request
    self.client = client
  }
}

extension RequestEnvelope: Codable {
  private enum CodingKeys: String, CodingKey {
    case apiVersion, request, client
  }

  /// Throws `ControlError.unsupportedVersion` for another API version before reading anything
  /// else, since the rest of the envelope may have a shape this version does not know; then reads
  /// the request, so an unknown call is `unsupportedCall` whatever else is wrong; then `client`,
  /// which refuses unknown keys and `null`, and throws `ControlError.invalidRequest` for a name
  /// or version over `ClaimedClient.maximumLength`.
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    let version = try container.decode(Int.self, forKey: .apiVersion)
    guard version == ControlAPI.apiVersion else {
      throw ControlError.unsupportedVersion(requested: version, supported: [ControlAPI.apiVersion])
    }
    try decoder.refuseKeys(except: [CodingKeys.apiVersion, .request, .client])
    request = try container.decode(ControlRequest.self, forKey: .request)
    client = try container.decodeUnlessAbsent(StrictClaimedClient.self, forKey: .client)?.claim
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(ControlAPI.apiVersion, forKey: .apiVersion)
    try container.encode(request, forKey: .request)
    try container.encodeIfPresent(client, forKey: .client)
  }
}

/// A `ClaimedClient` read the way a request reads it.
private struct StrictClaimedClient: Decodable {
  let claim: ClaimedClient

  init(from decoder: any Decoder) throws {
    claim = try ClaimedClient(strictlyFrom: decoder)
  }
}

/// The service's answer: `{"apiVersion": 1, "response": {…}}` or
/// `{"apiVersion": 1, "error": {…}}`.
public struct ResponseEnvelope: Hashable, Sendable {
  public var result: Result<ControlResponse, ControlError>

  public init(_ result: Result<ControlResponse, ControlError>) {
    self.result = result
  }
}

extension ResponseEnvelope: Codable {
  private enum CodingKeys: String, CodingKey {
    case apiVersion, response, error
  }

  /// Ignores fields it does not know. Throws `ControlError.unsupportedVersion` for an envelope of
  /// another API version: the service's own refusal of this version when it sent one, otherwise
  /// one naming the envelope's version as the only one the service speaks.
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    let version = try container.decode(Int.self, forKey: .apiVersion)
    guard version == ControlAPI.apiVersion else {
      // A service that does not speak this version refuses in its own; the code still reads.
      if let refusal = try? container.decode(ControlError.self, forKey: .error),
        case .unsupportedVersion = refusal
      {
        throw refusal
      }
      throw ControlError.unsupportedVersion(requested: ControlAPI.apiVersion, supported: [version])
    }
    let response = try container.decodeIfPresent(ControlResponse.self, forKey: .response)
    let error = try container.decodeIfPresent(ControlError.self, forKey: .error)
    switch (response, error) {
    case (let response?, nil): result = .success(response)
    case (nil, let error?): result = .failure(error)
    default:
      throw DecodingError.dataCorrupted(
        .init(
          codingPath: decoder.codingPath,
          debugDescription: "Expected exactly one of response and error"))
    }
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(ControlAPI.apiVersion, forKey: .apiVersion)
    switch result {
    case .success(let response): try container.encode(response, forKey: .response)
    case .failure(let error): try container.encode(error, forKey: .error)
    }
  }
}
