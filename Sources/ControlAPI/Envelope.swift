import TinyBouncerCore

/// The version of the Control API this module speaks, carried in every request and response
/// envelope.
///
/// It changes only when existing clients would break. New calls do not change it: clients find
/// them through `getCapabilities`.
public let apiVersion = 1

/// A request as it travels to the service: `{"apiVersion": 1, "request": {…}}`.
public struct RequestEnvelope: Hashable, Sendable {
  public var request: ControlRequest

  public init(_ request: ControlRequest) {
    self.request = request
  }
}

extension RequestEnvelope: Codable {
  private enum CodingKeys: String, CodingKey {
    case apiVersion, request
  }

  /// Throws `ControlError.unsupportedVersion` for another API version before reading anything
  /// else, since the rest of the envelope may have a shape this version does not know.
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    let version = try container.decode(Int.self, forKey: .apiVersion)
    guard version == ControlAPI.apiVersion else {
      throw ControlError.unsupportedVersion(requested: version)
    }
    try decoder.refuseKeys(except: [CodingKeys.apiVersion, .request])
    request = try container.decode(ControlRequest.self, forKey: .request)
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(ControlAPI.apiVersion, forKey: .apiVersion)
    try container.encode(request, forKey: .request)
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

  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    let version = try container.decode(Int.self, forKey: .apiVersion)
    guard version == ControlAPI.apiVersion else {
      throw ControlError.unsupportedVersion(requested: version)
    }
    try decoder.refuseKeys(except: [CodingKeys.apiVersion, .response, .error])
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
