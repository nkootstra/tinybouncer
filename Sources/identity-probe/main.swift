// Looks up the processes whose audit tokens it is given, for IdentityResolverTests, which run it
// under `sandbox-exec` to see what a sandbox lets the resolver do. Not a product; never packaged.
//
// Usage: identity-probe [--disk] <token as hex>...
//
// `--disk` asks for `validatedOnDisk`, which reads only the file. Prints one line per token:
// the resolution, a tab, and each lookup path tried as `<path>:ok` or `<path>:<step>/<status>`.
#if os(macOS)
  import Foundation
  import Identity
  import IdentityResolver

  var arguments = CommandLine.arguments.dropFirst()
  var verification = Resolution.Verification.kernelOnly
  if arguments.first == "--disk" {
    verification = .validatedOnDisk
    arguments = arguments.dropFirst()
  }

  for argument in arguments {
    guard let token = token(fromHex: argument) else {
      print("badToken")
      continue
    }
    let (resolution, attempts) = CodeResolver.lookUpTraced(token, verifying: verification)
    let paths = attempts.map { attempt in
      attempt.path.rawValue + ":"
        + (attempt.stop.map { "\($0.step.rawValue)/\($0.status.map(String.init) ?? "none")" }
          ?? "ok")
    }
    print("\(text(resolution))\t\(paths.joined(separator: ","))")
  }

  func token(fromHex hex: String) -> AuditToken? {
    let digits = Array(hex.utf8)
    guard digits.count.isMultiple(of: 2) else { return nil }
    var bytes: [UInt8] = []
    for index in stride(from: 0, to: digits.count, by: 2) {
      guard let byte = UInt8(String(decoding: digits[index..<index + 2], as: UTF8.self), radix: 16)
      else { return nil }
      bytes.append(byte)
    }
    return AuditToken(Data(bytes))
  }

  func text(_ resolution: Resolution) -> String {
    switch resolution {
    case .resolved(let identity, let verification):
      "resolved \(verification) \(identity.codeID?.text ?? "none")"
    case .gone: "gone"
    case .failed(let issue): "failed \(issue)"
    }
  }
#endif
