#if canImport(CryptoKit)
import CryptoKit
import Foundation
@testable import TrustedRouter

/// An epoch's result-signing key, made for one test.
struct SignerForTests: Sendable {
    private let pair: Curve25519.Signing.PrivateKey

    init() {
        pair = Curve25519.Signing.PrivateKey()
    }

    /// The pair of a fixed seed.
    init(seed: [UInt8]) throws {
        pair = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
    }

    var publicKey: [UInt8] { Array(pair.publicKey.rawRepresentation) }

    func sign(_ message: [UInt8]) throws -> [UInt8] {
        Array(try pair.signature(for: message))
    }
}
#endif
