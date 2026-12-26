import Foundation

// Result keys: the public half that a create names in its header, and the
// private half that opens what comes back. The private half is made from the
// job file's seed, or stays with a key of the caller's that is kept elsewhere.

/// A result key whose private half is kept elsewhere, in a hardware key store
/// say. The job file then keeps its name and its public half only.
public protocol ExternalResultKey: Sendable {
    /// `x25519-hkdf-sha256-aes-256-gcm`.
    var suite: String { get }
    /// The public half, 32 bytes.
    var publicKey: Data { get }
    /// Your own name for the key, which the job file keeps.
    var name: String { get }
    /// The KEM's shared secret, 32 bytes, for an encapsulation (`Decap` of
    /// RFC 9180, section 4.1). What this throws ends the call as it is.
    func decapsulate(_ enc: Data) async throws -> Data
}

enum SealedRecipient {
    /// Refuses, by name, a suite that this library cannot use.
    static func require(_ suite: SealedSuite) throws {
        guard suite == .x25519 else { throw SealedCryptoUnavailableError.xwing() }
    }

    /// Refuses a public half that the suite cannot seal to, such as a point of small order.
    static func checkPublicHalf(_ suite: SealedSuite, _ publicHalf: [UInt8]) throws {
        try require(suite)
        do {
            try SealedHPKE.checkPublicHalf(publicHalf)
        } catch is SealedCryptoFailure {
            throw SealedFormatError("public_key_unusable", "the suite cannot seal to this public key")
        }
    }

    static func publicHalf(_ suite: SealedSuite, seed: [UInt8]) throws -> [UInt8] {
        try require(suite)
        return try SealedCrypto.x25519Public(try SealedHPKE.privateHalf(seed: seed))
    }

    static func opens(_ suite: SealedSuite, seed: [UInt8]) throws -> SealedOpen {
        try require(suite)
        let privateHalf = try SealedHPKE.privateHalf(seed: seed)
        return { enc in
            { info, ciphertext in
                try message(info, ciphertext) { try SealedHPKE.decapsulate(enc, privateHalf: privateHalf) }
            }
        }
    }

    static func opens(_ external: any ExternalResultKey) throws -> SealedOpen {
        try require(try SealedSuite.named(external.suite))
        return { enc in
            let given = try await unlessCancelled { try await external.decapsulate(Data(enc)) }
            guard given.count == 32 else {
                throw SealedBatchError(
                    message: "decapsulate must return the KEM's shared secret, 32 bytes",
                    reason: "invalid_shared_secret")
            }
            let shared = Array(given)
            return { info, ciphertext in try message(info, ciphertext) { shared } }
        }
    }

    private static func message(
        _ info: [UInt8], _ ciphertext: [UInt8], _ shared: () throws -> [UInt8]
    ) throws -> [UInt8] {
        do {
            return try SealedHPKE.open(shared: try shared(), info: info, aad: [], ciphertext)
        } catch is SealedCryptoFailure {
            throw SealedFormatError("hpke_open")
        }
    }
}
