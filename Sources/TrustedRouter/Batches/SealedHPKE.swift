import Foundation

// RFC 9180 base mode for the X25519 suite of encrypted batches: DHKEM(X25519,
// HKDF-SHA256), HKDF-SHA256, AES-256-GCM. CryptoKit has HPKE only from macOS 14
// and iOS 17 on, so its key schedule and nonces are carried here, on CryptoKit's
// X25519, HMAC, HKDF and AES-GCM.

enum SealedHPKE {
    /// The bytes that a message grows by.
    static let tag = 16

    private static let kem = SealedBytes.utf8("KEM") + [0x00, 0x20]
    private static let suite = SealedBytes.utf8("HPKE") + [0x00, 0x20, 0x00, 0x01, 0x00, 0x02]
    private static let version = SealedBytes.utf8("HPKE-v1")

    private static func extract(_ scope: [UInt8], salt: [UInt8], _ label: String, _ input: [UInt8]) throws -> [UInt8] {
        try SealedCrypto.hmac(version + scope + label.utf8 + input, key: salt)
    }

    private static func expand(
        _ scope: [UInt8], _ secret: [UInt8], _ label: String, _ info: [UInt8], _ count: Int
    ) throws -> [UInt8] {
        let length = [UInt8(truncatingIfNeeded: count >> 8), UInt8(truncatingIfNeeded: count)]
        return try SealedCrypto.expand(secret, info: length + version + scope + label.utf8 + info, count: count)
    }

    /// `DeriveKeyPair` of section 7.1.3: the raw private half that a 32-byte seed gives.
    static func privateHalf(seed: [UInt8]) throws -> [UInt8] {
        guard seed.count == 32 else { throw SealedCryptoFailure() }
        return try expand(kem, try extract(kem, salt: [], "dkp_prk", seed), "sk", [], 32)
    }

    /// The shared secret of the KEM from the exchange. The encapsulation always
    /// precedes the recipient's public half.
    private static func shared(_ exchange: [UInt8], enc: [UInt8], recipient: [UInt8]) throws -> [UInt8] {
        try expand(kem, try extract(kem, salt: [], "eae_prk", exchange), "shared_secret", enc + recipient, 32)
    }

    static func decapsulate(_ enc: [UInt8], privateHalf: [UInt8]) throws -> [UInt8] {
        guard enc.count == 32 else { throw SealedCryptoFailure() }
        let exchange = try SealedCrypto.x25519(privateHalf, enc)
        return try shared(exchange, enc: enc, recipient: try SealedCrypto.x25519Public(privateHalf))
    }

    /// A trial exchange. Any private half serves: only a point of small order
    /// gives the all-zero result that the exchange refuses.
    static func checkPublicHalf(_ recipient: [UInt8]) throws {
        guard recipient.count == 32 else { throw SealedCryptoFailure() }
        _ = try SealedCrypto.x25519([UInt8](repeating: 1, count: 32), recipient)
    }

    struct Schedule: Sendable, ContentNotShown {
        let key: [UInt8]
        let baseNonce: [UInt8]
        let exporter: [UInt8]
    }

    static func schedule(shared: [UInt8], info: [UInt8]) throws -> Schedule {
        guard shared.count == 32 else { throw SealedCryptoFailure() }
        // Mode 0. Only the hash of the header is passed on, however long it is.
        let context = [0] + (try extract(suite, salt: [], "psk_id_hash", []))
            + (try extract(suite, salt: [], "info_hash", info))
        let secret = try extract(suite, salt: shared, "secret", [])
        return Schedule(
            key: try expand(suite, secret, "key", context, 32),
            baseNonce: try expand(suite, secret, "base_nonce", context, 12),
            exporter: try expand(suite, secret, "exp", context, 32))
    }

    /// The nonce of a message: the base nonce with the message's number, in 12 bytes, laid over it.
    static func nonce(_ base: [UInt8], _ sequence: UInt64) throws -> [UInt8] {
        guard base.count == 12, sequence < .max else { throw SealedCryptoFailure() }
        let number = [0, 0, 0, 0] + stride(from: UInt64(56), through: 0, by: -8)
            .map { UInt8(truncatingIfNeeded: sequence >> $0) }
        return zip(base, number).map { $0 ^ $1 }
    }

    /// Opens the one message of a context whose shared secret is known.
    static func open(shared: [UInt8], info: [UInt8], aad: [UInt8], _ ciphertext: [UInt8]) throws -> [UInt8] {
        guard ciphertext.count >= tag else { throw SealedCryptoFailure() }
        let schedule = try schedule(shared: shared, info: info)
        return try SealedCrypto.open(ciphertext, key: schedule.key, nonce: try nonce(schedule.baseNonce, 0), aad: aad)
    }
}

/// The sender's side of one context: every request of a batch is a message of
/// it, in order. So a request cannot be left out, repeated or moved without the
/// next one failing to open.
struct SealedSender: ContentNotShown {
    let enc: [UInt8]
    private let schedule: SealedHPKE.Schedule
    private var sequence: UInt64 = 0
    private var isClosed = false

    init(recipient: [UInt8], info: [UInt8]) throws {
        try self.init(recipient: recipient, info: info, ephemeralSeedForTests: try SealedCrypto.random(32))
    }

    /// Sealing with given randomness, for the shared vectors. Two batches made
    /// with one seed would share a key, so nothing in the library calls this one
    /// but the initializer above, and nothing outside the module can.
    init(recipient: [UInt8], info: [UInt8], ephemeralSeedForTests seed: [UInt8]) throws {
        guard recipient.count == 32 else { throw SealedCryptoFailure() }
        let ephemeral = try SealedHPKE.privateHalf(seed: seed)
        enc = try SealedCrypto.x25519Public(ephemeral)
        schedule = try SealedHPKE.senderSchedule(ephemeral: ephemeral, enc: enc, recipient: recipient, info: info)
    }

    /// Only a test sets the number of the next message.
    var nextNumberForTests: UInt64 {
        get { sequence }
        set { sequence = newValue }
    }

    mutating func seal(_ plaintext: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        guard !isClosed else { throw SealedCryptoFailure() }
        // Never go on with a context after a message that failed.
        isClosed = true
        let nonce = try SealedHPKE.nonce(schedule.baseNonce, sequence)
        let sealed = try SealedCrypto.seal(plaintext, key: schedule.key, nonce: nonce, aad: aad)
        sequence += 1
        isClosed = false
        return sealed
    }
}

extension SealedHPKE {
    fileprivate static func senderSchedule(
        ephemeral: [UInt8], enc: [UInt8], recipient: [UInt8], info: [UInt8]
    ) throws -> Schedule {
        let exchange = try SealedCrypto.x25519(ephemeral, recipient)
        return try schedule(shared: try shared(exchange, enc: enc, recipient: recipient), info: info)
    }
}
