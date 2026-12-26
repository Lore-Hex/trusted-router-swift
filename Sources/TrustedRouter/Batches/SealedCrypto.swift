import Foundation

#if canImport(CryptoKit)
import CryptoKit
#endif

// The platform's cryptography, for encrypted batches. Everything that the
// formats need beyond it, HPKE's key schedule, is in SealedHPKE.swift. Where
// CryptoKit is missing every function here refuses, and the calls for encrypted
// batches ask `requirePlatform` before they read or send anything.

/// An operation of the platform refused its input. It says nothing about it.
struct SealedCryptoFailure: Error {}

enum SealedCrypto {
    #if canImport(CryptoKit)

    static func requirePlatform() throws {}

    static func sha256(_ data: [UInt8]) throws -> [UInt8] {
        Array(SHA256.hash(data: data))
    }

    static func hmac(_ data: [UInt8], key: [UInt8]) throws -> [UInt8] {
        // An empty key and one of 32 zero bytes are the same key to HMAC.
        let secret = SymmetricKey(data: key.isEmpty ? [UInt8](repeating: 0, count: 32) : key)
        return Array(HMAC<SHA256>.authenticationCode(for: data, using: secret))
    }

    /// HKDF-Expand with SHA-256.
    static func expand(_ secret: [UInt8], info: [UInt8], count: Int) throws -> [UInt8] {
        HKDF<SHA256>.expand(pseudoRandomKey: secret, info: info, outputByteCount: count).withUnsafeBytes { Array($0) }
    }

    static func random(_ count: Int) throws -> [UInt8] {
        SymmetricKey(size: SymmetricKeySize(bitCount: count * 8)).withUnsafeBytes { Array($0) }
    }

    static func x25519Public(_ privateHalf: [UInt8]) throws -> [UInt8] {
        do {
            let secret = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateHalf)
            return Array(secret.publicKey.rawRepresentation)
        } catch {
            throw SealedCryptoFailure()
        }
    }

    /// The exchange of two halves. An all-zero result, which a point of small
    /// order gives, is refused.
    static func x25519(_ privateHalf: [UInt8], _ publicHalf: [UInt8]) throws -> [UInt8] {
        do {
            let secret = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateHalf)
            let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicHalf)
            let shared = try secret.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Array($0) }
            return try nonzero(shared)
        } catch {
            throw SealedCryptoFailure()
        }
    }

    /// AES-256-GCM: the ciphertext and its tag.
    static func seal(_ plaintext: [UInt8], key: [UInt8], nonce: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        do {
            let box = try AES.GCM.seal(
                plaintext, using: SymmetricKey(data: key), nonce: AES.GCM.Nonce(data: nonce), authenticating: aad)
            return Array(box.ciphertext + box.tag)
        } catch {
            throw SealedCryptoFailure()
        }
    }

    static func open(_ sealed: [UInt8], key: [UInt8], nonce: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        guard sealed.count >= SealedHPKE.tag else { throw SealedCryptoFailure() }
        do {
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: nonce), ciphertext: sealed.dropLast(SealedHPKE.tag),
                tag: sealed.suffix(SealedHPKE.tag))
            return Array(try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad))
        } catch {
            throw SealedCryptoFailure()
        }
    }

    /// Whether this Ed25519 key signed the message.
    static func ed25519(_ signature: [UInt8], signs message: [UInt8], key: [UInt8]) throws -> Bool {
        guard signature.count == 64,
              let verifier = try? Curve25519.Signing.PublicKey(rawRepresentation: key) else { return false }
        return verifier.isValidSignature(signature, for: message)
    }

    #else

    static func requirePlatform() throws {
        throw SealedCryptoUnavailableError.platform()
    }

    static func sha256(_ data: [UInt8]) throws -> [UInt8] {
        throw SealedCryptoUnavailableError.platform()
    }

    static func hmac(_ data: [UInt8], key: [UInt8]) throws -> [UInt8] {
        throw SealedCryptoUnavailableError.platform()
    }

    static func expand(_ secret: [UInt8], info: [UInt8], count: Int) throws -> [UInt8] {
        throw SealedCryptoUnavailableError.platform()
    }

    static func random(_ count: Int) throws -> [UInt8] {
        throw SealedCryptoUnavailableError.platform()
    }

    static func x25519Public(_ privateHalf: [UInt8]) throws -> [UInt8] {
        throw SealedCryptoUnavailableError.platform()
    }

    static func x25519(_ privateHalf: [UInt8], _ publicHalf: [UInt8]) throws -> [UInt8] {
        throw SealedCryptoUnavailableError.platform()
    }

    static func seal(_ plaintext: [UInt8], key: [UInt8], nonce: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        throw SealedCryptoUnavailableError.platform()
    }

    static func open(_ sealed: [UInt8], key: [UInt8], nonce: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        throw SealedCryptoUnavailableError.platform()
    }

    static func ed25519(_ signature: [UInt8], signs message: [UInt8], key: [UInt8]) throws -> Bool {
        throw SealedCryptoUnavailableError.platform()
    }

    #endif

    /// The result of an exchange, unless every byte of it is zero.
    static func nonzero(_ shared: [UInt8]) throws -> [UInt8] {
        guard shared.reduce(0, |) != 0 else { throw SealedCryptoFailure() }
        return shared
    }
}
