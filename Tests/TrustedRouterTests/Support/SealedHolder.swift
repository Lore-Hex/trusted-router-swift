#if canImport(CryptoKit)
import CryptoKit
import Foundation
import Security
@testable import TrustedRouter

// What a gateway's GET /sealing-key and the trust hosts answer, all of it made
// here: an epoch with its keys, the key document, an attestation token over it,
// and a custody list. Every part takes an `edit`, so that a test can change one
// thing and leave the rest as it is.

let unitNow: Int64 = 1_801_100_000

func sha(_ bytes: [UInt8]) -> [UInt8] { Array(SHA256.hash(data: bytes)) }
func digest(of name: String) -> String { "sha256:" + hexText(sha(Array(name.utf8))) }
let unitImage = digest(of: "the gateway's image")

/// An RSA key pair that signs tokens.
struct TokenSigner: @unchecked Sendable {
    let secret: SecKey
    /// The numbers of the public key: the modulus and the exponent, without leading zeros.
    let modulus: [UInt8]
    let exponent: [UInt8]

    static let unit = TokenSigner(bits: 2048)

    init(bits: Int) {
        secret = SecKeyCreateRandomKey(
            [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: bits] as CFDictionary, nil)!
        let spelled = SecKeyCopyExternalRepresentation(SecKeyCopyPublicKey(secret)!, nil)! as Data
        // RSAPublicKey: a sequence of two integers.
        var rest = Array(spelled)[...]
        func value() -> ArraySlice<UInt8> {
            rest = rest.dropFirst()
            var length = Int(rest.removeFirst())
            if length >= 0x80 {
                let size = length - 0x80
                length = rest.prefix(size).reduce(0) { $0 << 8 | Int($1) }
                rest = rest.dropFirst(size)
            }
            defer { rest = rest.dropFirst(length) }
            return rest.prefix(length)
        }
        rest = value()
        modulus = Array(value().drop { $0 == 0 })
        exponent = Array(value().drop { $0 == 0 })
    }

    func sign(_ message: [UInt8]) -> [UInt8] {
        Array(SecKeyCreateSignature(secret, .rsaSignatureMessagePKCS1v15SHA256, Data(message) as CFData, nil)! as Data)
    }
}

func base64url(_ bytes: [UInt8]) -> String {
    base64(bytes).replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

/// A holder of one epoch: what it publishes, and what it can open and sign.
struct SealedHolder: Sendable {
    typealias Edit = (inout MadeJSON) -> Void

    let now: Int64
    let recipient: [UInt8]
    let publicHalf: [UInt8]
    let signing = SignerForTests()
    let epochId: String
    let tokens: TokenSigner
    let kid = "unit-1"

    /// With `publicHalf` it publishes another key than the one that it opens with.
    init(now: Int64 = unitNow, tokens: TokenSigner = .unit, publicHalf: [UInt8]? = nil) {
        self.now = now
        self.tokens = tokens
        recipient = try! SealedHPKE.privateHalf(seed: try! SealedCrypto.random(32))
        self.publicHalf = try! publicHalf ?? SealedCrypto.x25519Public(recipient)
        epochId = hexText(try! SealedCrypto.random(16))
    }

    func list(_ edit: Edit = { _ in }) -> [UInt8] {
        var value: MadeJSON = [
            "schema": "tr.custody-accepted/1", "plane": "gcp", "issued_at": .number(now - 3600),
            "expires_at": .number(now + 7 * 86_400),
            "image_digests": .list([unitImage, digest(of: "another image")].sorted().map { .text($0) })
        ]
        edit(&value)
        return value.utf8
    }

    func document(list: [UInt8]? = nil, _ edit: Edit = { _ in }) -> [UInt8] {
        let suite = SealedSuite.x25519
        var value: MadeJSON = [
            "v": 1, "as_of": .number(now - 60),
            "custody_list": ["issued_at": .number(now - 3600), "sha256": .text(hexText(sha(list ?? self.list())))],
            "epochs": [[
                "epoch_id": .text(epochId), "created_at": .number(now - 86_400), "seal_not_after": .number(now + 86_400),
                "open_not_after": .number(now + 5 * 86_400), "rule": "unit", "genesis_digest": .text(unitImage),
                "genesis_list_issued_at": .number(now - 90_000),
                "keys": [[
                    "key_id": .text(try! SealedMessages.keyId(suite, publicHalf)), "suite": .text(suite.rawValue),
                    "public_key": .text(base64(publicHalf))
                ]],
                "result_signing_key": ["alg": "Ed25519", "public_key": .text(base64(signing.publicKey))],
                "preferred": true
            ]]
        ]
        edit(&value)
        return value.utf8
    }

    func keySet(_ edit: Edit = { _ in }) -> [UInt8] {
        var value: MadeJSON = ["keys": [[
            "kty": "RSA", "n": .text(base64url(tokens.modulus)), "e": .text(base64url(tokens.exponent)),
            "kid": .text(kid), "alg": "RS256"
        ]]]
        edit(&value)
        return value.utf8
    }

    func claims(_ document: [UInt8]) -> MadeJSON {
        [
            "iss": "https://confidentialcomputing.googleapis.com", "aud": "trustedrouter-sealing-key-v1",
            "iat": .number(now - 60), "nbf": .number(now - 60), "exp": .number(now + 3000),
            "eat_nonce": .text(try! SealingDocument.binding(document)), "swname": "CONFIDENTIAL_SPACE",
            "dbgstat": "disabled-since-boot", "hwmodel": "GCP_INTEL_TDX",
            "google_service_accounts": ["quill-workload@quill-cloud-proxy.iam.gserviceaccount.com"],
            "submods": [
                "confidential_space": ["support_attributes": ["LATEST", "STABLE", "USABLE"]],
                "gce": ["project_number": "44325983244", "instance_id": "1", "zone": "unit"],
                "container": ["image_digest": .text(unitImage)]
            ]
        ]
    }

    /// The three parts are made and joined here, each time.
    func att(
        _ document: [UInt8], header: Edit = { _ in }, signer: TokenSigner? = nil, text: [UInt8]? = nil,
        _ edit: Edit = { _ in }
    ) -> String {
        var claims = self.claims(document)
        edit(&claims)
        var first: MadeJSON = ["alg": "RS256", "typ": "JWT", "kid": .text(kid)]
        header(&first)
        let parts = [first.utf8, text ?? claims.utf8].map(base64url).joined(separator: ".")
        return parts + "." + base64url((signer ?? tokens).sign(Array(parts.utf8)))
    }

    /// The body of a 200 answer to GET /sealing-key.
    func answer(document: [UInt8]? = nil, att: String? = nil) -> [UInt8] {
        let document = document ?? self.document()
        let value: MadeJSON = [
            "document": .text(base64(document)), "att": .text(att ?? self.att(document)), "att_kind": "gcp-cs-jwt"
        ]
        return value.utf8
    }
}
#endif
