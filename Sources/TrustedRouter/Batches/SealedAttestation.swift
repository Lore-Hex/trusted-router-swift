import Foundation

// Step 2 of the sealing key's check: the attestation token. Its signature comes
// first, by a key of Google's published set, which the token only names. Then
// every claim is read at its documented place.

/// Which workload's token stands for a sealing key. Compiled in, not an option.
enum SealingWorkload {
    static let audience = "trustedrouter-sealing-key-v1"
    static let attestationKind = "gcp-cs-jwt"
    static let projectNumber = "44325983244"
    static let serviceAccount = "quill-workload@quill-cloud-proxy.iam.gserviceaccount.com"
    static let hardware = ["GCP_AMD_SEV", "GCP_AMD_SEV_ES", "GCP_INTEL_TDX"]
}

struct SealingTokenTimes: Sendable, Equatable {
    var iat: Int64
    var exp: Int64
    var nbf: Int64?

    static let maxSkew: Int64 = 60
    static let maxAge: Int64 = 2 * 3600

    /// Every rule on a token's times. `decide` applies them again.
    func check(_ now: Int64) throws {
        guard exp > now else {
            throw SealingKeyError(step: 2, "token_expired", "the token's exp is not in the future")
        }
        guard iat <= now + Self.maxSkew else {
            throw SealingKeyError(step: 2, "token_from_future", "the token's iat is more than 60s ahead")
        }
        guard now - iat <= Self.maxAge else {
            throw SealingKeyError(step: 2, "token_too_old", "the token's iat is older than 2 hours")
        }
        if let nbf, nbf > now + Self.maxSkew {
            throw SealingKeyError(step: 2, "token_not_yet_valid", "the token's nbf is more than 60s ahead")
        }
    }
}

struct SealingTokenClaims: Sendable, Equatable {
    let times: SealingTokenTimes
    let imageDigest: String
    let nonce: String
}

enum SealedAttestation {
    static let maxToken = 64 * 1024
    private static let maxModulusBits = 16_384

    private static func refuse(_ reason: String, _ text: String) -> SealingKeyError {
        SealingKeyError(step: 2, reason, text)
    }

    /// The signature first, then the claims.
    static func verify(_ token: SealedText, keySet: SealedValue, now: Int64) throws -> SealingTokenClaims {
        let raw = token.bytes
        guard raw.allSatisfy({ $0 < 0x80 }) else { throw refuse("invalid_token", "the token is not ASCII") }
        guard raw.count <= maxToken else {
            throw refuse("token_too_large", "the token exceeds \(maxToken) bytes")
        }
        let parts = raw.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false)
        guard parts.count == 3, parts.allSatisfy({ !$0.isEmpty }) else {
            throw refuse("invalid_token", "a compact JWT has 3 non-empty segments")
        }
        let read = SealedStep(2, "invalid_token_header")
        let header = try read.object(try read.base64url(parts[0]), limit: maxToken, "the token header")
        guard header["crit"] == nil else {
            throw refuse("unsupported_critical_header", "a critical JWT header is refused")
        }
        guard header["alg"]?.string?.isSame(as: "RS256") == true else {
            throw refuse("invalid_token_alg", "the token's alg must be RS256")
        }
        guard let kid = header["kid"]?.string, !kid.bytes.isEmpty else {
            throw refuse("missing_kid", "the token header must name a kid")
        }
        let covered = Array(raw.prefix(parts[0].count + 1 + parts[1].count))
        guard try isSigned(covered, by: kid, of: keySet, parts[2]) else {
            throw refuse("invalid_signature", "the token's RS256 signature does not verify")
        }
        let payload = SealedStep(2, "invalid_token_payload")
        return try claims(
            try payload.object(try payload.base64url(parts[1]), limit: maxToken, "the token's claims"), now)
    }

    private static func isSigned(
        _ covered: [UInt8], by kid: SealedText, of keySet: SealedValue, _ signature: ArraySlice<UInt8>
    ) throws -> Bool {
        let keys = keySet["keys"]?.list ?? []
        guard let key = keys.first(where: { $0["kid"]?.string == kid }) else {
            throw refuse("unknown_kid", "the token names a key that is not in the key set")
        }
        guard let spelled = key["n"]?.string else { throw refuse("invalid_jwk", "the key's modulus") }
        let modulus = try SealedStep(2, "invalid_jwk").base64url(spelled.bytes).drop { $0 == 0 }
        let bits = modulus.first.map { modulus.count * 8 - $0.leadingZeroBitCount } ?? 0
        guard bits >= 2048 else { throw refuse("rsa_key_too_small", "an RSA key of \(bits) bits") }
        guard bits <= maxModulusBits else { throw refuse("invalid_jwk", "an RSA key of \(bits) bits") }
        let signed = try SealedStep(2, "invalid_signature").base64url(signature)
        guard key["kty"]?.string?.isSame(as: "RSA") == true, keys.allSatisfy(\.isObject),
              let exponent = key["e"]?.string.flatMap(Self.exponent) else { return false }
        return try SealedCrypto.rs256(signed, signs: covered, modulus: Array(modulus), exponent: exponent)
    }

    /// The bytes of a key's exponent, or nil for one that no key here has. With
    /// the exponent 1 anyone can write a signature, and a long one only takes time.
    static func exponent(_ spelled: SealedText) -> [UInt8]? {
        guard let bytes = SealedBytes.unbase64url(spelled.bytes)?.drop(while: { $0 == 0 }), bytes.count <= 8,
              bytes.reduce(UInt64(0), { $0 << 8 | UInt64($1) }) >= 3 else { return nil }
        return Array(bytes)
    }

    // MARK: - The claims

    private static func holds(_ value: SealedValue?, _ entry: String) -> Bool {
        value?.list?.contains { $0.string?.isSame(as: entry) == true } == true
    }

    /// One value, or a list of exactly one.
    private static func single(_ value: SealedValue?) -> SealedValue? {
        guard let list = value?.list, list.count == 1 else { return value }
        return list.first
    }

    private static func claims(_ payload: SealedValue, _ now: Int64) throws -> SealingTokenClaims {
        guard payload["iss"]?.string?.isSame(as: GCPIssuer) == true else {
            throw refuse("invalid_issuer", "an unexpected token issuer")
        }
        guard single(payload["aud"])?.string?.isSame(as: SealingWorkload.audience) == true else {
            throw refuse("invalid_audience", "the audience must be \(SealingWorkload.audience)")
        }
        let time = SealedStep(2, "invalid_token_time")
        let exp = try time.integer(payload["exp"], "exp")
        let times = SealingTokenTimes(
            iat: try time.integer(payload["iat"], "iat"), exp: exp,
            nbf: try payload["nbf"].map { try time.integer($0, "nbf") })
        try times.check(now)
        guard let nonce = single(payload["eat_nonce"])?.string,
              let digits = try? SealedForm.hex(nonce.bytes, "eat_nonce", digits: 64) else {
            throw refuse("invalid_nonce", "eat_nonce must be one string of 64 lowercase hex")
        }
        guard payload["swname"]?.string?.isSame(as: "CONFIDENTIAL_SPACE") == true else {
            throw refuse("invalid_swname", "swname must be CONFIDENTIAL_SPACE")
        }
        guard payload["dbgstat"]?.string?.isSame(as: "disabled-since-boot") == true else {
            throw refuse("debug_enabled", "dbgstat must be disabled-since-boot")
        }
        return SealingTokenClaims(times: times, imageDigest: try workload(payload), nonce: digits)
    }

    /// The claims about the virtual machine and what runs on it. Gives the image's digest.
    private static func workload(_ payload: SealedValue) throws -> String {
        guard let submods = payload["submods"], submods.isObject else {
            throw refuse("invalid_submods", "submods must be an object")
        }
        guard holds(submods["confidential_space"]?["support_attributes"], "STABLE") else {
            throw refuse("missing_stable_attribute", "support_attributes must contain STABLE")
        }
        guard let hardware = payload["hwmodel"]?.string,
              SealingWorkload.hardware.contains(where: { hardware.isSame(as: $0) }) else {
            throw refuse("invalid_hardware", "hwmodel is not a confidential hardware model")
        }
        let gce = submods["gce"]
        guard gce?["project_number"]?.string?.isSame(as: SealingWorkload.projectNumber) == true else {
            throw refuse("invalid_project_number", "submods.gce.project_number")
        }
        guard holds(payload["google_service_accounts"], SealingWorkload.serviceAccount) else {
            throw refuse("invalid_service_account", "google_service_accounts")
        }
        let image = try SealedStep(2, "invalid_image_digest").imageDigest(
            submods["container"]?["image_digest"], "submods.container.image_digest")
        let identity = SealedStep(2, "missing_vm_identity")
        _ = try identity.text(gce?["instance_id"], "submods.gce.instance_id")
        if let zone = gce?["zone"] { _ = try identity.text(zone, "submods.gce.zone") }
        return image
    }
}
