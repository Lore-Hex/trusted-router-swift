#if canImport(CryptoKit)
import CryptoKit
import XCTest
@testable import TrustedRouter

/// The check of the sealing key on evidence that is given: every rule alone,
/// and the final decision to seal.
final class SealedEvidenceTests: XCTestCase {
    private typealias Edit = SealedHolder.Edit
    private let holder = SealedHolder()
    private let now = unitNow
    private lazy var document = holder.document()
    private lazy var list = holder.list()

    private func keySet(_ edit: Edit = { _ in }) -> SealedValue { SealedJSON.read(holder.keySet(edit))!.value }

    private func custody() throws -> CustodyList { try CustodyList(parsing: list) }

    private func chosen(_ edit: (inout CustodyList) -> Void = { _ in }) throws -> ChosenCustodyList {
        var custody = try custody()
        edit(&custody)
        return ChosenCustodyList(custody: custody, raw: list, bundle: Array("{}".utf8), root: 0, lists: [custody])
    }

    private func authenticated() throws -> AuthenticatedSealingDocument {
        try AuthenticatedSealingDocument(answer: holder.answer(), keySet: keySet(), now: now)
    }

    private func checkedKey() throws -> CheckedSealingKey {
        try CheckedSealingKey(try authenticated(), try chosen(), now: now, suites: [.x25519])
    }

    func testTheEvidenceOfTheseTestsPassesEveryStep() throws {
        let from = try authenticated()
        let custody = try custody()
        try custody.checkClock(now)
        try custody.checkStanding(logTime: now - 3500, from.document)
        let key = try checkedKey()
        XCTAssertEqual(key.epoch.epochId, holder.epochId)
        XCTAssertEqual(key.suite, .x25519)
        XCTAssertEqual(key.imageDigest, unitImage)
        XCTAssertEqual(key.publicKey, holder.publicHalf)
        XCTAssertEqual(key.epoch.resultSigningKey, holder.signing.publicKey)
        XCTAssertEqual(key.evidence.custodyList, list)
        XCTAssertEqual(key.evidence.custodyBundle, Array("{}".utf8))
        XCTAssertEqual(key.evidence.document, document)
        XCTAssertEqual(key.freshness.token, SealingTokenTimes(iat: now - 60, exp: now + 3000, nbf: now - 60))
        XCTAssertEqual(key.freshness.list, custody)
        XCTAssertEqual(key.freshness.lists, [custody])
    }

    // MARK: - Step 1

    func testAnAnswerOfAnotherFormIsRefusedAtStepOne() {
        let answer = holder.answer()
        let text = SealedBytes.string(answer)
        func edited(_ edit: Edit) -> [UInt8] {
            var value: MadeJSON = [
                "document": .text(base64(document)), "att": .text(holder.att(document)), "att_kind": "gcp-cs-jwt"
            ]
            edit(&value)
            return value.utf8
        }
        var latin = answer
        latin.insert(0xFF, at: text.utf8.distance(
            from: text.utf8.startIndex, to: text.range(of: #""att":""#)!.upperBound.samePosition(in: text.utf8)!))
        let cases: [(String, String, [UInt8])] = [
            ("over 1 MiB", "invalid_envelope", answer + [UInt8](repeating: 32, count: 1_048_576)),
            ("no JSON", "invalid_envelope", Array("no".utf8)),
            ("nothing", "invalid_envelope", []),
            ("a list", "invalid_envelope", Array("[]".utf8)),
            ("not UTF-8", "invalid_envelope", latin),
            ("a member given twice", "invalid_envelope", Array(("{\"att\":\"x\"," + text.dropFirst()).utf8)),
            ("another member", "invalid_envelope", edited { $0["note"] = 1 }),
            ("a missing member", "invalid_envelope", edited { $0["att"] = nil }),
            ("another kind of attestation", "invalid_att_kind", edited { $0["att_kind"] = "other" }),
            ("an empty attestation", "invalid_envelope", edited { $0["att"] = "" }),
            ("an attestation that is no text", "invalid_envelope", edited { $0["att"] = 1 }),
            ("a document that is not base64", "invalid_envelope", edited { $0["document"] = "*" }),
            ("a document in another spelling", "invalid_envelope", edited { $0["document"] = "YR==" })
        ]
        for (name, reason, raw) in cases { refused(1, reason, name) { try SealingKeyEnvelope(parsing: raw) } }
        XCTAssertNoThrow(try SealingKeyEnvelope(parsing: edited { _ in }))
    }

    // MARK: - Step 2

    private func verified(_ token: String, _ keySet: SealedValue? = nil, at time: Int64? = nil) throws
        -> SealingTokenClaims {
        try SealedAttestation.verify(SealedText(token), keySet: keySet ?? self.keySet(), now: time ?? now)
    }

    /// PKCS #1's padding of a hash, which is its own signature when the exponent is 1.
    private func padded(_ data: [UInt8]) -> [UInt8] {
        [0, 1] + [UInt8](repeating: 0xFF, count: 202) + unhex("003031300d060960864801650304020105000420") + sha(data)
    }

    func testATokenOfAnotherFormOrSignatureIsRefusedAtStepTwo() throws {
        let token = holder.att(document)
        let parts = token.split(separator: ".").map(String.init)
        let covered = "\(parts[0]).\(parts[1])"
        let small = TokenSigner(bits: 1024)
        let cases: [(String, String, () throws -> SealingTokenClaims)] = [
            ("a letter outside ASCII", "invalid_token", { try self.verified(token + "\u{e9}") }),
            ("over 64 KiB", "token_too_large", { try self.verified(String(repeating: "a", count: 65_537)) }),
            ("two segments", "invalid_token", { try self.verified(covered) }),
            ("an empty segment", "invalid_token", { try self.verified(covered + ".") }),
            ("four segments", "invalid_token", { try self.verified(token + ".x") }),
            ("a header that is not base64url", "invalid_token_header", { try self.verified("+" + token) }),
            ("a header that is no object", "invalid_token_header", { try self.verified("W10.\(parts[1]).\(parts[2])") }),
            ("a critical header", "unsupported_critical_header", {
                try self.verified(self.holder.att(self.document, header: { $0["crit"] = [] }))
            }),
            ("another algorithm", "invalid_token_alg", {
                try self.verified(self.holder.att(self.document, header: { $0["alg"] = "RS384" }))
            }),
            ("no algorithm", "invalid_token_alg", {
                try self.verified(self.holder.att(self.document, header: { $0["alg"] = "none" }))
            }),
            ("no name of a key", "missing_kid", {
                try self.verified(self.holder.att(self.document, header: { $0["kid"] = "" }))
            }),
            ("a key that is not in the set", "unknown_kid", {
                try self.verified(self.holder.att(self.document, header: { $0["kid"] = "other" }))
            }),
            ("a set without a list", "unknown_kid", {
                try self.verified(token, SealedJSON.read(Array(#"{"keys":{}}"#.utf8))!.value)
            }),
            ("a key without a modulus", "invalid_jwk", {
                try self.verified(token, self.keySet { $0["keys"]![0]["n"] = nil })
            }),
            ("a modulus that is not base64url", "invalid_jwk", {
                try self.verified(token, self.keySet { $0["keys"]![0]["n"] = .text(base64url(TokenSigner.unit.modulus) + "=") })
            }),
            ("a key of 1024 bits", "rsa_key_too_small", {
                try self.verified(
                    self.holder.att(self.document, signer: small),
                    self.keySet { $0["keys"]![0]["n"] = .text(base64url(small.modulus)) })
            }),
            ("a key of 1024 bits with zeros before it", "rsa_key_too_small", {
                try self.verified(
                    self.holder.att(self.document, signer: small),
                    self.keySet {
                        $0["keys"]![0]["n"] = .text(base64url([UInt8](repeating: 0, count: 128) + small.modulus))
                    })
            }),
            ("a modulus of zeros", "rsa_key_too_small", {
                try self.verified(token, self.keySet { $0["keys"]![0]["n"] = "AAAA" })
            }),
            ("a key over 16384 bits", "invalid_jwk", {
                try self.verified(
                    token, self.keySet { $0["keys"]![0]["n"] = .text(base64url([UInt8](repeating: 255, count: 2049))) })
            }),
            ("another key's signature", "invalid_signature", {
                try self.verified(self.holder.att(self.document, signer: TokenSigner(bits: 2048)))
            }),
            ("a signature that is not base64url", "invalid_signature", { try self.verified(token + "=") }),
            ("a changed claim", "invalid_signature", {
                let claims = self.holder.att(self.document) { $0["exp"] = .number(self.now + 3001) }
                return try self.verified("\(parts[0]).\(claims.split(separator: ".")[1]).\(parts[2])")
            }),
            ("a key that is not RSA", "invalid_signature", {
                try self.verified(token, self.keySet { $0["keys"]![0]["kty"] = "EC" })
            }),
            ("an exponent of one", "invalid_signature", {
                try self.verified(
                    "\(covered).\(base64url(self.padded(Array(covered.utf8))))",
                    self.keySet { $0["keys"]![0]["e"] = "AQ" })
            }),
            ("an exponent of 9 bytes", "invalid_signature", {
                try self.verified(token, self.keySet { $0["keys"]![0]["e"] = .text(base64url([1, 0, 0, 0, 0, 0, 0, 0, 1])) })
            }),
            ("a key without an exponent", "invalid_signature", {
                try self.verified(token, self.keySet { $0["keys"]![0]["e"] = nil })
            }),
            ("a set with an entry that is no key", "invalid_signature", {
                try self.verified(token, self.keySet { $0["keys"] = .list($0["keys"]!.items + [1]) })
            }),
            ("claims that are not JSON", "invalid_token_payload", {
                try self.verified(self.holder.att(self.document, text: Array("no".utf8)))
            }),
            ("a claim given twice", "invalid_token_payload", {
                let twice = "{\"iss\":\"x\"," + self.holder.claims(self.document).written.dropFirst()
                return try self.verified(self.holder.att(self.document, text: Array(twice.utf8)))
            }),
            ("an expiry spelled as a fraction", "invalid_token_time", {
                let spelled = self.holder.claims(self.document).written.replacingOccurrences(
                    of: "\"exp\":\(self.now + 3000)", with: "\"exp\":\(self.now + 3000).0")
                return try self.verified(self.holder.att(self.document, text: Array(spelled.utf8)))
            })
        ]
        for (name, reason, run) in cases { refused(2, reason, name, run) }
    }

    /// The platform refuses some of these too, but the rule is this library's own.
    func testTheExponentsThatAKeyMayHave() {
        let taken: [[UInt8]] = [[3], [0, 3], [1, 0, 1], [0, 0, 1, 0, 1], [1, 0, 0, 0, 0, 0, 0, 1]]
        for bytes in taken {
            XCTAssertEqual(
                SealedAttestation.exponent(SealedText(base64url(bytes))), Array(bytes.drop { $0 == 0 }), "\(bytes)")
        }
        // The longest two would be 1 and 257 if only their last 8 bytes counted.
        let refused: [[UInt8]] = [[], [0], [1], [0, 1], [2], [1, 0, 0, 0, 0, 0, 0, 0, 1], [1, 0, 0, 0, 0, 0, 0, 1, 1]]
        for bytes in refused { XCTAssertNil(SealedAttestation.exponent(SealedText(base64url(bytes))), "\(bytes)") }
        for text in ["AQAB=", "AQ+B", "A", "AR"] { XCTAssertNil(SealedAttestation.exponent(SealedText(text)), text) }
    }

    func testEachClaimIsReadAtItsPlace() {
        let now = self.now
        let cases: [(String, String, Edit)] = [
            ("another issuer", "invalid_issuer", { $0["iss"] = .text($0["iss"]!.string + "/") }),
            ("another audience", "invalid_audience", { $0["aud"] = "other" }),
            ("two audiences", "invalid_audience", { $0["aud"] = [$0["aud"]!, $0["aud"]!] }),
            ("an expiry as text", "invalid_token_time", { $0["exp"] = .text("\(now + 3000)") }),
            ("no issue time", "invalid_token_time", { $0["iat"] = nil }),
            ("an issue time below zero", "invalid_token_time", { $0["iat"] = -1 }),
            ("a start that is null", "invalid_token_time", { $0["nbf"] = nil; $0["nbf"] = .some(.null) }),
            ("an expiry that has come", "token_expired", { $0["exp"] = .number(now) }),
            ("an issue time 61 seconds ahead", "token_from_future", { $0["iat"] = .number(now + 61) }),
            ("a token older than two hours", "token_too_old", { $0["iat"] = .number(now - 7201) }),
            ("a start 61 seconds ahead", "token_not_yet_valid", { $0["nbf"] = .number(now + 61) }),
            ("two nonces", "invalid_nonce", { $0["eat_nonce"] = [$0["eat_nonce"]!, $0["eat_nonce"]!] }),
            ("a nonce in upper case", "invalid_nonce", { $0["eat_nonce"] = .text($0["eat_nonce"]!.string.uppercased()) }),
            ("another software", "invalid_swname", { $0["swname"] = "GCE" }),
            ("a workload with debugging", "debug_enabled", { $0["dbgstat"] = "enabled" }),
            ("no submods", "invalid_submods", { $0["submods"] = [] }),
            ("an image that is not stable", "missing_stable_attribute", {
                $0["submods"]!["confidential_space"]!["support_attributes"] = ["USABLE"]
            }),
            ("attributes that are text", "missing_stable_attribute", {
                $0["submods"]!["confidential_space"]!["support_attributes"] = "STABLE"
            }),
            ("other hardware", "invalid_hardware", { $0["hwmodel"] = "GCP_SHIELDED_VM" }),
            ("another project", "invalid_project_number", { $0["submods"]!["gce"]!["project_number"] = "1" }),
            ("the project as a number", "invalid_project_number", {
                $0["submods"]!["gce"]!["project_number"] = 44_325_983_244
            }),
            ("another service account", "invalid_service_account", { $0["google_service_accounts"] = ["other"] }),
            ("the service account as text", "invalid_service_account", {
                $0["google_service_accounts"] = $0["google_service_accounts"]![0]
            }),
            ("an image digest in upper case", "invalid_image_digest", {
                $0["submods"]!["container"]!["image_digest"] = .text(unitImage.uppercased())
            }),
            ("an image digest by another hash", "invalid_image_digest", {
                $0["submods"]!["container"]!["image_digest"] = .text("sha512:" + unitImage.dropFirst(7))
            }),
            ("no instance id", "missing_vm_identity", { $0["submods"]!["gce"]!["instance_id"] = nil }),
            ("an empty zone", "missing_vm_identity", { $0["submods"]!["gce"]!["zone"] = "" })
        ]
        for (name, reason, edit) in cases {
            refused(2, reason, name) { try verified(holder.att(document, edit)) }
        }
    }

    func testOfATokenWithoutItsTimesTheExpiryIsNamedFirst() {
        for (edit, name) in [
            ({ $0["exp"] = nil; $0["iat"] = nil }, "exp"), ({ $0["exp"] = "x"; $0["iat"] = "x" }, "exp"),
            ({ $0["iat"] = nil; $0["nbf"] = "x" }, "iat"), ({ $0["nbf"] = "x" }, "nbf")
        ] as [(Edit, String)] {
            refused(2, "invalid_token_time", ending: "): \(name) must be an integer from 0 to 2^53") {
                try verified(holder.att(document, edit))
            }
        }
    }

    func testATokenMayGiveItsAudienceAndNonceAsAListOfOneAndNoStartAndNoZone() throws {
        let claims = try verified(holder.att(document) {
            $0["aud"] = [$0["aud"]!]
            $0["eat_nonce"] = [$0["eat_nonce"]!]
            $0["nbf"] = nil
            $0["submods"]!["gce"]!["zone"] = nil
            $0["other"] = .spelled("1.5")
        })
        XCTAssertNil(claims.times.nbf)
        XCTAssertEqual(claims.nonce, try SealingDocument.binding(document))
        XCTAssertEqual(claims.imageDigest, unitImage)
        let edits: [Edit] = [
            { [now] in $0["exp"] = .number(now + 1) }, { [now] in $0["iat"] = .number(now + 60) },
            { [now] in $0["iat"] = .number(now - 7200) }, { [now] in $0["nbf"] = .number(now + 60) }
        ]
        for edit in edits { XCTAssertNoThrow(try verified(holder.att(document, edit))) }
        // A modulus may be spelled with zeros before it.
        XCTAssertNoThrow(try verified(
            holder.att(document),
            keySet { $0["keys"]![0]["n"] = .text(base64url([0, 0] + TokenSigner.unit.modulus)) }))
    }

    // MARK: - Step 3

    func testTheTokenBindsTheDocument() throws {
        let valid = SealedVectors.file("sealing-document.json")["valid"]
        XCTAssertEqual(try SealingDocument.binding(valid["document_json"].utf8), valid["binding_hex"].text)
        let other = holder.document { [now] in $0["as_of"] = .number(now - 61) }
        refused(3, "document_binding_mismatch") {
            try AuthenticatedSealingDocument(
                answer: holder.answer(document: other, att: holder.att(document)), keySet: keySet(), now: now)
        }
    }

    func testADocumentOfAnotherFormIsRefusedAtStepThree() {
        let text = SealedBytes.string(document)
        func edited(_ edit: @escaping Edit) -> [UInt8] { holder.document(edit) }
        func epoch(_ edit: @escaping Edit) -> [UInt8] { holder.document { edit(&$0["epochs"]![0]) } }
        func spelled(_ from: String, _ to: String) -> [UInt8] {
            XCTAssertTrue(text.contains(from), from)
            return Array(text.replacingOccurrences(of: from, with: to).utf8)
        }
        for (name, raw) in [
            ("what is not JSON", Array("no".utf8)),
            ("a member given twice, deep inside", spelled(#""alg":"Ed25519""#, #""alg":"Ed25519","alg":"Ed25519""#)),
            ("another version", edited { $0["v"] = 2 }),
            ("a version spelled as a fraction", spelled(#""v":1,"#, #""v":1.0,"#)),
            ("no list", edited { $0["custody_list"] = [] }),
            ("a list hash in upper case", edited {
                $0["custody_list"]!["sha256"] = .text(String(repeating: "A", count: 64))
            }),
            ("no list time", edited { $0["custody_list"]!["issued_at"] = nil }),
            ("no time of its own", edited { $0["as_of"] = -1 }),
            ("epochs that are no list", edited { $0["epochs"] = .object([]) }),
            ("an epoch that is no object", edited { $0["epochs"] = [$0["epochs"]![0], 1] }),
            ("two preferred epochs", edited {
                var second = $0["epochs"]![0]
                second["epoch_id"] = .text(String(repeating: "0", count: 32))
                $0["epochs"] = [$0["epochs"]![0], second]
            }),
            ("an epoch named twice", edited {
                var second = $0["epochs"]![0]
                second["preferred"] = false
                $0["epochs"] = [$0["epochs"]![0], second]
            }),
            ("an epoch id of another form", epoch { $0["epoch_id"] = "x" }),
            ("a time over 2^53", epoch { $0["open_not_after"] = 9_007_199_254_740_993 }),
            ("times out of order", epoch { $0["seal_not_after"] = $0["created_at"] }),
            ("an end before the seal window's", epoch { $0["open_not_after"] = $0["seal_not_after"] }),
            ("no keys", epoch { $0["keys"] = [] }),
            ("a key that is no object", epoch { $0["keys"] = [$0["keys"]![0], "x"] }),
            ("a key id of another form", epoch { $0["keys"]![0]["key_id"] = .text(String(repeating: "A", count: 32)) }),
            ("a key without a suite", epoch { $0["keys"]![0]["suite"] = "" }),
            ("a public key that is not base64", epoch { $0["keys"]![0]["public_key"] = "*" }),
            ("a preference that is not true or false", epoch { $0["preferred"] = "yes" }),
            ("no rule", epoch { $0["rule"] = nil }),
            ("a genesis digest of another form", epoch { $0["genesis_digest"] = "x" }),
            ("no genesis list time", epoch { $0["genesis_list_issued_at"] = nil }),
            ("another kind of signing key", epoch { $0["result_signing_key"]!["alg"] = "ES256" }),
            ("a short signing key", epoch { $0["result_signing_key"]!["public_key"] = "AAAA" })
        ] as [(String, [UInt8])] {
            refused(3, "invalid_document", name) { try SealingDocument(parsing: raw) }
        }
    }

    func testMembersThatTheDocumentsReaderDoesNotKnowAreIgnored() throws {
        let read = try SealingDocument(parsing: holder.document {
            $0["note"] = .spelled("1.5")
            $0["epochs"]![0]["note"] = [.spelled("1e3")]
            $0["epochs"]![0]["preferred"] = nil
        })
        XCTAssertEqual(read.epochs.map(\.isPreferred), [false])
    }

    // MARK: - Step 4, the list itself

    func testAListOfAnotherFormIsRefusedAtStepFour() throws {
        let many = (0..<65).map { digest(of: "\($0)") }.sorted().map { MadeJSON.text($0) }
        let latest = now - 3600 + 15 * 86_400
        let cases: [(String, [UInt8])] = [
            ("over 16 KiB", list + [UInt8](repeating: 32, count: 16_384)),
            ("no JSON", Array("no".utf8)),
            ("with another member", holder.list { $0["note"] = 1 }),
            ("without a member", holder.list { $0["plane"] = nil }),
            ("of another schema", holder.list { $0["schema"] = "tr.custody-accepted/2" }),
            ("of another plane", holder.list { $0["plane"] = "aws" }),
            ("with a time as text", holder.list { $0["issued_at"] = .text("\(latest)") }),
            ("with an end as text", holder.list { $0["expires_at"] = .text("\(latest)") }),
            ("that ends when it starts", holder.list { $0["expires_at"] = $0["issued_at"] }),
            ("that lasts over 15 days", holder.list { $0["expires_at"] = .number(latest + 1) }),
            ("without digests", holder.list { $0["image_digests"] = [] }),
            ("with 65 digests", holder.list { $0["image_digests"] = .list(many) }),
            ("with something that is no digest", holder.list { $0["image_digests"] = ["x"] }),
            ("with digests out of order", holder.list { $0["image_digests"] = .list($0["image_digests"]!.items.reversed()) }),
            ("with a digest twice", holder.list { $0["image_digests"] = [.text(unitImage), .text(unitImage)] })
        ]
        for (name, raw) in cases { refused(4, "invalid_custody_list", name) { try CustodyList(parsing: raw) } }
        let longest = try CustodyList(parsing: holder.list {
            $0["expires_at"] = .number(latest)
            $0["image_digests"] = .list(Array(many.dropLast()))
        })
        XCTAssertEqual(longest.imageDigests.count, 64)
    }

    func testAListsTimesAndItsStandingBesideTheDocument() throws {
        let parsed = try SealingDocument(parsing: document)
        let custody = try custody()
        func with(_ edit: (inout CustodyList) -> Void) -> CustodyList {
            var changed = custody
            edit(&changed)
            return changed
        }
        let zeros = String(repeating: "0", count: 64)
        refused(4, "custody_list_expired") { try with { $0.expiresAt = now }.checkClock(now) }
        refused(4, "custody_list_future_clock") { try with { $0.issuedAt = now + 301 }.checkClock(now) }
        refused(4, "custody_list_future_log_time") {
            try custody.checkStanding(logTime: custody.issuedAt - 301, parsed)
        }
        refused(4, "custody_list_older_than_document") {
            try with { $0.issuedAt -= 1 }.checkStanding(logTime: now, parsed)
        }
        refused(4, "custody_list_hash_mismatch") { try with { $0.sha256 = zeros }.checkStanding(logTime: now, parsed) }
        // At their limits.
        try with { $0.expiresAt = now + 1 }.checkClock(now)
        try with { $0.issuedAt = now + 300 }.checkClock(now)
        try custody.checkStanding(logTime: custody.issuedAt - 300, parsed)
        try with { $0.issuedAt += 1; $0.sha256 = zeros }.checkStanding(logTime: now, parsed)
    }

    // MARK: - Steps 5 and 6

    func testTheImageAndTheEpoch() throws {
        let from = try authenticated()
        refused(5, "image_digest_not_in_custody_list") {
            try CheckedSealingKey(
                from, try chosen { $0.imageDigests = [digest(of: "another image")] }, now: now, suites: [.x25519])
        }
        func choose(_ suites: [SealedSuite] = [.x25519], _ edit: Edit) throws -> SealingEpochKey {
            try SealingDocument(parsing: holder.document(edit)).key(of: suites, now: now).2
        }
        refused(6, "no_preferred_epoch") { try choose { $0["epochs"]![0]["preferred"] = false } }
        refused(6, "seal_window") { try choose { [now] in $0["epochs"]![0]["seal_not_after"] = .number(now + 60) } }
        refused(6, "no_usable_suite") { try choose([.xwing]) { _ in } }
        refused(3, "invalid_document") {
            try choose { $0["epochs"]![0]["keys"]![0]["key_id"] = .text(String(repeating: "0", count: 32)) }
        }
        refused(3, "invalid_document") { try choose { $0["epochs"]![0]["keys"]![0]["public_key"] = "AAAA" } }
        for length in [0, 31, 33, 64] {
            // Its id is made from it, so that only its length is wrong.
            let other = [UInt8](repeating: 7, count: length)
            let id = try SealedMessages.keyId(.x25519, other)
            refused(3, "invalid_document", "\(length) bytes") {
                try choose {
                    $0["epochs"]![0]["keys"]![0]["key_id"] = .text(id)
                    $0["epochs"]![0]["keys"]![0]["public_key"] = .text(base64(other))
                }
            }
        }
        // The first suite that the client names is used, up to a minute before the window ends.
        let key = try choose([.xwing, .x25519]) { [now] in
            $0["epochs"]![0]["seal_not_after"] = .number(now + 61)
            let later: MadeJSON = [
                "key_id": .text(String(repeating: "0", count: 32)), "suite": "of a later version", "public_key": "AAAA"
            ]
            $0["epochs"]![0]["keys"] = .list([later] + $0["epochs"]![0]["keys"]!.items)
        }
        XCTAssertTrue(key.suite.isSame(as: SealedSuite.x25519.rawValue))
    }

    // MARK: - The final decision

    /// A checker that knows one list, as the custody verifier keeps it.
    private final class Holding: SealingKeyChecker, @unchecked Sendable {
        struct Superseded: Error {}
        var known: CustodyList?
        var remembered: [CustodyList?] = []
        var held = 0

        init(_ known: CustodyList) { self.known = known }

        func ready() throws {}
        func check(_ answer: [UInt8], now: Int64, suites: [SealedSuite]) async throws -> CheckedSealingKey {
            fatalError("not asked here")
        }
        func deciding<Made>(_ key: CheckedSealingKey, _ held: (RememberCustodyList) throws -> Made) throws -> Made {
            self.held += 1
            return try held { next in
                self.remembered.append(next)
                if next == nil, self.known != key.freshness.list { throw Superseded() }
            }
        }
    }

    private struct Decided {
        let checker: Holding
        var error: Error?
        var made = 0
        var left: Int
    }

    private func decide(_ key: CheckedSealingKey, _ times: [Int64], _ then: () throws -> Void = {}) -> Decided {
        let checker = Holding(key.freshness.list)
        var readings = times
        var decided = Decided(checker: checker, left: 0)
        do {
            try checker.decide(key, clock: {
                guard !readings.isEmpty else {
                    XCTFail("the clock is read once more")
                    return now
                }
                return readings.removeFirst()
            }, then: {
                decided.made += 1
                try then()
            })
        } catch {
            decided.error = error
        }
        decided.left = readings.count
        return decided
    }

    func testTheDecisionReadsTheClockTwiceWithTheEncapsulationBetween() throws {
        let decided = decide(try checkedKey(), [now, now + 1, now + 9])
        XCTAssertNil(decided.error)
        XCTAssertEqual([decided.made, decided.left, decided.checker.held], [1, 1, 1])
        XCTAssertEqual(decided.checker.remembered, [nil, nil])
    }

    func testEveryRuleThatTimeChangesIsAppliedBeforeTheEncapsulationAndAfterIt() throws {
        let cases: [(String, Int, String, Int64, (inout CheckedSealingKey) -> Void)] = [
            ("the token expires", 2, "token_expired", now + 3000, { _ in }),
            ("the token grows too old", 2, "token_too_old", now + 7201, { [now] in
                $0.freshness.token = SealingTokenTimes(iat: now, exp: now + 9000, nbf: nil)
            }),
            ("the clock goes back before the token", 2, "token_from_future", now - 121, { _ in }),
            ("the token has not started", 2, "token_not_yet_valid", now - 61, { [now] in
                $0.freshness.token = SealingTokenTimes(iat: now - 200, exp: now + 9000, nbf: now)
            }),
            ("the list expires", 4, "custody_list_expired", now + 100, { [now] in
                $0.freshness.list.expiresAt = now + 100
            }),
            ("the clock goes back before the list", 4, "custody_list_future_clock", now - 301, { [now] in
                $0.freshness.list.issuedAt = now
                $0.freshness.token = SealingTokenTimes(iat: now - 600, exp: now + 9000, nbf: nil)
            }),
            ("the seal window closes", 6, "seal_window", now + 40, { [now] in
                let epoch = $0.epoch
                $0.epoch = SealingEpoch(
                    epochId: epoch.epochId, createdAt: epoch.createdAt, sealNotAfter: now + 100,
                    openNotAfter: epoch.openNotAfter, keys: epoch.keys, resultSigningKey: epoch.resultSigningKey,
                    isPreferred: true)
            }),
            ("the clock gives no time", 4, "invalid_clock", -1, { _ in }),
            ("the clock is far out", 4, "invalid_clock", .max, { _ in })
        ]
        for (name, step, reason, late, edit) in cases {
            var key = try checkedKey()
            edit(&key)
            key.freshness.lists = [key.freshness.list]
            let before = decide(key, [late, late])
            isRefusal(before.error, step, reason, name + ", before")
            XCTAssertEqual(before.made, 0, name)
            let during = decide(key, [now, late])
            isRefusal(during.error, step, reason, name + ", during")
            XCTAssertEqual(during.made, 1, name)
            XCTAssertNil(decide(key, [now, now]).error, name)
        }
    }

    func testTheDecisionChoosesTheNewestListAgain() throws {
        let custody = try custody()
        func with(_ lists: [CustodyList]) throws -> CheckedSealingKey {
            var key = try checkedKey()
            key.freshness.lists = lists
            return key
        }
        var newer = custody
        newer.issuedAt = now + 301
        newer.sha256 = String(repeating: "1", count: 64)
        let key = try with([custody, newer])
        XCTAssertNil(decide(key, [now, now]).error)
        let later = decide(key, [now + 1])
        isRefusal(later.error, 4, "custody_list_newer")
        XCTAssertEqual(later.checker.remembered, [newer])
        XCTAssertEqual(later.made, 0)
        let between = decide(key, [now, now + 1])
        isRefusal(between.error, 4, "custody_list_newer")
        XCTAssertEqual(between.made, 1)
        // A newer list that has expired is not chosen, and neither is an older one.
        var past = newer
        past.issuedAt = now - 10
        past.expiresAt = now
        var older = newer
        older.issuedAt = custody.issuedAt - 1
        XCTAssertNil(decide(try with([past, older]), [now, now]).error)
        var same = custody
        same.sha256 = String(repeating: "2", count: 64)
        isRefusal(decide(try with([same]), [now]).error, 4, "custody_list_conflict")
    }

    func testTheDecisionAsksBothTimesWhetherTheListIsStillTheNewest() throws {
        let key = try checkedKey()
        var other = key.freshness.list
        other.issuedAt += 1
        let first = Holding(other)
        XCTAssertThrowsError(try first.decide(key, clock: { now }, then: { XCTFail("it ran") })) {
            XCTAssertTrue($0 is Holding.Superseded)
        }
        let second = Holding(key.freshness.list)
        XCTAssertThrowsError(try second.decide(key, clock: { now }, then: { second.known = other })) {
            XCTAssertTrue($0 is Holding.Superseded)
        }
    }

    func testWhatTheEncapsulationThrowsGoesOnAsItIs() throws {
        let decided = decide(try checkedKey(), [now, now]) { throw SealedCryptoFailure() }
        XCTAssertTrue(decided.error is SealedCryptoFailure)
    }

    func testTheVectorsPolicyIsTheOneCompiledIn() throws {
        let file = SealedVectors.file("sealing-document.json")
        let policy = file["policy"]
        XCTAssertEqual(GCPIssuer, policy["issuer"].text)
        XCTAssertEqual(SealingWorkload.audience, policy["audience"].text)
        XCTAssertEqual(SealingWorkload.projectNumber, policy["project_number"].text)
        XCTAssertEqual(SealingWorkload.serviceAccount, policy["service_account"].text)
        let models = policy["hwmodels"].entries.map(\.text)
        XCTAssertEqual(SealingWorkload.hardware, models)
        for model in models {
            XCTAssertNoThrow(try verified(holder.att(document, { $0["hwmodel"] = .text(model) })), model)
        }
        let checked = try AuthenticatedSealingDocument(
            answer: file["valid"]["answer_json"].utf8, keySet: SealedJSON.read(file["jwks_json"].utf8)!.value,
            now: Int64(file["now"].number))
        XCTAssertEqual(checked.claims.nonce, file["valid"]["binding_hex"].text)
    }
}
#endif
