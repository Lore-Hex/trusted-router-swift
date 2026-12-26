#if canImport(CryptoKit)
import CryptoKit
import XCTest
@testable import TrustedRouter

/// The custody list: its bundle's form, the choice between the two hosts' lists,
/// and the history of accepted ones. SealedProofTests has the proof itself.
final class SealedCustodyTests: XCTestCase {
    private typealias Edit = (inout MadeJSON) -> Void
    private static let made = SealedAuthority()
    private var authority: SealedAuthority { Self.made }
    private let holder = SealedHolder()
    private let now = unitNow
    private lazy var list = holder.list()
    private let unverified = "the signed list could not be verified: "

    private func pair(_ raw: [UInt8], _ edit: (inout BundleEdits) -> Void = { _ in }) -> CustodyPair {
        authority.pair(raw, edit)
    }

    private func listAt(_ seconds: Int64, _ edit: Edit = { _ in }) -> [UInt8] {
        holder.list { [now] in
            $0["issued_at"] = .number(now - 3600 + seconds)
            edit(&$0)
        }
    }

    private func newVerifier(isShipped: Bool = false) throws -> CustodyVerifier {
        CustodyVerifier(try authority.parsedRoot(), isShipped: isShipped)
    }

    @discardableResult
    private func check(
        _ verifier: CustodyVerifier, _ pairs: [CustodyPair?], now: Int64? = nil, answer: [UInt8]? = nil
    ) throws -> CheckedSealingKey {
        try verifier.check(
            answer ?? holder.answer(), keySet: SealedJSON.read(holder.keySet())!.value, now: now ?? self.now,
            suites: [.x25519], pairs: pairs)
    }

    /// A pair whose bundle names another signer, so that only its signature is wrong.
    private func unsigned(_ raw: [UInt8]) -> CustodyPair {
        pair(raw) {
            $0.certificate = {
                $0[CertificateParts.alternativeName] = MadeDER.sequence(MadeDER.der(0x86, Array("https://unit.test".utf8)))
            }
        }
    }

    func testTheSignerIsCompiledIn() {
        let policy = SealedVectors.file("sealing-document.json")["policy"]
        XCTAssertEqual(CustodySigner.identity, policy["custody_signer_identity"].text)
        XCTAssertEqual(CustodySigner.issuer, policy["custody_signer_issuer"].text)
    }

    // MARK: - The form of a bundle

    func testABundleOfAnotherFormIsRefusedByItsForm() throws {
        func whole(_ edit: @escaping Edit) -> (inout BundleEdits) -> Void { { $0.bundle = edit } }
        func entry(_ edit: @escaping Edit) -> (inout BundleEdits) -> Void { { $0.entry = edit } }
        var cases: [(String, (inout BundleEdits) -> Void)] = [
            ("over 64 KiB", whole { $0["messageSignature"]!["signature"] = .text(String(repeating: "A", count: 65_536)) }),
            ("of another version", whole { $0["mediaType"] = "application/vnd.dev.sigstore.bundle+json;version=0.2" }),
            ("with another member", whole { $0["note"] = 1 }),
            ("without a signature", whole { $0["messageSignature"] = nil }),
            ("with an envelope in place of a signature", whole {
                $0["messageSignature"] = nil
                $0["dsseEnvelope"] = .object([])
            }),
            ("with a signature that is a list", whole { $0["messageSignature"] = [] }),
            ("with another member in its signature", whole { $0["messageSignature"]!["note"] = 1 }),
            ("with another digest", whole { $0["messageSignature"]!["messageDigest"]!["algorithm"] = "SHA2_512" }),
            ("with a digest of no algorithm", whole { $0["messageSignature"]!["messageDigest"]!["algorithm"] = nil }),
            ("with a digest that is text", whole { $0["messageSignature"]!["messageDigest"] = "x" }),
            ("without material", whole { $0["verificationMaterial"] = .some(.null) }),
            ("with a public key", whole { $0["verificationMaterial"]!["publicKey"] = .object([]) }),
            ("without its certificate", whole { $0["verificationMaterial"]!["certificate"] = nil }),
            ("with a certificate that is text", whole { bundle in
                let certificate = bundle["verificationMaterial"]!["certificate"]!["rawBytes"]!
                bundle["verificationMaterial"]!["certificate"] = certificate
            }),
            ("with a chain of certificates", whole {
                $0["verificationMaterial"]!["x509CertificateChain"] = [
                    "certificates": [$0["verificationMaterial"]!["certificate"]!]
                ]
                $0["verificationMaterial"]!["certificate"] = nil
            }),
            ("with a timestamp of a timestamp authority", whole {
                $0["verificationMaterial"]!["timestampVerificationData"] = [
                    "rfc3161Timestamps": [["signedTimestamp": "AAAA"]]
                ]
            }),
            ("with timestamp data that is text", whole {
                $0["verificationMaterial"]!["timestampVerificationData"] = "x"
            }),
            ("with timestamps that are text", whole {
                $0["verificationMaterial"]!["timestampVerificationData"] = ["rfc3161Timestamps": "x"]
            }),
            ("with timestamps that are a number", whole {
                $0["verificationMaterial"]!["timestampVerificationData"] = ["rfc3161Timestamps": 1]
            }),
            ("with timestamps that are an object", whole {
                $0["verificationMaterial"]!["timestampVerificationData"] = ["rfc3161Timestamps": .object([])]
            }),
            ("without log entries", whole { $0["verificationMaterial"]!["tlogEntries"] = nil }),
            ("with two log entries", whole {
                $0["verificationMaterial"]!["tlogEntries"] = .list(Array(
                    repeating: $0["verificationMaterial"]!["tlogEntries"]![0], count: 2))
            }),
            ("with a log entry that is no object", whole { $0["verificationMaterial"]!["tlogEntries"] = ["x"] }),
            ("without the log's promise", entry { $0["inclusionPromise"] = nil }),
            ("with a promise that is text", entry { $0["inclusionPromise"] = "x" }),
            ("without a log time", entry { $0["integratedTime"] = nil })
        ]
        let times: [MadeJSON] = [
            "0", "-1", "01", "1e9", "", "9007199254740993", 0, -1, 9_007_199_254_740_994, true, .spelled("\(now).0")
        ]
        for time in times {
            cases.append(("with the log time \(time.written)", entry { $0["integratedTime"] = time }))
        }
        for (name, edit) in cases {
            refused(4, "invalid_custody_bundle", name) { try check(try newVerifier(), [pair(list, edit), nil]) }
        }
        let text = SealedBytes.string(pair(list).bundle)
        for changed in ["", "[]", String(text.dropFirst()), "{\"mediaType\":\"x\"," + text.dropFirst()] {
            refused(4, "invalid_custody_bundle") {
                try check(try newVerifier(), [CustodyPair(raw: list, bundle: Array(changed.utf8)), nil])
            }
        }
        // Forms that the other clients take too.
        for edit in [
            entry { [now] in $0["integratedTime"] = .number(now) },
            whole { $0["verificationMaterial"]!["timestampVerificationData"] = .object([]) },
            whole { $0["verificationMaterial"]!["timestampVerificationData"] = ["rfc3161Timestamps": []] },
            whole { $0["verificationMaterial"]!["timestampVerificationData"] = ["rfc3161Timestamps": .null] },
            whole { $0["verificationMaterial"]!["timestampVerificationData"] = .some(.null) }
        ] {
            let pair = pair(list, edit)
            let key = try check(try newVerifier(), [nil, pair])
            XCTAssertEqual(key.evidence.custodyList, pair.raw)
            XCTAssertEqual(key.evidence.custodyBundle, pair.bundle)
            XCTAssertEqual(key.freshness.list.sha256, hexText(sha(list)))
        }
    }

    func testAListOfNoBytesOrOfTooManyIsRefusedBeforeItsSignature() {
        for raw in [[], list + [UInt8](repeating: 32, count: 16 * 1024)] {
            refused(4, "invalid_custody_list", ending: "the list must fit in 16 KiB") {
                try check(try newVerifier(), [CustodyPair(raw: raw, bundle: Array("no bundle".utf8)), nil])
            }
        }
    }

    func testASignedListOfAnotherFormIsRefused() {
        refused(4, "invalid_custody_list") {
            try check(try newVerifier(), [pair(holder.list { $0["plane"] = "aws" }), nil])
        }
    }

    // MARK: - The shared vectors

    func testTheSharedKeyChecks() async throws {
        let file = SealedVectors.file("sealing-document.json")
        let root = try SealedTrustRoot(parsing: file["trusted_root_json"].utf8)
        let keySet = SealedJSON.read(file["jwks_json"].utf8)!.value
        var seen = Set<String>()
        try await runVectors("sealing-document.json", sets: ["cases": { entry in
            let given = { (name: String) in (entry.has(name) ? entry : file["valid"])[name].utf8 }
            let pair = CustodyPair(raw: given("custody_list_json"), bundle: given("custody_bundle_json"))
            let run = {
                try CustodyVerifier(root, isShipped: false).check(
                    given("answer_json"), keySet: keySet, now: Int64(file["now"].number), suites: [.x25519],
                    pairs: [pair, nil])
            }
            let expect = entry["expect"]
            let name = entry["variant"].text
            guard !expect["accepted"].flag else {
                let key = try run()
                XCTAssertEqual(key.epoch.epochId, expect["epoch_id"].text, name)
                XCTAssertEqual(key.imageDigest, expect["image_digest"].text, name)
                XCTAssertEqual(key.freshness.list.issuedAt, Int64(expect["list_issued_at"].number), name)
                XCTAssertEqual(
                    try CustodyBundle(parsing: pair.bundle).logTime, Int64(expect["integrated_time"].number), name)
                return
            }
            // Python's names for the same refusals.
            let rule = expect["rule"].text
            seen.insert(rule)
            let reason = rule == "answer_members" ? "invalid_envelope" : rule == "bundle_form" ? "invalid_custody_bundle"
                : rule.hasPrefix("bundle_") ? "custody_signature_invalid" : rule == "list_form" ? "invalid_custody_list"
                : rule == "seal_window_margin" ? "seal_window" : expect["reason"].text
            // Which rule of the proof refused, where that is what the case is about.
            let proof = [
                "bundle_identity": "it was signed by something other than the workflow for custody lists",
                "bundle_issuer": "someone else vouched for its signer",
                "bundle_chain": "no authority of the Sigstore root signed its certificate",
                "bundle_sct": "no certificate log of the Sigstore root signed its certificate",
                "bundle_signature": "it names the digest of another list",
                "bundle_log_entry": "the log did not sign the time of its entry"
            ][rule]
            refused(expect["check"].number, reason, name, ending: proof, run)
        }])
        XCTAssertGreaterThan(seen.count, 30)
    }

    // MARK: - The root that ships with the library

    func testTheShippedFilesAreTheOnesNamed() throws {
        XCTAssertEqual(SealedTrustRootData.trustedRoot.count, 6787)
        XCTAssertEqual(
            hexText(sha(SealedTrustRootData.trustedRoot)), "6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66")
        XCTAssertEqual(SealedTrustRootData.metadata.count, 5630)
        XCTAssertEqual(
            hexText(sha(SealedTrustRootData.metadata)), "27aea7e372aa7864065174f0661784fcf8b0e28b1dbfebeada31a0f1fb19167f")
        let root = try SealedTrustRoot(parsing: SealedTrustRootData.trustedRoot)
        // One log signs with another kind of key, which no custody list uses.
        XCTAssertEqual(root.logs.count, 1)
        XCTAssertEqual(root.authorities.map(\.chain.count), [1, 2])
        XCTAssertEqual(root.certificateLogs.count, 2)
    }

    func testARealPublicBundleVerifiesUnderTheShippedRootAndIsNoCustodyList() throws {
        let folder = Bundle.module.resourceURL!.appendingPathComponent("signed-release")
        let file = { (name: String) in Array(try Data(contentsOf: folder.appendingPathComponent(name))) }
        let source = Vector(raw: try JSONSerialization.jsonObject(with: Data(try file("source.json"))), path: "source")
        for name in source["files"].names { XCTAssertEqual(hexText(sha(try file(name))), source["files"][name].text) }
        let pair = CustodyPair(raw: try file("accepted-images.json"), bundle: try file("accepted-images.json.bundle"))
        let root = try SealedTrustRoot(parsing: SealedTrustRootData.trustedRoot)
        // Every rule before the names holds. It was signed by another workflow of the same repository.
        XCTAssertThrowsError(try CustodyBundle(parsing: pair.bundle).verify(pair.raw, by: root)) {
            XCTAssertEqual(
                $0 as? SealedProofFailure,
                SealedProofFailure("it was signed by something other than the workflow for custody lists"))
        }
        let bundle = SealedJSON.read(pair.bundle)!.value
        let der = bundle["verificationMaterial"]!["certificate"]!["rawBytes"]!.string!
        let signer = try SealedCertificate(parsing: SealedBytes.unbase64(der.bytes)!)
        let name = SealedBytes.string(try XCTUnwrap(try signer.onlyURI()))
        XCTAssertTrue(name.hasPrefix("https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/"), name)
        XCTAssertEqual(try signer.issuers().map { SealedBytes.string($0) }, [CustodySigner.issuer, CustodySigner.issuer])
        refused(
            4, "custody_signature_invalid",
            ending: "update the library, or let it reach tuf-repo-cdn.sigstore.dev") {
            try check(CustodyVerifier(root, isShipped: true), [pair, nil])
        }
    }

    func testATrustRootOfAnotherFormIsRefused() throws {
        func log(_ edit: @escaping Edit) -> Edit { { edit(&$0["tlogs"]![0]) } }
        let text = SealedBytes.string(authority.trustedRoot())
        let stranger = CurveSigner()
        let cases: [(String, Edit)] = [
            ("another version", { $0["mediaType"] = "application/vnd.dev.sigstore.trustedroot+json;version=0.2" }),
            ("no authorities", { $0["certificateAuthorities"] = nil }),
            ("an empty list of authorities", { $0["certificateAuthorities"] = [] }),
            ("no logs", { $0["tlogs"] = nil }),
            ("no certificate logs", { $0["ctlogs"] = [] }),
            ("65 logs", { $0["tlogs"] = .list(Array(repeating: $0["tlogs"]![0], count: 65)) }),
            ("a log of another hash", log { $0["hashAlgorithm"] = "SHA2_512" }),
            ("a log with another kind of key", log { $0["publicKey"]!["keyDetails"] = "PKIX_ED25519" }),
            ("a log with a key on the other curve", log {
                let info = CurveSigner(.p384).info
                $0["publicKey"]!["rawBytes"] = .text(base64(info))
                $0["logId"]!["keyId"] = .text(base64(sha(info)))
            }),
            ("a log under another key's id", log { $0["logId"]!["keyId"] = .text(base64(sha(stranger.info))) }),
            ("a log with an id that says nothing", log { $0["logId"] = [:] }),
            ("a log without a time", log { $0["publicKey"]!["validFor"] = nil }),
            ("a log with an end that is no time", log { $0["publicKey"]!["validFor"]!["end"] = "tomorrow" }),
            ("an authority without certificates", { $0["certificateAuthorities"]![0]["certChain"]!["certificates"] = [] }),
            ("an authority with a certificate that is no DER", {
                $0["certificateAuthorities"]![0]["certChain"]!["certificates"]![0]["rawBytes"] = "AAAA"
            })
        ]
        for (name, edit) in cases {
            XCTAssertThrowsError(try authority.parsedRoot(edit), name) {
                XCTAssertEqual($0 as? SealedProofFailure, SealedProofFailure.trustRoot, name)
            }
        }
        for raw in ["", "[]", "{\"tlogs\":1," + text.dropFirst(), text + String(repeating: " ", count: 512 * 1024)] {
            XCTAssertThrowsError(try SealedTrustRoot(parsing: Array(raw.utf8)))
        }
        // What is not in the form used here is passed over, as long as something is left.
        let root = try authority.parsedRoot { root in
            var foreign = root["tlogs"]![0]
            foreign["publicKey"]!["keyDetails"] = "PKIX_ED25519"
            root["tlogs"] = [foreign, root["tlogs"]![0]]
            root["note"] = 1
        }
        XCTAssertEqual(root.logs.count, 1)
    }

    /// The names of the file's three forms, and what the newest of them adds.
    func testATrustRootIsReadInEachOfItsThreeForms() throws {
        let named = "application/vnd.dev.sigstore.trustedroot"
        for media in [".v0.2+json", ".v0.1+json", "+json;version=0.1"] {
            let root = try authority.parsedRoot { $0["mediaType"] = .text(named + media) }
            XCTAssertNoThrow(try check(CustodyVerifier(root, isShipped: false), [pair(list), nil]), media)
        }
        for media in ["", ".v0.3+json", ".v0.2+json ", ".v0.2+JSON", "+json", "+json;version=0.2", "+json; version=0.1"] {
            XCTAssertThrowsError(try authority.parsedRoot { $0["mediaType"] = .text(named + media) }, media)
        }
        XCTAssertThrowsError(try authority.parsedRoot { $0["mediaType"] = nil })
        // A log's id is the hash of its key, with or without a word about it.
        for id in [nil, .null] as [MadeJSON?] {
            let root = try authority.parsedRoot { root in
                root["mediaType"] = .text(named + ".v0.2+json")
                for kind in ["tlogs", "ctlogs"] {
                    root[kind]![0]["logId"] = id
                    root[kind]![0]["checkpointKeyId"] = ["keyId": "AAAAAA=="]
                    root[kind]![0]["operator"] = "unit.test"
                }
                root["certificateAuthorities"]![0]["operator"] = "unit.test"
            }
            XCTAssertNoThrow(try check(CustodyVerifier(root, isShipped: false), [pair(list), nil]))
        }
    }

    func testTimesAreReadAsTheyAreWritten() {
        for (text, seconds) in [
            ("1970-01-01T00:00:00Z", 0), ("2026-12-26T09:30:00Z", 1_798_277_400), ("2024-02-29T23:59:59.999Z", 1_709_251_199),
            ("2000-02-29T00:00:00Z", 951_782_400), ("9999-12-31T23:59:59Z", SealedDate.last)
        ] {
            XCTAssertEqual(SealedDate.seconds(SealedText(text)), seconds, text)
            let format = ISO8601DateFormatter()
            format.formatOptions = text.contains(".") ? [.withInternetDateTime, .withFractionalSeconds] : .withInternetDateTime
            XCTAssertEqual(format.date(from: text)?.timeIntervalSince1970.rounded(.down), Double(seconds), text)
        }
        for text in [
            "", "2026-12-26", "2026-12-26T09:30:00", "2026-12-26T09:30:00+01:00", "2026-12-26 09:30:00Z",
            "2026-02-29T00:00:00Z", "1900-02-29T00:00:00Z", "2026-13-01T00:00:00Z", "2026-00-01T00:00:00Z",
            "2026-01-00T00:00:00Z", "2026-01-01T24:00:00Z", "2026-01-01T00:60:00Z", "2026-01-01T00:00:60Z",
            "2026-01-01T00:00:00.Z", "2026-01-01T00:00:00.1234567890Z", "0000-01-01T00:00:00Z", "2026-01-01T00:00:00Zx",
            "\u{0662}026-01-01T00:00:00Z"
        ] { XCTAssertNil(SealedDate.seconds(SealedText(text)), text) }
    }

    // MARK: - The choice between the lists

    func testTheNewestListThatPassesIsUsedWhicheverHostHasIt() throws {
        let (older, newer) = (pair(list), pair(listAt(100)))
        for pairs in [[older, newer], [newer, older], [nil, newer], [newer, nil], [newer, newer]] {
            XCTAssertEqual(try check(try newVerifier(), pairs).evidence.custodyList, newer.raw)
        }
        let bad = unsigned(listAt(200))
        for pairs in [[bad, newer], [newer, bad]] {
            let key = try check(try newVerifier(), pairs)
            XCTAssertEqual(key.evidence.custodyList, newer.raw)
            XCTAssertEqual(key.freshness.lists.count, 1)
        }
    }

    func testAListCountsAsTheOtherClientsReadTheDigestOfItsBundle() throws {
        let url = Bundle.module.url(forResource: "digest-spellings", withExtension: "json")!
        let file = Vector(raw: try JSONSerialization.jsonObject(with: Data(contentsOf: url)), path: "spellings")
        let raw = file["list"].utf8
        for entry in file["cases"].entries {
            let name = entry["name"].text
            let older = pair(list)
            let newer = pair(raw) {
                $0.bundle = { $0["messageSignature"]!["messageDigest"]!["digest"] = .text(entry["digest"].text) }
            }
            let isOwn = !entry["bytes"].isNull && entry["bytes"].text == hexText(sha(raw))
            for pairs in [[older, newer], [newer, older]] {
                let key = try check(try newVerifier(), pairs)
                XCTAssertEqual(key.evidence.custodyList, isOwn ? raw : list, name)
                XCTAssertEqual(key.freshness.lists.count, isOwn ? 2 : 1, name)
            }
            if isOwn {
                XCTAssertEqual(try check(try newVerifier(), [newer, nil]).evidence.custodyBundle, newer.bundle, name)
            } else {
                refused(4, "custody_signature_invalid", name) { try check(try newVerifier(), [newer, nil]) }
            }
        }
    }

    func testTheNewerListDecidesThoughTheOlderOneStillHasTheImage() throws {
        let removed = pair(listAt(100) { $0["image_digests"] = [.text(digest(of: "another image"))] }) {
            $0.bundle = { $0["messageSignature"]!["messageDigest"] = nil }
        }
        for pairs in [[pair(list), removed], [removed, pair(list)]] {
            refused(5, "image_digest_not_in_custody_list") { try check(try newVerifier(), pairs) }
        }
    }

    func testTwoListsOfOneTimeThatDifferAreRefused() {
        // The document names the first one's bytes, so both must be newer to stand.
        refused(4, "custody_list_hash_mismatch") { try check(try newVerifier(), [nil, pair(list + [32])]) }
        refused(4, "custody_list_conflict") {
            try check(try newVerifier(), [pair(listAt(100)), pair(listAt(100) + [32])])
        }
    }

    func testWithoutAUsableListTheLastHostsRefusalIsGiven() {
        refused(4, "custody_list_unavailable", ending: ": neither trust host returned a pair") {
            try check(try newVerifier(), [nil, nil])
        }
        let expired = pair(listAt(1) { [now] in $0["expires_at"] = .number(now) })
        let bad = unsigned(list)
        refused(4, "custody_list_expired", ending: "has expired") { try check(try newVerifier(), [bad, expired]) }
        refused(4, "custody_signature_invalid", ending: "workflow for custody lists") {
            try check(try newVerifier(), [expired, bad])
        }
    }

    func testARefusalNamesTheRootThatIsAFallback() throws {
        let expired = pair(listAt(1) { [now] in $0["expires_at"] = .number(now) })
        let bad = unsigned(list)
        let shipped = CustodyVerifier.shippedRootNote
        XCTAssertTrue(shipped.contains("update the library"))
        refused(4, "custody_signature_invalid", ending: shipped) { try check(try newVerifier(isShipped: true), [bad, nil]) }
        refused(4, "custody_list_expired", ending: shipped) { try check(try newVerifier(isShipped: true), [bad, expired]) }
        refused(4, "custody_list_expired", ending: "has expired") {
            try check(try newVerifier(isShipped: true), [expired, nil])
        }
        let verifier = try newVerifier(isShipped: true)
        verifier.use(try authority.parsedRoot())
        refused(4, "custody_signature_invalid", ending: "workflow for custody lists") { try check(verifier, [bad, nil]) }
        verifier.updateFailed()
        refused(4, "custody_signature_invalid", ending: CustodyVerifier.olderRootNote) { try check(verifier, [bad, nil]) }
    }

    func testARootThatIsTooOldEndsInARefusalThatSaysToUpdateTheLibrary() throws {
        // The authorities have been replaced since. The list is right, and the shipped root does not know them.
        let old = CustodyVerifier(try SealedAuthority().parsedRoot(), isShipped: true)
        refused(4, "custody_signature_invalid", ending: CustodyVerifier.shippedRootNote) {
            try check(old, [pair(list), pair(list)])
        }
    }

    func testTheClientsTimeMustBeInItsRange() {
        for time: Int64 in [-1, (1 << 53) + 1, .max, .min] {
            refused(4, "invalid_clock") { try check(try newVerifier(), [pair(list), nil], now: time) }
        }
    }

    // MARK: - The history

    func testAnOlderListIsRefusedAfterANewerOneAndSoAreOtherBytesOfItsTime() throws {
        let verifier = try newVerifier()
        let (older, newer) = (pair(list), pair(listAt(100)))
        try check(verifier, [older, nil])
        try check(verifier, [newer, nil])
        try check(verifier, [newer, older])
        refused(4, "custody_list_rollback") { try check(verifier, [older, nil]) }
        refused(4, "custody_list_conflict") { try check(verifier, [pair(listAt(100) + [32]), nil]) }
        // The history lasts when the root is updated.
        verifier.use(try authority.parsedRoot())
        refused(4, "custody_list_rollback") { try check(verifier, [older, nil]) }
    }

    func testANewerListCountsEvenWhenItNoLongerHasTheImageAndARefusedOneDoesNot() throws {
        let removed = pair(listAt(100) { $0["image_digests"] = [.text(digest(of: "another image"))] })
        let verifier = try newVerifier()
        try check(verifier, [unsigned(listAt(300)), pair(list)])
        refused(5, "image_digest_not_in_custody_list") { try check(verifier, [removed, pair(list)]) }
        refused(4, "custody_list_rollback") { try check(verifier, [pair(list), nil]) }
        // A document that the token does not cover moves nothing.
        let fresh = try newVerifier()
        let answer = holder.answer(
            document: holder.document { [now] in $0["as_of"] = .number(now - 61) }, att: holder.att(holder.document()))
        refused(3, "document_binding_mismatch") { try check(fresh, [pair(listAt(100)), nil], answer: answer) }
        try check(fresh, [pair(list), nil])
    }

    func testACheckKeepsEveryListThatVerifiedAndStandsWhateverItsTimes() throws {
        let ahead = pair(listAt(3600 + 301)) { $0.at = unitNow + 60 }
        let freshness = try check(try newVerifier(), [ahead, pair(list)]).freshness
        XCTAssertEqual(freshness.lists.map { $0.issuedAt - now }, [301, -3600])
        XCTAssertEqual(freshness.list.issuedAt, now - 3600)
        // One that is older than the document's list does not stand.
        XCTAssertEqual(try check(try newVerifier(), [pair(listAt(-1)), pair(list)]).freshness.lists.count, 1)
    }

    func testADecisionHoldsTheHistoryAsItIsAtThatMoment() throws {
        let verifier = try newVerifier()
        let key = try check(verifier, [pair(list), nil])
        func decide(_ of: CheckedSealingKey, _ other: CustodyList? = nil) throws -> String {
            try verifier.deciding(of) { remember in
                try remember(other)
                return "held"
            }
        }
        XCTAssertEqual(try decide(key), "held")
        let newer = try check(verifier, [pair(listAt(100)), nil])
        refused(4, "custody_list_superseded") { try decide(key) }
        XCTAssertEqual(try decide(newer), "held")
        // A still newer list that the decision itself selects becomes the newest known one.
        var newest = newer.freshness.list
        newest.issuedAt += 50
        newest.sha256 = String(repeating: "1", count: 64)
        XCTAssertEqual(try decide(key, newest), "held")
        refused(4, "custody_list_superseded") { try decide(newer) }
        var changed = newest
        changed.sha256 = String(repeating: "2", count: 64)
        refused(4, "custody_list_conflict") { try decide(key, changed) }
        refused(4, "custody_list_superseded") { try decide(newer, newer.freshness.list) }
        refused(4, "custody_list_rollback") { try check(verifier, [pair(listAt(100)), nil]) }
        // A key whose list an earlier root verified is not decided on, and nothing runs.
        verifier.updateFailed()
        refused(4, "custody_list_superseded") { try decide(key) }
        verifier.use(try authority.parsedRoot())
        refused(4, "sigstore_root_changed") { try verifier.deciding(newer) { _ in XCTFail("it ran") } }
    }

    func testADecisionThatIsRefusedLeavesTheHistoryFree() throws {
        let verifier = try newVerifier()
        let key = try check(verifier, [pair(list), nil])
        XCTAssertThrowsError(try verifier.deciding(key) { _ in throw SealedCryptoFailure() })
        XCTAssertEqual(try verifier.deciding(key) { _ in 1 }, 1)
    }

    func testChecksAtTheSameTimeLeaveTheNewestList() async throws {
        let verifier = try newVerifier()
        let pairs = (0..<24).map { pair(listAt(Int64($0))) }
        await withTaskGroup(of: Void.self) { group in
            for pair in pairs.shuffled() { group.addTask { _ = try? self.check(verifier, [pair, nil]) } }
        }
        XCTAssertNoThrow(try check(verifier, [pairs[23], nil]))
        refused(4, "custody_list_rollback") { try check(verifier, [pairs[22], nil]) }
    }
}
#endif
