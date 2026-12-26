#if canImport(CryptoKit)
import CryptoKit
import XCTest
@testable import TrustedRouter

/// The proof that a custody list's bundle brings: each rule alone, by a bundle
/// in which everything else holds.
final class SealedProofTests: XCTestCase {
    private typealias Edit = (inout BundleEdits) -> Void
    private static let authority = SealedAuthority()
    private static let other = SealedAuthority()
    private var authority: SealedAuthority { Self.authority }
    private let list = SealedHolder().list()

    private static let digest = "it names the digest of another list"
    private static let spelling = "its certificate or its signature is not canonical base64"
    private static let der = SealedProofFailure.der.rule
    private static let form = SealedProofFailure.certificate.rule
    private static let kind = SealedProofFailure.unknownKey.rule
    private static let critical = SealedProofFailure.unknownExtension.rule
    private static let signers = "the signer's certificate is not one for signing code"
    private static let above = "a certificate of the chain may not sign the one below it"
    private static let time = "a certificate of its chain was not valid at the log time"
    private static let authorities = "no authority of the Sigstore root signed its certificate"
    private static let timestamp = "no certificate log of the Sigstore root signed its certificate"
    private static let entryForm = "its log entry is not in the form that is taken"
    private static let logs = "no log of the Sigstore root that was in use then has its entry"
    private static let promise = "the log did not sign the time of its entry"
    private static let inclusion = "its entry is not proven to be in the log's tree"
    private static let head = "the log did not sign the head of that tree"
    private static let about = "its log entry is about something else"
    private static let signature = "its signature does not verify over the list's bytes"
    private static let identity = "it was signed by something other than the workflow for custody lists"
    private static let vouched = "someone else vouched for its signer"

    /// Verifies a pair and gives the rule that it broke, or nil.
    private func broken(_ pair: CustodyPair, by root: SealedTrustRoot? = nil) throws -> String? {
        do {
            try CustodyBundle(parsing: pair.bundle).verify(pair.raw, by: try root ?? authority.parsedRoot())
            return nil
        } catch let failure as SealedProofFailure {
            return failure.rule
        }
    }

    private func check(
        _ cases: [(String, String?, Edit)], by root: SealedTrustRoot? = nil, line: UInt = #line
    ) throws {
        for (name, rule, edit) in cases {
            XCTAssertEqual(try broken(authority.pair(list, edit), by: root), rule, name, line: line)
        }
    }

    func testAListSignedAsTheRealOneIsVerifies() throws {
        XCTAssertNil(try broken(authority.pair(list)))
        // The other curve and hash, as the shared vectors have them, and one authority alone.
        let small = SealedAuthority(kind: .p256)
        XCTAssertNil(try broken(small.pair(list), by: small.parsedRoot()))
        XCTAssertNil(try broken(small.pair(list), by: small.parsedRoot {
            // The order of the certificates below the last one says nothing.
            $0["tlogs"] = .list([["note": 1], 5] + $0["tlogs"]!.items)
        }))
    }

    // MARK: - The spelling and the digest

    func testWhatTheBundleSaysOfItself() throws {
        let otherDigest = MadeJSON.text(base64(sha(Array("other".utf8))))
        func digest(_ edit: @escaping (inout MadeJSON) -> Void) -> Edit {
            { $0.bundle = { edit(&$0["messageSignature"]!["messageDigest"]!) } }
        }
        try check([
            ("no digest", nil, { $0.bundle = { $0["messageSignature"]!["messageDigest"] = nil } }),
            ("a digest that is null", nil, { $0.bundle = { $0["messageSignature"]!["messageDigest"] = .some(.null) } }),
            ("the digest of another list", Self.digest, digest { $0["digest"] = otherDigest }),
            ("no text of a digest", Self.digest, digest { $0["digest"] = nil }),
            ("an empty digest", Self.digest, digest { $0["digest"] = "" }),
            ("a digest that is a list", Self.digest, digest { $0["digest"] = [$0["digest"]!] }),
            ("another member beside the digest", Self.digest, digest { $0["unit"] = 1 }),
            ("a certificate with a line feed", Self.spelling, {
                $0.bundle = { bundle in
                    let given = bundle["verificationMaterial"]!["certificate"]!["rawBytes"]!.string
                    bundle["verificationMaterial"]!["certificate"]!["rawBytes"] = .text(given + "\n")
                }
            }),
            ("no certificate", Self.spelling, {
                $0.bundle = { $0["verificationMaterial"]!["certificate"]!["rawBytes"] = nil }
            }),
            ("a signature with more padding", Self.spelling, {
                $0.bundle = { bundle in
                    let given = bundle["messageSignature"]!["signature"]!.string
                    bundle["messageSignature"]!["signature"] = .text(given + "=")
                }
            }),
            ("no signature", Self.spelling, { $0.bundle = { $0["messageSignature"]!["signature"] = nil } })
        ])
    }

    func testADigestsTextIsReadAsPythonReadsIt() throws {
        let url = Bundle.module.url(forResource: "digest-spellings", withExtension: "json")!
        let file = Vector(raw: try JSONSerialization.jsonObject(with: Data(contentsOf: url)), path: "spellings")
        XCTAssertGreaterThan(file["cases"].entries.count, 15)
        for entry in file["cases"].entries {
            let read = CustodyBundle.readBase64(entry["digest"].utf8[...])
            XCTAssertEqual(read, entry["bytes"].isNull ? nil : entry["bytes"].hex, entry["name"].text)
        }
    }

    // MARK: - The certificate

    func testDERIsReadInOneSpellingOnly() throws {
        func content(_ bytes: [UInt8]) -> [UInt8]? {
            (try? SealedDER.only(bytes[...], bytes.first ?? 0)).map { Array($0.content) }
        }
        let long = [UInt8](repeating: 7, count: 128)
        XCTAssertEqual(content([4, 0]), [])
        XCTAssertEqual(content([4, 2, 8, 9]), [8, 9])
        XCTAssertEqual(content([4, 0x81, 128] + long), long)
        for (name, bytes) in [
            ("nothing", []), ("a tag alone", [4]), ("a tag of more than one byte", [0x3F, 2, 8, 9]),
            ("too little content", [4, 3, 8, 9]), ("a byte after it", [4, 2, 8, 9, 0]),
            ("a short length in the long form", [4, 0x81, 2, 8, 9]), ("a zero before a length", [4, 0x82, 0, 128] + long),
            ("a length without an end", [0x30, 0x80, 4, 2, 8, 9, 0, 0]), ("a length that is cut", [4, 0x82, 1]),
            ("a length of nine bytes", [4, 0x89, 1, 0, 0, 0, 0, 0, 0, 0, 128] + long),
            ("the longest length of all", [4, 0xFF] + [UInt8](repeating: 0xFF, count: 127))
        ] as [(String, [UInt8])] {
            XCTAssertNil(content(bytes), name)
        }
        XCTAssertThrowsError(try SealedDER.only([4, 0], SealedDER.Tag.sequence))
    }

    func testATimeIsReadInOneSpellingOnly() throws {
        func seconds(_ tag: UInt8, _ text: String) -> Int64? {
            try? SealedDER.only(MadeDER.der(tag, Array(text.utf8))[...], tag).time()
        }
        let (short, long) = (SealedDER.Tag.utcTime, SealedDER.Tag.generalizedTime)
        XCTAssertEqual(seconds(short, "700101000001Z"), 1)
        XCTAssertEqual(seconds(short, "500101000000Z"), -631_152_000)
        XCTAssertEqual(seconds(short, "491231235959Z"), 2_524_607_999)
        XCTAssertEqual(seconds(long, "20500101000000Z"), 2_524_608_000)
        for (tag, text) in [
            (short, "7001010000Z"), (short, "700101000001"), (short, "700101000001+"), (short, "7001010000011Z"),
            (short, "700101000001.5Z"), (short, "70010100000 Z"), (short, "20500101000000Z"), (short, "700101000060Z"),
            (long, "20491231235959Z"), (long, "20500101000000"), (long, "20500101000000+"), (long, "20500101000000.5Z"),
            (long, "205001010000001Z"), (long, "500101000000Z"), (4, "700101000001Z")
        ] as [(UInt8, String)] {
            XCTAssertNil(seconds(tag, text), text)
        }
    }

    func testAKeyIsAWholePointOnOneOfTheTwoCurves() throws {
        let (small, large) = (CurveSigner(), CurveSigner(.p384))
        let (points, names) = ((Array(small.info.suffix(65)), Array(large.info.suffix(97))), ("1.2.840.10045.3.1.7", "1.3.132.0.34"))
        func read(_ curve: String, _ point: [UInt8], algorithm: String = "1.2.840.10045.2.1") throws -> SealedCurveKey {
            let info = MadeDER.sequence(
                MadeDER.sequence(MadeDER.oid(algorithm), MadeDER.oid(curve)), MadeDER.der(3, [0] + point))
            return try SealedCurveKey(try SealedDER.only(info[...], SealedDER.Tag.sequence))
        }
        XCTAssertEqual(try read(names.0, points.0).curve, .p256)
        XCTAssertEqual(try read(names.1, points.1).curve, .p384)
        XCTAssertEqual(try read(names.0, points.0).point, points.0)
        for (name, run) in [
            ("a point that is cut", { try read(names.0, points.0.dropLast()) }),
            ("a point with a byte more", { try read(names.0, points.0 + [0]) }),
            ("the other curve's point", { try read(names.0, points.1) }),
            ("the other curve's point again", { try read(names.1, points.0) }),
            ("a point that says its sign too", { try read(names.0, [6 | points.0[64] & 1] + points.0.dropFirst()) }),
            ("a point without its form", { try read(names.1, [0] + points.1.dropFirst()) }),
            ("a third curve", { try read("1.3.132.0.10", points.0) }),
            ("another algorithm", { try read(names.0, points.0, algorithm: "1.3.132.1.12") })
        ] as [(String, () throws -> SealedCurveKey)] {
            XCTAssertThrowsError(try run(), name) { XCTAssertEqual(($0 as? SealedProofFailure)?.rule, Self.kind, name) }
        }
        // A point that is not on the curve is found out when it is used.
        let off = try read(names.0, [4] + [UInt8](repeating: 1, count: 64))
        XCTAssertFalse(try off.signed([1], small.sign([1])[...], .sha256))
    }

    func testASignatureIsReadInOneSpellingOnly() throws {
        func number(_ bytes: [UInt8]) -> [UInt8] { MadeDER.der(2, bytes) }
        let good = MadeDER.sequence(number([5]), number([0, 0x80]))
        XCTAssertTrue(SealedCurveKey.isSignature(good[...]))
        for (name, bytes) in [
            ("a byte after it", good + [0]), ("one number", MadeDER.sequence(number([5]))),
            ("a third number", MadeDER.sequence(number([5]), number([6]), number([7]))),
            ("a zero before a number", MadeDER.sequence(number([0, 5]), number([6]))),
            ("a second number below zero", MadeDER.sequence(number([5]), number([0x80]))),
            ("an empty number", MadeDER.sequence(number([]), number([6]))),
            ("a set", MadeDER.der(0x31, number([5]), number([6]))),
            ("other values", MadeDER.sequence(MadeDER.octets([5]), number([6]))), ("nothing", [])
        ] as [(String, [UInt8])] {
            XCTAssertFalse(SealedCurveKey.isSignature(bytes[...]), name)
        }
    }

    func testACertificateInAnotherSpellingOrForm() throws {
        // What the log saw has to be the changed certificate too, so each change is made before it signs.
        try check([
            ("a byte after it", Self.der, { $0.encoded = { $0.append(0) } }),
            ("a length that is not the shortest", Self.der, { $0.encoded = { $0.replaceSubrange(1...1, with: [0x83, 0]) } }),
            ("a length without an end", Self.der, { $0.encoded = { $0.replaceSubrange(1...3, with: [0x80]) } }),
            ("cut short", Self.der, { $0.encoded = { $0.removeLast() } }),
            ("a serial number below zero", Self.der, { $0.certificate = { $0.serial = [2, 1, 0x80] } }),
            ("a serial number with a zero before it", Self.der, { $0.certificate = { $0.serial = [2, 2, 0, 1] } }),
            ("version 1", Self.form, { $0.certificate = { $0.version = [0xA0, 3, 2, 1, 0] } }),
            ("no version", Self.der, { $0.certificate = { $0.version = [] } }),
            ("another algorithm inside", Self.form, {
                $0.certificate = { $0.innerAlgorithm = MadeDER.sequence(MadeDER.oid("1.2.840.10045.4.3.2")) }
            }),
            ("a parameter beside the algorithm", Self.der, {
                $0.certificate = {
                    $0.innerAlgorithm = MadeDER.sequence(MadeDER.oid("1.2.840.10045.4.3.3"), [5, 0])
                    $0.outerAlgorithm = $0.innerAlgorithm
                }
            }),
            ("a signature with SHA-512", Self.kind, {
                $0.certificate = {
                    $0.innerAlgorithm = MadeDER.sequence(MadeDER.oid("1.2.840.10045.4.3.4"))
                    $0.outerAlgorithm = $0.innerAlgorithm
                }
            }),
            ("a field after the extensions", Self.der, { $0.certificate = { $0.more = [5, 0] } }),
            ("an extension twice", Self.form, {
                $0.certificate = { $0.extensions.append($0.extensions.first { $0.name == CertificateParts.issuerText }!) }
            }),
            ("a flag that spells its default", Self.der, {
                $0.certificate = { $0.extensions[$0.extensions.count - 1].flag = [1, 1, 0] }
            }),
            ("a flag in another spelling", Self.der, { $0.certificate = { $0.extensions[0].flag = [1, 1, 1] } }),
            ("a time in the form for later years", Self.der, {
                $0.certificate = { [at = $0.at] in
                    let text = MadeDER.time(at - 60)
                    $0.notBefore = MadeDER.der(0x18, Array("20".utf8) + text.dropFirst(2))
                }
            }),
            ("a time without its seconds", Self.der, {
                $0.certificate = { $0.notBefore = MadeDER.der(0x17, Array("2701280031Z".utf8)) }
            }),
            ("a time on a day that there is not", Self.der, {
                $0.certificate = { $0.notBefore = MadeDER.der(0x17, Array("260229003110Z".utf8)) }
            }),
            ("a key of another kind", Self.kind, {
                $0.certificate = { $0.info = MadeDER.sequence(MadeDER.sequence(MadeDER.oid("1.3.101.112")), [3, 33, 0] + [UInt8](repeating: 1, count: 32)) }
            }),
            ("a compressed point", Self.kind, {
                $0.certificate = { parts in
                    let point = [2] + parts.info.suffix(64).prefix(32)
                    parts.info = MadeDER.sequence(
                        MadeDER.sequence(MadeDER.oid("1.2.840.10045.2.1"), MadeDER.oid("1.2.840.10045.3.1.7")),
                        MadeDER.der(3, [0] + point))
                }
            }),
            ("a point under the other curve's name", Self.kind, {
                $0.certificate = { parts in
                    parts.info = MadeDER.sequence(
                        MadeDER.sequence(MadeDER.oid("1.2.840.10045.2.1"), MadeDER.oid("1.3.132.0.34")),
                        MadeDER.der(3, [0] + parts.info.suffix(65)))
                }
            })
        ])
    }

    func testWhatTheSignersCertificateMayBeUsedFor() throws {
        let purposes = { (names: [String]) in MadeDER.sequence(names.flatMap { MadeDER.oid($0) }) }
        try check([
            ("an unknown critical extension", Self.critical, {
                $0.certificate = { $0.extensions.append(.init(name: "1.2.3.4", isCritical: true, value: [5, 0])) }
            }),
            ("the same, not critical", nil, {
                $0.certificate = { $0.extensions.append(.init(name: "1.2.3.4", isCritical: false, value: [5, 0])) }
            }),
            ("a certificate that says that it is no authority", nil, {
                $0.certificate = { $0[CertificateParts.basicConstraints] = MadeDER.sequence() }
            }),
            ("an authority's certificate", Self.signers, {
                $0.certificate = { $0[CertificateParts.basicConstraints] = MadeDER.sequence(MadeDER.yes) }
            }),
            ("no key usage", Self.signers, { $0.certificate = { $0[CertificateParts.keyUsage] = nil } }),
            ("a key that may not sign data", Self.signers, {
                $0.certificate = { $0[CertificateParts.keyUsage] = [3, 2, 5, 0x20] }
            }),
            ("a key usage with a bit too many", Self.der, {
                $0.certificate = { $0[CertificateParts.keyUsage] = [3, 2, 6, 0x80] }
            }),
            ("no purposes", Self.signers, { $0.certificate = { $0[CertificateParts.extendedKeyUsage] = nil } }),
            ("a server's purpose", Self.signers, {
                $0.certificate = { $0[CertificateParts.extendedKeyUsage] = purposes(["1.3.6.1.5.5.7.3.1"]) }
            }),
            ("signing code among other purposes", nil, {
                $0.certificate = {
                    $0[CertificateParts.extendedKeyUsage] = purposes(["1.3.6.1.5.5.7.3.3", "1.3.6.1.5.5.7.3.1"])
                }
            }),
            ("a certificate that had ended", Self.time, { $0.signedAt = unitNow - 541 }),
            ("its last second", nil, { $0.signedAt = unitNow - 540 }),
            ("a certificate that had not begun", Self.time, { $0.signedAt = unitNow + 61 }),
            ("its first second", nil, { $0.signedAt = unitNow + 60 })
        ])
    }

    func testTheCertificatesAboveTheSigners() throws {
        typealias Parts = (inout CertificateParts) -> Void
        let nothing: Parts = { _ in }
        let constraints = CertificateParts.basicConstraints
        let cases: [(String, String?, Parts, Parts)] = [
            ("an intermediate that is no authority", Self.above, { $0[constraints] = MadeDER.sequence() }, nothing),
            ("an intermediate that says nothing", Self.above, { $0[constraints] = nil }, nothing),
            ("constraints that are not critical", Self.above, { $0.setCritical(constraints, false) }, nothing),
            ("a limit without the word that it is an authority", Self.form, {
                $0[constraints] = MadeDER.sequence([2, 1, 0])
            }, nothing),
            ("a limit of three bytes", Self.form, nothing, {
                $0[constraints] = MadeDER.sequence(MadeDER.yes, [2, 3, 1, 0, 0])
            }),
            ("an intermediate that may not sign certificates", Self.above, {
                $0[CertificateParts.keyUsage] = [3, 2, 1, 2]
            }, nothing),
            ("an intermediate for another purpose", Self.above, {
                $0[CertificateParts.extendedKeyUsage] = MadeDER.sequence(MadeDER.oid("1.3.6.1.5.5.7.3.1"))
            }, nothing),
            ("an intermediate without purposes", nil, { $0[CertificateParts.extendedKeyUsage] = nil }, nothing),
            ("an unknown critical extension in the intermediate", Self.critical, {
                $0.extensions.append(.init(name: "2.5.29.30", isCritical: true, value: MadeDER.sequence()))
            }, nothing),
            ("an intermediate that had ended", Self.time, { $0.notAfter = MadeDER.time(unitNow - 1) }, nothing),
            ("an intermediate that had not begun", Self.time, { $0.notBefore = MadeDER.time(unitNow + 1) }, nothing),
            ("a root that lets no authority stand below it", Self.above, nothing, {
                $0[constraints] = MadeDER.sequence(MadeDER.yes, [2, 1, 0])
            }),
            ("a root without such a limit", nil, nothing, { $0[constraints] = MadeDER.sequence(MadeDER.yes) }),
            ("a root that had ended", Self.time, nothing, { $0.notAfter = MadeDER.time(unitNow - 1) }),
            ("an unknown critical extension in the root", Self.critical, nothing, {
                $0.extensions.append(.init(name: "1.2.3.4", isCritical: true, value: [5, 0]))
            }),
            ("a root that may not sign certificates", Self.above, nothing, { $0[CertificateParts.keyUsage] = nil })
        ]
        for (name, rule, middle, root) in cases {
            let made = SealedAuthority(middle: middle, root: root)
            XCTAssertEqual(try broken(made.pair(list), by: made.parsedRoot()), rule, name)
        }
    }

    func testTheSignaturesAndNamesOfTheChain() throws {
        XCTAssertEqual(try broken(Self.other.pair(list)), Self.logs)
        // Another authority with the same names, its log and its certificate log trusted.
        let foreign = try Self.other.parsedRoot { root in
            root["certificateAuthorities"] = SealedProofTests.member("certificateAuthorities", of: self.authority)
        }
        XCTAssertEqual(try broken(Self.other.pair(list), by: foreign), Self.authorities)
        // An intermediate that another key signed, under the same root's name.
        let made = SealedAuthority(signsMiddle: CurveSigner(.p384))
        XCTAssertEqual(try broken(made.pair(list), by: made.parsedRoot()), Self.authorities)
        // The names alone: the keys and the signatures are right.
        let renamed = SealedAuthority(middle: { $0.issuer = MadeDER.name("Someone else") })
        XCTAssertEqual(try broken(renamed.pair(list), by: renamed.parsedRoot()), Self.authorities)
        try check([
            ("a signer under another issuer's name", Self.authorities, {
                $0.certificate = { $0.issuer = MadeDER.name("Someone else") }
            }),
            ("a changed certificate", Self.authorities, {
                $0.certificate = { $0.serial = [2, 4, 0x11, 0x22, 0x33, 0x44] }
                // One bit, after the authority signed.
                $0.encoded = { bytes in
                    let text = Data(bytes)
                    bytes[text.range(of: Data([2, 4, 0x11, 0x22, 0x33, 0x44]))!.lowerBound + 5] ^= 1
                }
            })
        ])
        // The time in which the authority itself was trusted.
        let past = try authority.parsedRoot {
            $0["certificateAuthorities"]![0]["validFor"] = ["start": "2000-01-01T00:00:00Z", "end": "2027-01-28T00:00:00Z"]
        }
        XCTAssertEqual(try broken(authority.pair(list), by: past), Self.authorities)
        let future = try authority.parsedRoot {
            $0["certificateAuthorities"]![0]["validFor"] = ["start": "2028-01-01T00:00:00Z"]
        }
        XCTAssertEqual(try broken(authority.pair(list), by: future), Self.authorities)
        // Two authorities: the one that signed is found behind the other.
        let both = try authority.parsedRoot { root in
            let second = root["certificateAuthorities"]!.items
            root["certificateAuthorities"] = .list(
                SealedProofTests.member("certificateAuthorities", of: Self.other).items + second)
        }
        XCTAssertNil(try broken(authority.pair(list), by: both))
    }

    /// The last certificate that the file lists is what it trusts, whether or not that one signed itself.
    func testAChainEndsAtTheLastCertificateThatTheFileLists() throws {
        let chain = { (authority: SealedAuthority, places: [Int]) in
            try authority.parsedRoot { root in
                let listed = root["certificateAuthorities"]![0]["certChain"]!["certificates"]!
                root["certificateAuthorities"]![0]["certChain"]!["certificates"] = .list(places.map { listed[$0] })
            }
        }
        XCTAssertNil(try broken(authority.pair(list), by: chain(authority, [0, 1])))
        // An intermediate can be the anchor.
        XCTAssertNil(try broken(authority.pair(list), by: chain(authority, [0])))
        // The root first and the intermediate last: the path ends at the root, which is not the last one.
        XCTAssertEqual(try broken(authority.pair(list), by: chain(authority, [1, 0])), Self.authorities)
        // Certificates that do not lead to the last one.
        XCTAssertEqual(try broken(authority.pair(list), by: chain(authority, [1])), Self.authorities)
        // The signer's own certificate as the anchor: nobody vouched for it.
        let pair = authority.pair(list)
        let own = SealedJSON.read(pair.bundle)!.value["verificationMaterial"]!["certificate"]!["rawBytes"]!.string!.string
        let alone = try authority.parsedRoot {
            $0["certificateAuthorities"]![0]["certChain"]!["certificates"] = [["rawBytes": .text(own)]]
        }
        XCTAssertEqual(try broken(pair, by: alone), Self.authorities)
        // An anchor has to be valid at the log time and to be allowed to sign, like the others.
        for (rule, edit) in [
            (Self.time, { $0.notAfter = MadeDER.time(unitNow - 1) }),
            (Self.above, { $0[CertificateParts.basicConstraints] = MadeDER.sequence() })
        ] as [(String, (inout CertificateParts) -> Void)] {
            let made = SealedAuthority(middle: edit)
            XCTAssertEqual(try broken(made.pair(list), by: chain(made, [0])), rule)
        }
    }

    private static func member(_ name: String, of authority: SealedAuthority) -> MadeJSON {
        var found = MadeJSON.null
        _ = authority.trustedRoot { found = $0[name]! }
        return found
    }

    // MARK: - The certificate log

    func testTheCertificateLogsTimestamp() throws {
        let later = try authority.parsedRoot {
            $0["ctlogs"]![0]["publicKey"]!["validFor"] = ["start": "2027-01-28T01:33:21Z"]
        }
        let ended = try authority.parsedRoot {
            $0["ctlogs"]![0]["publicKey"]!["validFor"] = ["start": "2000-01-01T00:00:00Z", "end": "2027-01-28T01:33:19.999Z"]
        }
        // unitNow is 2027-01-28T01:33:20Z.
        XCTAssertEqual(SealedDate.seconds(SealedText("2027-01-28T01:33:20Z")), unitNow)
        try check([("a log that was not in use yet", Self.timestamp, { _ in })], by: later)
        try check([
            ("a log that was no longer in use", Self.timestamp, { _ in }),
            ("the last second of that log", nil, { $0.signedAt = unitNow - 1 })
        ], by: ended)
        let stranger = CurveSigner()
        try check([
            ("no timestamp", Self.timestamp, { $0.timestamps = { $0 = [] } }),
            ("over other bytes", Self.timestamp, { $0.timestamp = { $0.more = [0] } }),
            ("over another certificate", Self.timestamp, { $0.timestamp = { $0.before[$0.before.count - 1] ^= 1 } }),
            ("for another issuer", Self.timestamp, { $0.timestamp = { $0.issuerInfo = $0.log.info } }),
            ("of a log that is not in the root", Self.timestamp, {
                $0.timestamp = { $0.log = stranger; $0.logId = sha(stranger.info) }
            }),
            ("of another key under the log's id", Self.timestamp, { $0.timestamp = { $0.log = stranger } }),
            ("of version 2", Self.timestamp, { $0.timestamp = { $0.version = 1 } }),
            // The two lengths of 2 bytes, the version, the log's id: neither of those two is signed.
            ("of version 2 in its spelling alone", Self.timestamp, { $0.timestamps = { $0[4] = 1 } }),
            ("under another log's id, though a known log signed it", Self.timestamp, { $0.timestamps = { $0[5] ^= 1 } }),
            ("with another algorithm", Self.timestamp, { $0.timestamp = { $0.algorithms = [5, 3] } }),
            ("with extensions that the log signed", nil, { $0.timestamp = { $0.extensions = [1, 2, 3] } }),
            ("of a time that no root names", Self.timestamp, { $0.timestamp = { $0.milliseconds = .max } }),
            ("with a signature that is no DER", Self.timestamp, { $0.timestamp = { $0.signature = { $0.append(0) } } }),
            ("two timestamps", Self.timestamp, {
                $0.timestamps = { content in
                    let item = Array(content.dropFirst(2))
                    content = bigEndian(item.count * 2, 2) + item + item
                }
            }),
            ("a byte after the timestamp", Self.timestamp, {
                $0.timestamps = { content in
                    let item = Array(content.dropFirst(4)) + [0]
                    content = bigEndian(item.count + 2, 2) + bigEndian(item.count, 2) + item
                }
            }),
            ("a byte after the list of timestamps", Self.timestamp, { $0.timestamps = { $0.append(0) } }),
            ("a list that is cut short", Self.timestamp, { $0.timestamps = { $0.removeLast() } }),
            ("a list of nothing", Self.timestamp, { $0.timestamps = { $0 = [0, 0] } })
        ])
    }

    // MARK: - The transparency log

    func testTheLogEntryAndItsTime() throws {
        try check([
            ("another kind of entry", Self.entryForm, { $0.entry = { $0["kindVersion"]!["kind"] = "dsse" } }),
            ("another version", Self.entryForm, { $0.entry = { $0["kindVersion"]!["version"] = "0.0.2" } }),
            ("no kind", Self.entryForm, { $0.entry = { $0["kindVersion"] = nil } }),
            ("no body", Self.entryForm, { $0.entry = { $0["canonicalizedBody"] = nil } }),
            ("a body that is not canonical base64", Self.entryForm, {
                $0.entry = { $0["canonicalizedBody"] = .text($0["canonicalizedBody"]!.string + "\n") }
            }),
            ("no place in the log", Self.entryForm, { $0.entry = { $0["logIndex"] = nil } }),
            ("a place below zero", Self.entryForm, { $0.entry = { $0["logIndex"] = "-4" } }),
            ("the place as a number", nil, { $0.entry = { $0["logIndex"] = 1_000_004 } }),
            ("no log", Self.entryForm, { $0.entry = { $0["logId"] = nil } }),
            ("another log", Self.logs, { $0.entry = { $0["logId"]!["keyId"] = .text(base64(sha([1]))) } }),
            ("a promise for another time", Self.promise, { $0.promise = { $0["integratedTime"] = .number(unitNow - 1) } }),
            ("a promise for another place", Self.promise, { $0.promise = { $0["logIndex"] = 3 } }),
            ("a promise for another log", Self.promise, { $0.promise = { $0["logID"] = .text(hexText(sha([1]))) } }),
            ("a promise for another entry", Self.promise, { $0.promise = { $0["body"] = "AAAA" } }),
            ("another time than the promise's", Self.promise, {
                $0.entry = { $0["integratedTime"] = .text("\(unitNow + 1)") }
            }),
            ("a promise of nobody", Self.entryForm, { $0.entry = { $0["inclusionPromise"] = .object([]) } })
        ])
        let window = { (start: String, end: String) in
            try self.authority.parsedRoot { $0["tlogs"]![0]["publicKey"]!["validFor"] = ["start": .text(start), "end": .text(end)] }
        }
        try check(
            [("a log that was not in use yet", Self.logs, { _ in })],
            by: window("2027-01-28T01:33:21Z", "2100-01-01T00:00:00Z"))
        try check(
            [("a log that was no longer in use", Self.logs, { _ in })],
            by: window("2000-01-01T00:00:00Z", "2027-01-28T01:33:19Z"))
        try check(
            [("the one second of a log", nil, { _ in })], by: window("2027-01-28T01:33:20Z", "2027-01-28T01:33:20Z"))
    }

    func testTheEntrysPlaceInTheTree() throws {
        func proof(_ edit: @escaping (inout MadeJSON) -> Void) -> Edit {
            { $0.entry = { edit(&$0["inclusionProof"]!) } }
        }
        try check([
            ("no proof", Self.entryForm, { $0.entry = { $0["inclusionProof"] = nil } }),
            ("no hashes", Self.entryForm, proof { $0["hashes"] = nil }),
            ("too few hashes", Self.inclusion, proof { $0["hashes"] = .list(Array($0["hashes"]!.items.dropLast())) }),
            ("too many hashes", Self.inclusion, proof { $0["hashes"] = .list($0["hashes"]!.items + $0["hashes"]!.items) }),
            ("65 hashes", Self.entryForm, proof {
                $0["hashes"] = .list(Array(repeating: $0["hashes"]![0], count: 65))
            }),
            ("a hash of 31 bytes", Self.entryForm, proof { $0["hashes"]![0] = .text(base64(Array(repeating: 1, count: 31))) }),
            ("a changed hash", Self.inclusion, proof { $0["hashes"]![1] = .text(base64(sha([1]))) }),
            ("another place", Self.inclusion, proof { $0["logIndex"] = "5" }),
            ("a place past the tree", Self.inclusion, proof { $0["logIndex"] = "7" }),
            ("no place", Self.entryForm, proof { $0["logIndex"] = nil }),
            ("a tree of no size", Self.inclusion, proof { $0["treeSize"] = "0" }),
            ("another root", Self.inclusion, proof { $0["rootHash"] = .text(base64(sha([1]))) }),
            ("no head", Self.head, proof { $0["checkpoint"] = nil })
        ])
    }

    func testTheHeadOfTheTree() throws {
        let stranger = CurveSigner()
        func signature(_ key: CurveSigner, _ head: String, _ id: [UInt8]) -> String {
            "\u{2014} unit.test " + base64(id.prefix(4) + key.sign(Array(head.utf8))) + "\n"
        }
        let id = sha(authority.log.info)
        func headOnly(_ note: String) -> String { String(note[..<note.range(of: "\n\n")!.lowerBound]) + "\n" }
        let log = authority.log
        try check([
            ("a changed size that the log did not sign", Self.head, {
                $0.note = { $0 = $0.replacingOccurrences(of: "\n7\n", with: "\n8\n") }
            }),
            ("a size that differs from the proof's, signed", Self.head, {
                $0.head = { $0 = $0.replacingOccurrences(of: "\n7\n", with: "\n8\n") }
            }),
            ("another root, signed", Self.head, { $0.head = { $0 = "unit.test - 1\n7\n\(base64(sha([1])))\n" } }),
            ("a root that is not canonical base64, signed", Self.head, {
                $0.head = { $0 = $0.replacingOccurrences(of: "=\n", with: "\n") }
            }),
            ("a further line, signed", nil, { $0.head = { $0 += "unit\n" } }),
            ("no first line", Self.head, { $0.head = { $0 = "\n" + $0.dropFirst("unit.test - 1\n".count) } }),
            ("two lines only", Self.head, { $0.head = { $0 = "unit.test - 1\n7\n" } }),
            ("signed by another key", Self.head, { $0.note = { $0 = headOnly($0) + "\n" + signature(stranger, headOnly($0), id) } }),
            ("under another log's id", Self.head, {
                $0.note = { $0 = headOnly($0) + "\n" + signature(log, headOnly($0), sha([1])) }
            }),
            ("signed the usual way again", nil, {
                $0.note = { $0 = headOnly($0) + "\n" + signature(log, headOnly($0), id) }
            }),
            ("signed twice", Self.head, {
                $0.note = { $0 += signature(log, headOnly($0), id) }
            }),
            ("a line that is not signed in place of the empty one", Self.head, {
                $0.note = { $0 = $0.replacingOccurrences(of: "\n\n", with: "\nunit\n") }
            }),
            ("no signature", Self.head, { $0.note = { $0 = headOnly($0) + "\n" } }),
            ("no line feed at its end", Self.head, { $0.note = { $0.removeLast() } }),
            ("text after it", Self.head, { $0.note = { $0 += "x" } }),
            ("a hyphen for the dash", Self.head, { $0.note = { $0 = $0.replacingOccurrences(of: "\u{2014}", with: "-") } }),
            ("nothing at all", Self.head, { $0.note = { $0 = "" } })
        ])
    }

    func testAProofIsReadAsTheTreeIsDefined() throws {
        // Every place in every tree of up to 17 leaves, against the definition itself.
        for size in 1...17 {
            let leaves = (0..<size).map { sha([0, UInt8($0)]) }
            for place in 0..<size {
                let (hashes, top) = SealedAuthority.proof(leaves, place)
                XCTAssertEqual(
                    try SealedLogEntry.root(of: leaves[place], at: Int64(place), in: Int64(size), hashes), top)
                XCTAssertNil(try SealedLogEntry.root(
                    of: leaves[place], at: Int64(place), in: Int64(size), hashes + [sha([1])]))
                // A place beyond the tree can have the same way up as one in it.
                for beyond in [size, 2 * size, 16, 32, 64] where place + beyond >= size {
                    XCTAssertNil(try SealedLogEntry.root(
                        of: leaves[place], at: Int64(place + beyond), in: Int64(size), hashes))
                }
                if !hashes.isEmpty {
                    XCTAssertNil(try SealedLogEntry.root(
                        of: leaves[place], at: Int64(place), in: Int64(size), Array(hashes.dropLast())))
                }
                XCTAssertNotEqual(
                    try SealedLogEntry.root(of: leaves[place], at: Int64((place + 1) % size), in: Int64(size), hashes),
                    size == 1 ? nil : top)
            }
        }
        XCTAssertNil(try SealedLogEntry.root(of: sha([]), at: -1, in: 1, []))
        XCTAssertNil(try SealedLogEntry.root(of: sha([]), at: .max, in: .max, []))
    }

    func testWhatTheEntryIsAbout() throws {
        let holder = SealedHolder()
        let otherList = holder.list { $0["issued_at"] = 1 }
        func hash(_ edit: @escaping (inout MadeJSON) -> Void) -> Edit {
            { $0.body = { edit(&$0["spec"]!["data"]!["hash"]!) } }
        }
        func recorded(_ edit: @escaping (String) -> String) -> Edit {
            {
                $0.body = { body in
                    let given = body["spec"]!["signature"]!["publicKey"]!["content"]!.string
                    let text = String(decoding: Data(base64Encoded: given)!, as: UTF8.self)
                    body["spec"]!["signature"]!["publicKey"]!["content"] = .text(base64(Array(edit(text).utf8)))
                }
            }
        }
        try check([
            ("another list", Self.about, hash { $0["value"] = .text(hexText(sha(otherList))) }),
            ("the digest in upper case", Self.about, hash { $0["value"] = .text($0["value"]!.string.uppercased()) }),
            ("another hash", Self.about, hash { $0["algorithm"] = "sha512" }),
            ("another kind", Self.about, { $0.body = { $0["kind"] = "intoto" } }),
            ("another version", Self.about, { $0.body = { $0["apiVersion"] = "0.0.2" } }),
            ("another signature", Self.about, { [authority] in
                $0.body = { $0["spec"]!["signature"]!["content"] = .text(base64(authority.log.sign([1]))) }
            }),
            ("another certificate", Self.about, recorded { [authority] _ in MadeDER.pem(authority.chain[0]) }),
            ("two certificates", Self.about, recorded { $0 + $0 }),
            ("the same certificate in longer lines", nil, recorded {
                let lines = $0.split(separator: "\n")
                return ([lines[0], Substring(lines[1..<(lines.count - 1)].joined()), lines[lines.count - 1]])
                    .joined(separator: "\n")
            }),
            ("a public key", Self.about, recorded { $0.replacingOccurrences(of: "CERTIFICATE", with: "PUBLIC KEY") }),
            ("another label in the first line", Self.about, recorded {
                $0.replacingOccurrences(of: "BEGIN CERTIFICATE", with: "BEGIN PUBLIC KEY")
            }),
            ("another label in the last line", Self.about, recorded {
                $0.replacingOccurrences(of: "END CERTIFICATE", with: "END PUBLIC KEY")
            }),
            ("no certificate", Self.about, { $0.body = { $0["spec"]!["signature"]!["publicKey"] = nil } }),
            ("a member given twice", Self.entryForm, {
                $0.bodyBytes = { $0 = Array("{\"kind\":\"hashedrekord\",".utf8) + $0.dropFirst() }
            }),
            ("no JSON", Self.entryForm, { $0.bodyBytes = { $0 = Array("no".utf8) } })
        ])
    }

    // MARK: - The signature and the names

    func testTheSignatureOverTheList() throws {
        let raw = list
        try check([
            ("a signature over other bytes", Self.signature, { $0.covered = raw + [32] }),
            ("a signature by a key on the other curve", Self.signature, { $0.signer = CurveSigner(.p384) }),
            ("the same, with the hash that is taken", Self.signature, {
                $0.signer = CurveSigner(.p384)
                $0.sign = { $0.signWithTheOtherHash($1) }
            })
        ])
        // The bundle of one list, beside another one.
        let bundle = authority.bundle(raw) { $0.bundle = { $0["messageSignature"]!["messageDigest"] = nil } }.utf8
        XCTAssertEqual(try broken(CustodyPair(raw: raw + [32], bundle: bundle)), Self.about)
    }

    func testTheNamesInTheCertificateAreComparedInFull() throws {
        let identity = CustodySigner.identity
        func named(_ names: [UInt8]...) -> Edit {
            { $0.certificate = { $0[CertificateParts.alternativeName] = MadeDER.sequence(names.flatMap { $0 }) } }
        }
        func uri(_ text: String) -> [UInt8] { MadeDER.der(0x86, Array(text.utf8)) }
        func issuer(text: String?, string: String?) -> Edit {
            {
                $0.certificate = {
                    $0[CertificateParts.issuerText] = text.map { Array($0.utf8) }
                    $0[CertificateParts.issuerString] = string.map { MadeDER.der(0x0C, Array($0.utf8)) }
                }
            }
        }
        let known = CustodySigner.issuer
        try check([
            ("another workflow", Self.identity, named(uri(identity.replacingOccurrences(of: "custody-list-gcp", with: "another")))),
            ("a name that the signer's matches as a pattern", Self.identity,
             named(uri(identity.replacingOccurrences(of: "github.com", with: "githubxcom")))),
            ("a name that starts with the signer's", Self.identity, named(uri(identity + "-2"))),
            ("a name that the signer's starts with", Self.identity, named(uri(String(identity.dropLast())))),
            ("a name with a zero byte after it", Self.identity, named(uri(identity + "\0"))),
            ("another branch", Self.identity, named(uri(identity.replacingOccurrences(of: "heads/main", with: "heads/other")))),
            ("two names", Self.identity, named(uri(identity), uri(identity))),
            ("the name as another kind", Self.identity, named(MadeDER.der(0x81, Array(identity.utf8)))),
            ("no name", Self.identity, { $0.certificate = { $0[CertificateParts.alternativeName] = nil } }),
            ("another issuer", Self.vouched, issuer(text: known + "/", string: known + "/")),
            ("another issuer in the first place", Self.vouched, issuer(text: known + "/", string: known)),
            ("another issuer in the second place", Self.vouched, issuer(text: known, string: known + "/")),
            ("no issuer", Self.vouched, issuer(text: nil, string: nil)),
            ("the issuer in the first place only", nil, issuer(text: known, string: nil)),
            ("the issuer in the second place only", nil, issuer(text: nil, string: known))
        ])
    }

    // MARK: - No input ends the process

    func testAChangedByteAnywhereNeverPasses() throws {
        let root = try authority.parsedRoot()
        let pair = authority.pair(list)
        // Whatever stands in the certificate's place, its reader refuses it or gives a certificate.
        let certificate = Data(base64Encoded: SealedJSON.read(pair.bundle)!.value["verificationMaterial"]!["certificate"]![
            "rawBytes"]!.string!.string)!
        for place in certificate.indices {
            for change in [UInt8(1), 0x80, 0xFF] {
                var changed = Array(certificate)
                changed[place] ^= change
                guard let read = try? SealedCertificate(parsing: changed) else { continue }
                XCTAssertNil(try? root.path(from: read, at: unitNow), "\(place)")
            }
            XCTAssertThrowsError(try SealedCertificate(parsing: Array(certificate.prefix(place))))
        }
        // And in the bundle's own text: a change that still verifies says the same.
        var kept = 0
        for place in stride(from: 0, to: pair.bundle.count, by: 7) {
            var changed = pair.bundle
            changed[place] ^= 1
            guard let bundle = try? CustodyBundle(parsing: changed), (try? bundle.verify(list, by: root)) != nil else {
                continue
            }
            kept += 1
            XCTAssertEqual(bundle.logTime, unitNow)
        }
        XCTAssertLessThan(kept, 5)
    }
}
#endif
