#if canImport(CryptoKit)
import XCTest
@testable import TrustedRouter

/// The files that stand-in trust hosts have, what was asked of them, and the time.
final class TrustTable: @unchecked Sendable {
    private let lock = NSLock()
    private var held: [String: TrustAnswer]
    private var asked: [(url: String, limit: Int)] = []
    private var seconds = unitNow
    private var passed: TimeInterval = 0
    /// What a host does before it answers.
    var before: @Sendable (_ url: String) async -> Void = { _ in }

    init(_ files: [String: [UInt8]] = [:]) {
        held = files.mapValues { .body($0) }
    }

    private func locked<Value>(_ body: () -> Value) -> Value {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    subscript(_ url: String) -> TrustAnswer? {
        get { locked { held[url] } }
        set { locked { held[url] = newValue } }
    }
    var fetched: [(url: String, limit: Int)] { locked { asked } }
    func forget() { locked { asked = [] } }
    /// Unix seconds.
    var now: Int64 {
        get { locked { seconds } }
        set { locked { seconds = newValue } }
    }
    var elapsed: TimeInterval {
        get { locked { passed } }
        set { locked { passed = newValue } }
    }

    var sources: TrustSources {
        TrustSources(
            fetch: { [self] url, limit in
                locked { asked.append((url, limit)) }
                await before(url)
                return self[url] ?? .notThere
            }, clock: { [self] in now }, elapsed: { [self] in elapsed })
    }
}

/// The update of the Sigstore root: each rule on the way from the metadata that
/// ships with this library to the newest trust root.
final class SealedRootUpdateTests: XCTestCase {
    private typealias Edit = (inout MadeJSON) -> Void
    private static let authority = SealedAuthority()
    /// Two logs, so that it is another one than what ships.
    private static let newest = authority.trustedRoot { $0["tlogs"] = [$0["tlogs"]![0], $0["tlogs"]![0]] }
    private var made = MadeRepository(trustRoot: SealedRootUpdateTests.newest)
    private let address = "https://tuf-repo-cdn.sigstore.dev/"

    private func table(_ files: [String: [UInt8]]? = nil) -> TrustTable {
        TrustTable(Dictionary(uniqueKeysWithValues: (files ?? made.files).map { (address + $0.key, $0.value) }))
    }

    /// Runs one update from version 1 of the made root, and from another trust root than the newest.
    private func update(_ table: TrustTable, shipped: [UInt8]? = nil) async throws -> SealedTrustRoot {
        var sources = table.sources
        sources.shipped = SealedRootUpdate.Shipped(
            metadata: shipped ?? made.root(1), trustRoot: Self.authority.trustedRoot())
        return try await SealedRootUpdate(sources).newest()
    }

    private func refused(
        _ rule: String, _ table: TrustTable, shipped: [UInt8]? = nil, line: UInt = #line
    ) async {
        await refused(rule, "", table, shipped: shipped, line: line)
    }

    private func refused(
        _ rule: String, _ name: String, _ table: TrustTable, shipped: [UInt8]? = nil, line: UInt = #line
    ) async {
        do {
            _ = try await update(table, shipped: shipped)
            XCTFail("\(name): it was not refused", line: line)
        } catch {
            XCTAssertEqual((error as? SealedUpdateFailure)?.rule, rule, name, line: line)
        }
    }

    private let unsigned = "too few of the keys that may sign a file signed it"
    private let form = "a file is not in its form"
    private let expired = "a file has expired"

    // MARK: - The way of one update

    func testAnUpdateAsksForOneFileAfterTheOtherWithinItsLimit() async throws {
        let table = table()
        let root = try await update(table)
        XCTAssertEqual(root.logs.count, 2)
        XCTAssertEqual(table.fetched.map(\.url), [
            "2.root.json", "3.root.json", "timestamp.json", "7.snapshot.json", "9.targets.json",
            "targets/\(hexText(sha(Self.newest))).trusted_root.json"
        ].map { address + $0 })
        XCTAssertEqual(table.fetched.map(\.limit), [512_000, 512_000, 16_384, 2_000_000, 5_000_000, 524_288])
    }

    func testTheTrustRootThatShipsIsNotFetchedAgainWhileItIsTheNewest() async throws {
        made = MadeRepository(trustRoot: Self.authority.trustedRoot())
        let table = table()
        let root = try await update(table)
        XCTAssertEqual(root.logs.count, 1)
        XCTAssertEqual(table.fetched.count, 5)
    }

    func testAFileIsAskedForAgainOnceWhenItsHostFails() async throws {
        for name in made.files.keys {
            let table = table()
            let url = address + name
            let body = table[url]
            table[url] = .nothing
            let first = Counted()
            table.before = { asked in if asked == url, first.next() == 2 { table[url] = body } }
            _ = try await update(table)
            XCTAssertEqual(table.fetched.filter { $0.url == url }.count, 2, name)
            table.before = { _ in }
            table[url] = .nothing
            table.forget()
            await refused("the host did not give a file", name, table)
            XCTAssertEqual(table.fetched.filter { $0.url == url }.count, 2, name)
            table[url] = nil
            guard name != "2.root.json" else { continue }
            await refused("the host does not have a file that is named", name, table)
        }
    }

    func testAnUpdateStopsAskingAfterAMinute() async throws {
        let table = table()
        table.before = { _ in table.elapsed += 12.5 }
        await refused("the host did not give a file", table)
        XCTAssertEqual(table.fetched.count, 5)
        table.before = { _ in table.elapsed += 11.9 }
        _ = try await update(table)
    }

    // MARK: - The root metadata

    func testARootIsSignedByTheOneBeforeItAndByItself() async throws {
        let own = made
        // Each time every other rule holds, for the files after it too.
        // The new keys alone, though they are what the file itself names.
        made = MadeRepository(trustRoot: Self.newest)
        await refused(unsigned, "by its own keys alone", table(), shipped: own.root(1))
        made = own
        // The keys before alone, where the file names others for the root.
        made.files["2.root.json"] = own.root(2) { value in
            value["keys"]!["fourth"] = MadeRepository.key(CurveSigner())
            value["roles"]!["root"] = ["keyids": ["fourth"], "threshold": 1]
        }
        await refused(unsigned, "by the keys before alone", table())
        made.files["2.root.json"] = own.root(2, by: ["first"])
        await refused(unsigned, "by one key", table())
        made.files["2.root.json"] = own.root(2, by: ["first", "online"])
        await refused(unsigned, "by a key of another role", table())
        made.files["2.root.json"] = own.root(2, by: ["third", "first"])
        _ = try await update(table())
        // What ships with the library is held to its own keys too.
        await refused(unsigned, "the one that ships", table(), shipped: own.root(1, by: ["first"]))
    }

    func testTheVersionsOfTheRootGoUpOneByOne() async throws {
        for version: Int64 in [1, 3, 4] {
            made.files["2.root.json"] = made.root(version)
            await refused("a root is not the next version", "\(version)", table())
        }
        // More of them than one update takes. Each is signed, so the last is not reached.
        made.files["2.root.json"] = made.root(2)
        for version: Int64 in 3...256 { made.files["\(version).root.json"] = made.root(version) }
        _ = try await update(table())
        made.files["257.root.json"] = made.root(257)
        await refused("too many versions of the root", table())
    }

    func testOnlyTheLastRootHasToBeCurrent() async throws {
        let past: Edit = { $0["expires"] = .text(MadeRepository.time(unitNow)) }
        made.files["3.root.json"] = made.root(3)
        made.files["2.root.json"] = made.root(2, past)
        _ = try await update(table(), shipped: made.root(1, past))
        made.files["3.root.json"] = made.root(3, past)
        await refused(expired, table())
        made.files["3.root.json"] = nil
        await refused(expired, table())
        made.files["2.root.json"] = nil
        await refused(expired, table(), shipped: made.root(1, past))
        _ = try await update(table())
    }

    func testARootThatChangesTheKeysDecidesAboutTheFilesAfterIt() async throws {
        // The online key of version 1 no longer signs, though it did when the client was made.
        let online = made.signers["online"]
        made.signers["online"] = CurveSigner()
        made.files["2.root.json"] = made.root(2)
        await refused(unsigned, table())
        made.files["timestamp.json"] = made.signed("timestamp", 5, by: ["online"]) {
            $0["meta"] = ["snapshot.json": ["version": 7]]
        }
        made.files["7.snapshot.json"] = made.snapshot()
        XCTAssertNotNil(online)
        var before = made
        before.signers["online"] = online
        _ = try await update(table(), shipped: before.root(1))
    }

    func testARootOfAnotherFormIsRefused() async throws {
        let cases: [(String, Edit)] = [
            ("another type", { $0["_type"] = "timestamp" }),
            ("another version of the format", { $0["spec_version"] = "2.0" }),
            ("no version", { $0["version"] = nil }),
            ("the version 0", { $0["version"] = 0 }),
            ("a version that is text", { $0["version"] = "2" }),
            ("no end", { $0["expires"] = nil }),
            ("an end that is no time", { $0["expires"] = "soon" }),
            ("files without their versions in their names", { $0["consistent_snapshot"] = false }),
            ("no keys", { $0["keys"] = nil }),
            ("no roles", { $0["roles"] = nil }),
            ("no role for the timestamp", { $0["roles"]!["timestamp"] = nil }),
            ("a threshold of 0", { $0["roles"]!["snapshot"]!["threshold"] = 0 }),
            ("a threshold that is text", { $0["roles"]!["root"]!["threshold"] = "2" }),
            ("a role that names a key twice", { $0["roles"]!["root"]!["keyids"] = ["first", "first", "second"] }),
            ("65 names in a role", {
                $0["roles"]!["targets"]!["keyids"] = .list((0..<65).map { .text("\($0)") })
            }),
            ("65 keys", {
                for place in 0..<62 { $0["keys"]!["\(place)"] = MadeRepository.key(CurveSigner()) }
            }),
            ("a number that is not whole", { $0["x-unit"] = .spelled("1.5") }),
            ("one that others follow", { $0["a-unit"] = .spelled("1.5") }),
            ("a number with an exponent", { $0["x-unit"] = .spelled("1e2") }),
            ("minus zero", { $0["x-unit"] = .spelled("-0") })
        ]
        for (name, edit) in cases {
            made.files["2.root.json"] = made.root(2, edit)
            await refused(form, name, table())
        }
        let whole = SealedBytes.string(made.root(2))
        for raw in [
            Array("".utf8), Array("[]".utf8), [0xFF], Array((whole + whole).utf8),
            Array("{\"unit\":\"".utf8) + [0xFF] + Array("\",\(whole.dropFirst())".utf8),
            Array("{\"unit\":{\"a\":1,\"a\":2},\(whole.dropFirst())".utf8)
        ] {
            made.files["2.root.json"] = raw
            await refused(form, table())
        }
    }

    // MARK: - Signatures

    func testSignaturesAreCountedByTheirKeys() async throws {
        func root(_ signatures: @escaping Edit, _ edit: @escaping Edit = { _ in }) {
            made.files["2.root.json"] = made.root(2, after: signatures, edit)
        }
        root { $0["signatures"]!.items.append($0["signatures"]![0]) }
        await refused("a file is signed twice under one name", table())
        root({ $0["signatures"] = nil })
        await refused(form, "no signatures", table())
        root({ $0["signatures"]![0]["sig"] = "XY" })
        await refused(form, "a signature that is no hex", table())
        root({ $0["signatures"]![0]["keyid"] = 1 })
        await refused(form, "a signature without a name", table())
        root({ file in
            file["signatures"] = .list((0..<65).map { ["keyid": .text("\($0)"), "sig": ""] })
        })
        await refused(form, "65 signatures", table())
        root({ $0["signatures"]![0]["sig"] = "" })
        await refused(unsigned, "an empty one", table())
        root({ $0["signatures"]![0]["sig"] = $0["signatures"]![1]["sig"]! })
        await refused(unsigned, "another key's", table())
        // One that is empty, and one of a stranger, do no harm beside enough others.
        root({ $0["signatures"]!.items += [["keyid": "third", "sig": ""], ["keyid": "stranger", "sig": "00"]] })
        _ = try await update(table())
    }

    func testOneKeyUnderTwoNamesCountsOnce() async throws {
        // The names are not derived from the keys, so a file may give one key twice.
        var before = made
        before.signers["second"] = before.signers["first"]
        var after = before
        after.signers["third"] = CurveSigner()
        before.signers["third"] = after.signers["third"]
        // Every other file is signed as it should be.
        made.files["9.targets.json"] = after.targets()
        made.files["timestamp.json"] = after.signed("timestamp", 5, by: ["online"]) {
            $0["meta"] = ["snapshot.json": ["version": 7]]
        }
        made.files["7.snapshot.json"] = after.snapshot()
        made.files["2.root.json"] = after.root(2, by: ["first", "second"])
        await refused(unsigned, table(), shipped: before.root(1, by: ["first", "third"]))
        made.files["2.root.json"] = after.root(2, by: ["first", "second", "third"])
        _ = try await update(table(), shipped: before.root(1, by: ["first", "third"]))
    }

    func testAKeyOfAnotherKindSignsNothing() async throws {
        let cases: [(String, Edit)] = [
            ("another scheme", { $0["scheme"] = "ed25519" }),
            ("no text", { $0["keyval"] = .object([]) }),
            ("no PEM", { $0["keyval"]!["public"] = "unit" }),
            ("the other curve", { $0["keyval"]!["public"] = .text(MadeDER.pem(CurveSigner(.p384).info, "PUBLIC KEY")) }),
            ("a certificate's label", { key in
                let given = key["keyval"]!["public"]!.string
                key["keyval"]!["public"] = .text(given.replacingOccurrences(of: "PUBLIC KEY", with: "CERTIFICATE"))
            })
        ]
        for (name, edit) in cases {
            made.files["2.root.json"] = made.root(2) { edit(&$0["keys"]!["first"]!) }
            await refused(unsigned, name, table())
        }
        // It is passed over where enough others sign.
        made.files["2.root.json"] = made.root(2, by: ["first", "second", "third"]) {
            $0["keys"]!["first"]!["scheme"] = "ed25519"
        }
        _ = try await update(table())
    }

    func testAChangeAfterTheSignatureIsNoticedInEveryFile() async throws {
        for (name, body) in made.files where !name.hasPrefix("targets/") {
            let changed = SealedBytes.string(body).replacingOccurrences(of: "\"b\":1", with: "\"b\":2")
            XCTAssertNotEqual(changed, SealedBytes.string(body))
            var files = made.files
            files[name] = Array(changed.utf8)
            await refused(unsigned, name, table(files))
        }
    }

    // MARK: - The files that the root's keys sign

    func testATimestampIsSignedByItsKeyAndCurrent() async throws {
        func timestamp(by names: [String] = ["online"], _ edit: @escaping Edit = { _ in }) -> [UInt8] {
            made.signed("timestamp", 5, by: names) {
                $0["meta"] = ["snapshot.json": ["version": 7]]
                edit(&$0)
            }
        }
        let cases: [(String, [UInt8], String)] = [
            ("the root's keys", timestamp(by: MadeRepository.offline), unsigned),
            ("no key", timestamp(by: []), unsigned),
            ("its end", timestamp { $0["expires"] = .text(MadeRepository.time(unitNow)) }, expired),
            ("another type", timestamp { $0["_type"] = "snapshot" }, form),
            ("no files", timestamp { $0["meta"] = nil }, form),
            ("another file", timestamp { $0["meta"] = ["other.json": ["version": 7]] }, form),
            ("no version", timestamp { $0["meta"]!["snapshot.json"] = .object([]) }, form),
            ("the version 0", timestamp { $0["meta"]!["snapshot.json"]!["version"] = 0 }, form),
            ("a version that is text", timestamp { $0["meta"]!["snapshot.json"]!["version"] = "../7" }, form)
        ]
        for (name, raw, rule) in cases {
            made.files["timestamp.json"] = raw
            await refused(rule, name, table())
        }
        made.files["timestamp.json"] = timestamp { $0["expires"] = .text(MadeRepository.time(unitNow + 1)) }
        _ = try await update(table())
        // The length and the hash of the snapshot, where the timestamp gives them.
        let snapshot = made.snapshot()
        made.files["7.snapshot.json"] = snapshot
        let named = MadeRepository.named(snapshot)
        for (name, edit, rule) in [
            ("both", { _ in }, nil),
            ("another length", { $0["length"] = 1 }, "a file has another length than the one named"),
            ("a length that is text", { $0["length"] = "1" }, "a file has another length than the one named"),
            ("a length that is null", { $0["length"] = .some(.null) }, "a file has another length than the one named"),
            ("another hash", { $0["hashes"] = ["sha256": .text(hexText(sha([])))] },
             "a file has another hash than the one named"),
            ("a hash of another kind", { $0["hashes"] = ["sha512": "00"] }, "a file has another hash than the one named"),
            ("no hash among the hashes", { $0["hashes"] = .object([]) }, "a file has another hash than the one named")
        ] as [(String, Edit, String?)] {
            made.files["timestamp.json"] = timestamp {
                $0["meta"]!["snapshot.json"]!["length"] = named["length"]
                $0["meta"]!["snapshot.json"]!["hashes"] = named["hashes"]
                edit(&$0["meta"]!["snapshot.json"]!)
            }
            guard let rule else {
                _ = try await update(table())
                continue
            }
            await refused(rule, name, table())
        }
    }

    func testASnapshotAndTheTargetsAreTheOnesNamedSignedAndCurrent() async throws {
        let another = "a file has another version than the one named"
        let past: Edit = { $0["expires"] = .text(MadeRepository.time(unitNow)) }
        for (name, raw, rule) in [
            ("the root's keys", made.snapshot(by: MadeRepository.offline), unsigned),
            ("an older one", made.snapshot(6), another), ("a newer one", made.snapshot(8), another),
            ("its end", made.snapshot(7, past), expired),
            ("another type", made.snapshot { $0["_type"] = "targets" }, form),
            ("no targets", made.snapshot { $0["meta"]!["targets.json"] = nil }, form)
        ] {
            var files = made.files
            files["7.snapshot.json"] = raw
            await refused(rule, name, table(files))
        }
        for (name, raw, rule) in [
            ("the online key", made.targets(by: ["online"]), unsigned),
            ("one key", made.targets(by: ["third"]), unsigned),
            ("an older one", made.targets(8), another), ("a newer one", made.targets(10), another),
            ("its end", made.targets(9, past), expired),
            ("another type", made.targets { $0["_type"] = "snapshot" }, form),
            ("no trust root", made.targets { $0["targets"] = ["other.json": MadeRepository.named([])] }, form),
            ("no hash", made.targets { $0["targets"]!["trusted_root.json"]!["hashes"] = nil }, form),
            ("a hash that is a path", made.targets {
                $0["targets"]!["trusted_root.json"]!["hashes"]!["sha256"] = "../../unit"
            }, form),
            ("a hash in capitals", made.targets {
                $0["targets"]!["trusted_root.json"]!["hashes"]!["sha256"] =
                    .text(hexText(sha(Self.newest)).uppercased())
            }, form),
            ("another length", made.targets { $0["targets"]!["trusted_root.json"]!["length"] = 1 },
             "a file has another length than the one named"),
            ("no length", made.targets { $0["targets"]!["trusted_root.json"]!["length"] = nil },
             "a file has another length than the one named")
        ] {
            var files = made.files
            files["9.targets.json"] = raw
            await refused(rule, name, table(files))
        }
    }

    func testTheTrustRootIsTheOneNamedAndInItsForm() async throws {
        let name = "targets/\(hexText(sha(Self.newest))).trusted_root.json"
        var other = Self.newest
        other[other.count / 2] ^= 1
        var files = made.files
        files[name] = other
        await refused("a file has another hash than the one named", table(files))
        made = MadeRepository(trustRoot: Array("{}".utf8))
        do {
            _ = try await update(table())
            XCTFail("it was not refused")
        } catch {
            XCTAssertEqual(error as? SealedProofFailure, SealedProofFailure.trustRoot)
        }
    }

    // MARK: - The real metadata

    func testTheRealMetadataVerifiesUnderWhatShips() async throws {
        let url = Bundle.module.url(forResource: "sigstore-metadata", withExtension: "json")!
        let fixture = Vector(raw: try JSONSerialization.jsonObject(with: Data(contentsOf: url)), path: "metadata")["files"]
        var files: [String: [UInt8]] = [:]
        for name in fixture.names {
            files[name] = Array(Data(base64Encoded: fixture[name]["base64"].text)!)
            XCTAssertEqual(hexText(sha(files[name]!)), fixture[name]["sha256"].text)
        }
        XCTAssertEqual(files.removeValue(forKey: "16.root.json"), SealedTrustRootData.metadata)
        let table = table(files)
        table.now = SealedDate.seconds("2026-12-25T00:00:00Z")!
        let root = try await SealedRootUpdate(table.sources).newest()
        XCTAssertEqual([root.logs.count, root.authorities.count, root.certificateLogs.count], [1, 2, 2])
        // The newest trust root is the one that ships.
        XCTAssertEqual(table.fetched.map { $0.url.dropFirst(address.count) }, [
            "17.root.json", "timestamp.json", "166.snapshot.json", "14.targets.json"
        ])
        // From the version before, which has expired since.
        table[address + "16.root.json"] = .body(SealedTrustRootData.metadata)
        var sources = table.sources
        sources.shipped = SealedRootUpdate.Shipped(metadata: files["15.root.json"]!, trustRoot: [])
        table[address + "targets/\(hexText(sha(SealedTrustRootData.trustedRoot))).trusted_root.json"] =
            .body(SealedTrustRootData.trustedRoot)
        _ = try await SealedRootUpdate(sources).newest()
        // The timestamp is current until its last second.
        let end = SealedDate.seconds("2026-12-30T07:21:04Z")!
        table.now = end - 1
        _ = try await SealedRootUpdate(table.sources).newest()
        table.now = end
        do {
            _ = try await SealedRootUpdate(table.sources).newest()
            XCTFail("it was not refused")
        } catch { XCTAssertEqual((error as? SealedUpdateFailure)?.rule, expired) }
    }
}

private extension SealedDate {
    static func seconds(_ text: String) -> Int64? { seconds(SealedText(text)) }
}

/// Counts up from 1.
final class Counted: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    func next() -> Int {
        lock.lock()
        defer { lock.unlock() }
        count += 1
        return count
    }
    var value: Int {
        lock.lock()
        defer { lock.unlock() }
        return count
    }
}
#endif
