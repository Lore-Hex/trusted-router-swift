#if canImport(CryptoKit)
import XCTest
@testable import TrustedRouter

// The shared vectors of the command-line tool (tool.json), run through this
// library: the files that a create writes, byte for byte, the results of a
// finished job, and the check of a saved answer.
final class SealedToolVectorTests: XCTestCase {
    private let tool = SealedVectors.file("tool.json")

    /// The production checks on the vectors' own evidence, with their authority.
    private struct VectorChecker: SealingKeyChecker {
        let evidence = SealedVectors.file("sealing-document.json")
        let custody: CustodyVerifier

        init() throws {
            custody = CustodyVerifier(try SealedTrustRoot(parsing: evidence["trusted_root_json"].utf8), isShipped: false)
        }

        func check(_ answer: [UInt8], now: Int64, suites: [SealedSuite]) async throws -> CheckedSealingKey {
            let valid = evidence["valid"]
            let pair = CustodyPair(raw: valid["custody_list_json"].utf8, bundle: valid["custody_bundle_json"].utf8)
            return try custody.check(
                answer, keySet: try XCTUnwrap(SealedJSON.read(evidence["jwks_json"].utf8)).value, now: now,
                suites: suites, pairs: [pair, nil])
        }

        func deciding<Made>(_ key: CheckedSealingKey, _ held: (RememberCustodyList) throws -> Made) throws -> Made {
            try custody.deciding(key, held)
        }
    }

    private func printed(_ entry: Vector) throws -> Vector {
        Vector(raw: try JSONSerialization.jsonObject(with: Data(entry["expect"]["stdout"].utf8)), path: "stdout")
    }

    private func run(create entry: Vector) async throws {
        let (expect, printed) = (entry["expect"], try printed(entry))
        let world = try SealedWorld(self)
        let args = (entry["args"].raw as? [String]) ?? []
        let flag = { (name: String) in args[(args.firstIndex(of: name) ?? 0) + 1] }
        let name = flag("--job")
        XCTAssertEqual(name, printed["job_file"].text)
        guard entry["suite"].text == SealedVectors.x25519 else {
            // This library seals with X25519 only. It still reads what another client sealed.
            try world.folder.write(name, expect["job_file_json"].text)
            guard entry["result_suite"].text == SealedVectors.x25519 else {
                await refused("xwing_unavailable") { try await world.batches().open(world.folder.file(name)) }
                return
            }
            let job = try await world.batches().open(world.folder.file(name))
            XCTAssertEqual([job.id, job.suite], [printed["batch_id"].text, SealedVectors.xwing])
            return
        }
        // The library seals the very bytes of each line, and draws what the vector says.
        let lines = entry["requests_jsonl"].text.split(whereSeparator: \.isNewline).map(String.init)
        XCTAssertEqual(lines, expect["plaintexts"].entries.map(\.text))
        let requests = try lines.map { line in
            let id = try XCTUnwrap(SealedJSON.read(Array(line.utf8))?.value["custom_id"]?.string)
            return BatchRequest(customId: id.string, itemForTests: Array(line.utf8))
        }
        let drawn = entry["randomness"]
        let (sealId, seed, ephemeral) = (drawn["seal_id_hex"].hex, drawn["result_seed_hex"].hex, drawn["ikm_e_hex"].hex)
        let checker = try VectorChecker()
        world.time.unix = Int64(checker.evidence["now"].number)
        world.checker = checker
        var machine = world.machine()
        machine.draws = SealedDraws(sealId: { sealId }, resultSeed: { seed }, sender: { recipient, info in
            try SealedSender(recipient: recipient, info: info, ephemeralSeedForTests: ephemeral)
        })
        let answer = checker.evidence["valid"]["answer_json"].utf8
        world.gateway.nextKey { _ in StandInAnswer(200, answer) }
        world.gateway.nextCreate(unknownSeal)
        let client = try world.client(apiKey: entry["api_key"].text)
        let batches = Batches(client, leavingProductionTrustForTests: machine)
        await createError(
            "sealed_batches_not_taken", .notTaken, status: 400, as: SealedBatchesNotTakenError.self
        ) {
            try await batches.create(
                endpoint: flag("--endpoint"), model: flag("--model"), requests: requests,
                jobFile: world.folder.file(name))
        }
        XCTAssertEqual(try world.folder.bytes(name), expect["job_file_json"].utf8)
        XCTAssertEqual(try world.folder.bytes(printed["body_file"].text), expect["body_file"].utf8)
        XCTAssertEqual(world.gateway.seen.last?.body, expect["body_file"].utf8)
        let job = try await batches.open(world.folder.file(name))
        XCTAssertEqual([job.id, job.suite, job.resultSuite],
                       [printed["batch_id"].text, printed["suite"].text, printed["result_suite"].text])
        XCTAssertEqual(requests.count, printed["count"].number)
    }

    private func opened(_ set: Vector) async throws -> (SealedWorld, SealedBatchJob) {
        let world = try SealedWorld(self)
        let name = set["args"].entries[2].text
        try world.folder.write(name, set["job_file_json"].text)
        return (world, try await world.batches().open(world.folder.file(name)))
    }

    private func assertRefused<T>(_ printed: Vector, _ name: String, _ run: () async throws -> T) async {
        let error = await refused(nil, name) { try await run() } as? SealedCheckError
        XCTAssertEqual(error?.check, printed["check"].number, name)
    }

    private func run(results entry: Vector) async throws {
        let (world, job) = try await opened(tool["results"])
        let (printed, name) = (try printed(entry), entry["variant"].text)
        let read = entry["read_response_json"].utf8
        for _ in 0..<2 { world.gateway.nextRead { _ in StandInAnswer(200, read) } }
        guard printed["verified"].flag else {
            return await assertRefused(printed, name) { try await self.all(job.results()) }
        }
        let results = try await all(job.results())
        XCTAssertEqual(
            results.map { String(decoding: $0.plaintext, as: UTF8.self) + "\n" }.joined(),
            entry["expect"]["answers_jsonl"].text)
        XCTAssertEqual(results.count, printed["written"].number)
        let status = try await job.refresh()
        XCTAssertEqual([job.id, status.summary?.status.rawValue], [printed["batch_id"].text, printed["status"].text])
        XCTAssertEqual(status.summary?.count, printed["count"].number)
    }

    private func run(verify entry: Vector) async throws {
        let (world, job) = try await opened(tool["verify"])
        let (printed, name) = (try printed(entry), entry["variant"].text)
        let saved = Data(entry["saved_response_json"].utf8)
        if printed["verified"].flag {
            let summary = try await job.verify(saved)
            XCTAssertEqual([job.id, summary.status.rawValue], [printed["batch_id"].text, printed["status"].text])
            XCTAssertEqual(summary.count, printed["count"].number)
        } else {
            await assertRefused(printed, name) { try await job.verify(saved) }
        }
        XCTAssertEqual(world.gateway.asked, [])
    }

    func testEveryCaseOfTheTool() async throws {
        try await runVectors("tool.json", sets: [
            "create_dry_run": { try await self.run(create: $0) },
            "results.cases": { try await self.run(results: $0) },
            "verify.cases": { try await self.run(verify: $0) }
        ])
        XCTAssertEqual(tool["create_dry_run"].entries.filter { $0["suite"].text == SealedVectors.x25519 }.count, 3)
    }
}
#endif
