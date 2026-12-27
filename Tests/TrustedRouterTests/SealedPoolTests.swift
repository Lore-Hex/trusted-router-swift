#if canImport(CryptoKit)
import XCTest
@testable import TrustedRouter

// Encrypted Pool orders: two whole jobs that the gateway's own code made
// (gateway/pool-job.json), read as a caller reads them, how long the results of
// each kind of batch can be read, and what an error says of an order that is
// not taken.
final class SealedPoolTests: XCTestCase {
    private let main = "orders.sealed.json"
    private let bodyFile = "orders.sealed.body"
    private let vectors = SealedVectors.file("gateway/pool-job.json")
    private let terms = BatchPool(maxPrice: "85%", finishWithin: "4h", onDeadline: "cancel")

    // MARK: - The jobs that the gateway's own code made

    /// A key that is only known by its public half. Nothing opens with it.
    private struct Named: ExternalResultKey {
        let suite: String
        let publicKey: Data
        let name = "kept elsewhere"
        func decapsulate(_ enc: Data) async throws -> Data { throw URLError(.unknown) }
    }

    /// The two files that a create leaves before it sends a case's body: what the
    /// case's client knows, and sealing-document.json's evidence for the epoch's
    /// key. Without `opens` the job file only names the result key, as for one
    /// that the caller passed in.
    private func files(_ entry: Vector, _ world: SealedWorld, opens: Bool = true) throws {
        let header = try SealedHeader(parsing: entry["header_b64"].base64)
        let (key, record) = (entry["result_key"], SealedVectors.epochs["epoch"]["record"])
        let evidence = SealedVectors.file("sealing-document.json")["valid"]
        let answer = try XCTUnwrap(SealedJSON.read(evidence["answer_json"].utf8)).value
        let job = SealedJobRecord(
            batchId: entry["batch_id"].text, endpoint: header.endpoint, model: header.model, count: entry["count"].number,
            header: entry["header_b64"].base64, enc: entry["enc_b64"].base64,
            resultSuite: try SealedSuite.named(key["suite"].text), resultPublic: key["public_b64"].base64,
            holder: opens ? .seed(key["seed_hex"].hex) : .external(SealedText("kept elsewhere")),
            epoch: SealedJobRecord.Epoch(
                id: entry["epoch"].text, resultSigningKey: SealedVectors.signingKey(entry["signing_key"].text),
                sealNotAfter: Int64(record["seal_not_after"].number), openNotAfter: Int64(record["open_not_after"].number)),
            evidence: SealedKeyEvidence(
                document: Array(Data(base64Encoded: try XCTUnwrap(answer["document"]?.string).string)!),
                att: try XCTUnwrap(answer["att"]?.string), custodyList: evidence["custody_list_json"].utf8,
                custodyBundle: evidence["custody_bundle_json"].utf8),
            state: .sealed, body: SealedText(bodyFile), receipt: nil, refusal: nil, replaces: nil,
            customIds: entry["custom_ids"].entries.map { SealedText($0.text) })
        try SealedFiles().writeNewJobFile(try world.folder.place(main), try job.checkedBytes())
        try world.folder.write(bodyFile, entry["create_body_json"].text)
    }

    private func held(_ entry: Vector, opens: Bool = true) throws -> (SealedWorld, TrustedRouter) {
        let world = try SealedWorld(self)
        try files(entry, world, opens: opens)
        return (world, try world.client(apiKey: entry["api_key_preimage"].text))
    }

    private func gatewaysJob(_ entry: Vector) async throws -> String? {
        let (expect, count, id) = (entry["expect"], entry["count"].number, entry["batch_id"].text)
        let suite = entry["result_key"]["suite"].text
        let opens = suite == SealedVectors.x25519
        if !opens {
            // Without ML-KEM-768 the library takes no job file with this key's seed. With the
            // key kept elsewhere it takes every step but the opening of the answers.
            let world = try SealedWorld(self)
            refused("xwing_unavailable") { try self.files(entry, world) }
            XCTAssertEqual(world.folder.names, [])
        }
        let (world, client) = try held(entry, opens: opens)
        let (gateway, folder) = (world.gateway, world.folder)
        let opened = { try await world.batches(client).open(folder.file(self.main)) }
        let says = { (status: Int, member: String) -> SealedGateway.Answer in
            let body = entry[member].utf8
            return { _ in StandInAnswer(status, body, ["content-type": "application/json"]) }
        }

        // The create goes as the gateway got it, and its answer is one that the library accepts.
        let job = try await opened()
        var state = try await job.state
        XCTAssertEqual([job.id, job.resultSuite, state.rawValue], [id, suite, "sealed"])
        gateway.nextCreate(says(202, "create_response_json"))
        let created = try await world.resend(by: client)
        state = try await created.state
        XCTAssertEqual([created.id, state.rawValue], [id, "accepted"])
        XCTAssertEqual(gateway.asked, ["POST /api/beta/batches"])
        XCTAssertEqual(gateway.seen[0].body, entry["create_body_json"].utf8)
        let seal = try XCTUnwrap(SealedJSON.read(entry["create_response_json"].utf8)?.value["seal"])
        XCTAssertEqual(try world.stored().receipt, seal["receipt"]?.string?.string)
        XCTAssertEqual(seal["header_hash"]?.string?.string, entry["header_hash_hex"].text)
        XCTAssertEqual(folder.names, [main])

        // While it runs: the gateway's status and counts, and no summary.
        gateway.nextRead(says(200, "running_response_json"))
        let running = try await opened().refresh()
        XCTAssertEqual(running, SealedBatchStatus(
            id: id, state: .accepted, status: expect["running"]["status"].text, ended: false,
            requestCounts: .object([
                "total": .integer(count), "completed": .integer(expect["running"]["completed"].number),
                "failed": .integer(expect["running"]["failed"].number)
            ]), summary: nil, receiptVerified: true, replaced: nil, retryAfter: nil))

        // `wait` goes on past such a read, and ends on the signed summary.
        gateway.nextRead(says(200, "running_response_json"), says(200, "read_response_json"))
        let done = try await opened().wait(timeout: 3600)
        XCTAssertEqual(done.status, expect["status"].text)
        XCTAssertTrue(done.ended)
        XCTAssertEqual(world.time.pauses.count, 1)
        let usage = expect["usage"]
        XCTAssertEqual(done.summary, SealedBatchSummary(
            status: try XCTUnwrap(SealedBatchSummary.Status(rawValue: expect["status"].text)), count: count,
            completed: Int64(expect["completed"].number), failed: Int64(expect["failed"].number),
            createdAt: Int64(expect["created_at"].number), finalizedAt: Int64(expect["finalized_at"].number),
            endedAt: Int64(expect["ended_at"].number), usage: SealedBatchUsage(
                promptTokens: Int64(usage["prompt_tokens"].number), completionTokens: Int64(usage["completion_tokens"].number),
                costMicrodollars: Int64(usage["cost_microdollars"].number), isByok: false)))

        // One answer for each request, from the run that the summary names for it.
        gateway.nextRead(says(200, "read_response_json"))
        let last = try await opened()
        if opens {
            let read = try await all(last.results())
            let answers = Array(entry.inside("expect.answers"))
            XCTAssertEqual(read.map(\.index), answers.map { $0["index"].number })
            XCTAssertEqual(read.map(\.customId), answers.map { $0["custom_id"].text })
            XCTAssertEqual(read.map(\.customId), entry["custom_ids"].entries.map(\.text))
            XCTAssertEqual(read.map(\.run), answers.map { $0["run"].text })
            XCTAssertEqual(read.map { Array($0.plaintext) }, answers.map { $0["plaintext"].utf8 })
            XCTAssertTrue(zip(read, entry["runs_in_store"].entries).allSatisfy { result, runs in
                runs.entries.contains { $0.text == result.run }
            })
            XCTAssertEqual(read.filter { $0.error != nil }.count, expect["failed"].number)
        } else {
            await refused("result_key_missing") { try await self.all(last.results()) }
        }
        let verified = try await last.verify(Data(entry["read_response_json"].utf8))
        XCTAssertEqual(verified, done.summary)

        // Each read names the batch in its path, and gives both of its sealed headers.
        for read in gateway.seen.dropFirst() {
            XCTAssertEqual("\(read.method) \(read.path)", "GET /api/beta/batches/\(id)")
            XCTAssertEqual(read.headers["tr-sealed-header"], entry["header_b64"].text)
            XCTAssertEqual(read.headers["tr-sealed-enc"], entry["enc_b64"].text)
        }
        XCTAssertEqual(gateway.seen.count, 5)
        return opens ? nil : SealedVectors.noXWing
    }

    func testThePoolJobsThatTheGatewayMadeAreSentFollowedAndRead() async throws {
        let seen = Seen<String>()
        try await runVectors("gateway/pool-job.json", sets: ["cases": { entry in
            seen.add(entry["name"].text)
            return try await self.gatewaysJob(entry)
        }], leftOut: ["cases": ["1 pool-xwing-refused": SealedVectors.noXWing]], inside: ["expect.answers"])
        XCTAssertEqual(seen.all, ["pool-x25519-expired", "pool-xwing-refused"])
    }

    private var expired: Vector { vectors["cases"].entries[0] }

    /// What the example's job says is noticed: each row changes one value of a
    /// read, which the client then refuses.
    func testAFinishedPoolJobWithOneValueChangedIsRefused() async throws {
        let read = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(expired["read_response_json"].utf8)) as? [String: Any])
        let final = { (edit: @escaping (inout [String: Any]) -> Void) -> (inout [String: Any]) -> Void in
            { value in
                var final = value["final"] as! [String: Any]
                edit(&final)
                value["final"] = final
            }
        }
        let results = { (edit: @escaping (inout [[String: Any]]) -> Void) -> (inout [String: Any]) -> Void in
            { value in
                var results = value["results"] as! [[String: Any]]
                edit(&results)
                value["results"] = results
            }
        }
        for (name, check, reason, index, change) in [
            ("another cost", 1, "summary_signature", nil, final {
                var usage = $0["usage"] as! [String: Any]
                usage["cost_microdollars"] = 0
                $0["usage"] = usage
            }),
            ("another end", 1, "summary_signature", nil, final { $0["status"] = "completed" }),
            ("an earlier time of its end", 1, "summary_signature", nil, final { $0["ended_at"] = ($0["ended_at"] as! Int) - 1 }),
            ("another run that counts", 1, "summary_signature", nil, final {
                var kept = $0["kept"] as! [[String: Any]]
                kept[1]["run"] = "155-1"
                $0["kept"] = kept
            }),
            ("no answer for the request that did not run", 2, "answer_set", nil, results { $0.removeLast() }),
            ("an answer of a run that does not count", 3, "answer_run", 1, results { $0[1]["run"] = "155-1" }),
            ("two answers in each other's place", 3, "answer_signature", 1, results {
                ($0[0]["index"], $0[1]["index"]) = (1, 0)
                ($0[0]["run"], $0[1]["run"]) = ($0[1]["run"], $0[0]["run"])
            }),
            ("another answer's ciphertext", 3, "answer_signature", 0, results { $0[0]["ciphertext"] = $0[1]["ciphertext"] })
        ] as [(String, Int, String, Int?, (inout [String: Any]) -> Void)] {
            let (world, client) = try held(expired)
            var changed = read
            change(&changed)
            let body = Array(try JSONSerialization.data(withJSONObject: changed))
            world.gateway.nextRead { _ in StandInAnswer(200, body) }
            let given = SealedCounter()
            let error = await refused(reason, name) {
                for try await _ in try await world.batches(client).open(world.folder.file(self.main)).results() { given.next() }
            } as? SealedCheckError
            XCTAssertEqual(error?.check, check, name)
            XCTAssertEqual(error?.index, index, name)
            XCTAssertEqual(given.count, 0, name)
        }
    }

    func testTheAnswersOfAPoolJobsRunsMayComeInAnyOrder() async throws {
        let (world, client) = try held(expired)
        var read = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(expired["read_response_json"].utf8)) as? [String: Any])
        read["results"] = Array(try XCTUnwrap(read["results"] as? [Any]).reversed())
        let body = Array(try JSONSerialization.data(withJSONObject: read))
        world.gateway.nextRead { _ in StandInAnswer(200, body) }
        let results = try await all(world.batches(client).open(world.folder.file(main)).results())
        XCTAssertEqual(results.map(\.index), [0, 1, 2])
        XCTAssertEqual(results.map(\.run), ["138-1", "213-1", "237-1"])
    }

    func testAnotherJobsReceiptDoesNotVerifyForAPoolJobThatRuns() async throws {
        let (world, client) = try held(expired)
        let receipt = { (entry: Vector) in
            try XCTUnwrap(SealedJSON.read(entry["running_response_json"].utf8)?.value["seal"]?["receipt"]?.string).string
        }
        let body = Array(expired["running_response_json"].text.replacingOccurrences(
            of: try receipt(expired), with: try receipt(vectors["cases"].entries[1])).utf8)
        XCTAssertNotEqual(body, expired["running_response_json"].utf8)
        world.gateway.nextRead { _ in StandInAnswer(200, body) }
        let status = try await world.batches(client).open(world.folder.file(main)).refresh()
        XCTAssertEqual([status.state.rawValue, status.status], ["sealed", "in_progress"])
        XCTAssertFalse(status.receiptVerified)
    }

    // MARK: - The time for reading

    func testTheTimeForReadingIsToldAs28DaysAndAs25ForAPoolOrder() async throws {
        for (pool, days) in [(nil, 28), (terms, 25)] as [(BatchPool?, Int)] {
            let world = try SealedWorld(self)
            let text = "The \(days)-day read window from endedAt has closed."
            let over: SealedGateway.Answer = { _ in refusing(410, "batch_expired") }
            let job = try await world.create(pool: pool)
            for read in [{ _ = try await job.refresh() }, { _ = try await job.wait(timeout: 3600) },
                         { _ = try await self.all(job.results()) }] as [() async throws -> Void] {
                world.gateway.nextRead(over)
                let error = await refused("batch_expired") { try await read() } as? SealedBatchReadError
                XCTAssertEqual(error?.outcome, .expired)
                XCTAssertEqual(error?.statusCode, 410)
                XCTAssertTrue(error?.message.contains(text) == true)
            }
            world.gateway.nextCreate(over)
            await createError("batch_expired", .gone, text, status: 410) {
                try await world.create("second.sealed.json", pool: pool)
            }
        }
    }

    // MARK: - An order that the gateway does not take

    /// What an order may have as its model and as each of its terms, by the name that an error gives.
    private let rules = [
        "model": "A Pool order takes a grade as its model: \"advanced\", \"professional\" or \"efficient\", with or without "
            + "\"trustedrouter/\" in front.",
        "pool.max_price": "A Pool order takes as maxPrice a percentage from \"0.01%\" to \"10000%\", with at most two "
            + "decimal places (\"85%\", say).",
        "pool.finish_within": "A sealed Pool order takes a finishWithin from 60 seconds to three days, as a whole number "
            + "with s, m, h or d (\"4h\", say), and not \"instant\".",
        "pool.on_deadline": "A sealed Pool order needs onDeadline: \"cancel\". Left out, it means \"spot\", which a sealed "
            + "order cannot have.",
        "pool.min_privacy": "A sealed Pool order takes \"confidential\" as minPrivacy, or none."
    ]

    private func saysNo(_ code: String, _ param: String) -> String {
        "the gateway said no (400 \(code), param \(param)); sending the same body again would not help, and the library "
            + "does not seal again by itself. \(rules[param] ?? "") The model and the terms are part of what was sealed: to "
            + "change one, create a new batch with a new job file. The answer is not signed, so it proves nothing about the "
            + "batch."
    }

    private func posts(_ world: SealedWorld) -> [[UInt8]] {
        world.gateway.seen.filter { $0.method == "POST" }.map(\.body)
    }

    func testThereIsARuleForTheModelAndForEachTerm() {
        XCTAssertEqual(Set(rules.keys), Set(SealedWords.poolTakes.keys))
        XCTAssertEqual(rules.count, 5)
    }

    func testTheErrorForAnOrderThatIsNotTakenNamesTheTermAndSaysWhatMayBeThere() async throws {
        for (pool, code, param, sent) in [
            (BatchPool(maxPrice: "85%", finishWithin: "4d", onDeadline: "cancel"), "sealed_pool_unavailable",
             "pool.finish_within", #"{"max_price":"85%","finish_within":"4d","on_deadline":"cancel"}"#),
            (BatchPool(maxPrice: "85%", finishWithin: "30s", onDeadline: "cancel"), "bad_request", "pool.finish_within",
             #"{"max_price":"85%","finish_within":"30s","on_deadline":"cancel"}"#),
            (BatchPool(maxPrice: "85%", finishWithin: "4h"), "sealed_pool_unavailable", "pool.on_deadline",
             #"{"max_price":"85%","finish_within":"4h"}"#),
            (BatchPool(maxPrice: "85%", finishWithin: "4h", onDeadline: "cancel", minPrivacy: "open"),
             "sealed_pool_unavailable", "pool.min_privacy",
             #"{"max_price":"85%","finish_within":"4h","on_deadline":"cancel","min_privacy":"open"}"#),
            (BatchPool(maxPrice: "85", finishWithin: "4h", onDeadline: "cancel"), "bad_request", "pool.max_price",
             #"{"max_price":"85","finish_within":"4h","on_deadline":"cancel"}"#)
        ] {
            let world = try SealedWorld(self)
            world.gateway.nextCreate { _ in refusing(400, code, param: param, more: [("message", "unit words")]) }
            let error = await createError(code, .stopped, status: 400) {
                try await world.create(model: "professional", pool: pool)
            }
            // The whole message is the library's own: the gateway's words are not signed, and not in it.
            XCTAssertEqual(error?.message, saysNo(code, param))
            XCTAssertEqual(error?.param, param)
            // The terms went once, as they were given, and both files stay.
            let bodies = posts(world)
            XCTAssertEqual(bodies.count, 1)
            XCTAssertEqual(
                SealedJSON.read(bodies[0])?.value.spelling(of: "pool").map { String(decoding: $0, as: UTF8.self) }, sent)
            XCTAssertEqual(world.time.pauses, [])
            XCTAssertEqual(try world.folder.bytes(bodyFile), bodies[0])
            XCTAssertEqual(try world.stored().state, .sealed)
            // A new batch with a new job file, as the message says, is taken.
            let again = try await world.create("again.json", model: "professional", pool: terms).state
            XCTAssertEqual(again, .accepted)
        }
    }

    func testAnErrorNamesOnlyWhatTheCallerGaveAndHasRulesForPoolOrdersAlone() async throws {
        let world = try SealedWorld(self)
        let made = SealedCounter()
        let told = { (code: String, param: MadeJSON, pool: BatchPool?) async -> SealedCreateError? in
            world.gateway.nextCreate { _ in
                refusing(400, code, more: [("param", param), ("message", "unit words")])
            }
            let error = await self.createError(code, .stopped, status: 400) {
                try await world.create("\(made.next()).json", model: "unit/model", pool: pool)
            }
            XCTAssertFalse(String(reflecting: error).contains("unit words"))
            return error
        }
        // A model that is no grade, as a managed batch has one.
        let model = await told("bad_request", "model", terms)
        XCTAssertEqual(model?.message, saysNo("bad_request", "model"))
        XCTAssertEqual(model?.param, "model")
        // The same answer about a managed batch says nothing of grades and terms.
        let managed = await told("bad_request", "model", nil)
        XCTAssertEqual(managed?.param, "model")
        XCTAssertTrue(managed?.message.hasPrefix("the gateway said no (400 bad_request, param model); ") == true)
        for word in ["grade", "terms"] { XCTAssertFalse(managed?.message.contains(word) == true) }
        // The form of the block. Whether such orders are taken at all is another matter.
        let form = await told("bad_request", "pool", terms)
        XCTAssertEqual(form?.param, "pool")
        XCTAssertTrue(form?.message.hasPrefix("the gateway said no (400 bad_request, param pool); ") == true)
        for word in ["Pool orders", "terms"] { XCTAssertFalse(form?.message.contains(word) == true) }
        // No other name in an answer is repeated.
        for param in ["unit words", "pool.unit words", "pool.", "seal.suite", "", .null, 7, ["pool"], ["pool": "pool"]]
            as [MadeJSON] {
            let other = await told("sealed_pool_unavailable", param, terms)
            XCTAssertNil(other?.param)
            XCTAssertTrue(other?.message.hasPrefix("the gateway said no (400 sealed_pool_unavailable); ") == true)
            for word in ["param", "terms"] { XCTAssertFalse(other?.message.contains(word) == true) }
        }
    }

    /// The answer of an instance that takes no sealed Pool orders from the account now.
    private let notNow: SealedGateway.Answer = { _ in refusing(400, "sealed_pool_unavailable", param: "pool") }

    /// The create arrives, the order is taken, and the answer is lost.
    private func takenThenLost(_ gateway: SealedGateway) -> SealedGateway.Answer {
        { request in
            _ = try gateway.open(request)
            throw URLError(.networkConnectionLost)
        }
    }

    private let notThisSending = "the gateway takes no sealed Pool orders from this account now (400 "
        + "sealed_pool_unavailable, param pool). It did not take this sending of the body, and the library does not seal "
        + "again by itself. If anything else may have sent the same body (another call with this job file, say), an order "
        + "may exist: refresh the job first, once no other call is working on its job file. The job file and the stored "
        + "body are kept. As long as no acceptance is known, create(jobFile:) can send the same bytes again once the "
        + "gateway takes sealed Pool orders. The answer is not signed, so it proves nothing about the batch."
    private let maybeAnEarlierOne = "an instance of the gateway takes no sealed Pool orders from this account now (400 "
        + "sealed_pool_unavailable, param pool). This body may have been sent before, and an earlier sending may have been "
        + "accepted: refresh the job first, once no other call is working on its job file. The batch may exist and may be "
        + "running. The job file and the stored body are kept: create it again from the job file (the same "
        + "bytes), refresh it, or seal the requests again with `replaces` (then a second batch may run and be charged "
        + "beside the first)."

    func testAnOrderThatIsNotTakenNowCanGoLaterAsTheSameBytes() async throws {
        let world = try SealedWorld(self)
        world.gateway.nextCreate(notNow)
        let error = await createError("sealed_pool_unavailable", .stopped, status: 400) {
            try await world.create(pool: self.terms)
        }
        XCTAssertEqual(error?.message, notThisSending)
        XCTAssertEqual(error?.param, "pool")
        XCTAssertEqual(try world.stored().state, .sealed)
        let state = try await world.resend().state
        XCTAssertEqual(state, .accepted)
        XCTAssertEqual(posts(world).count, 2)
        XCTAssertEqual(Set(posts(world)).count, 1)
        XCTAssertEqual(world.folder.names, [main])
    }

    /// A gateway that stops taking sealed Pool orders goes on with those that it
    /// has, and it refuses a repeated create of one of them like a new one.
    func testAnOrderThatMayHaveBeenSentBeforeIsNotDeniedAndAReadSaysHowItStands() async throws {
        for isAnotherCall in [false, true] {
            for isOver in [false, true] {
                let world = try SealedWorld(self)
                let gateway = world.gateway
                gateway.nextCreate(takenThenLost(gateway))
                if isAnotherCall {
                    await uncertain("no_answer") { try await world.create(pool: self.terms, timeout: 0) }
                }
                gateway.nextCreate(notNow)
                let error = await uncertain("sealed_pool_unavailable", status: 400) {
                    isAnotherCall ? try await world.resend() : try await world.create(pool: self.terms)
                }
                XCTAssertEqual(error?.message, maybeAnEarlierOne)
                XCTAssertEqual(error?.param, "pool")
                XCTAssertEqual(posts(world).count, 2)
                XCTAssertEqual(Set(posts(world)).count, 1)
                XCTAssertEqual(try world.folder.bytes(bodyFile), posts(world)[0])
                // What became of the earlier sending is for a read, which such an instance answers all the same.
                let job = try await world.batches().open(world.folder.file(main))
                guard isOver else {
                    let status = try await job.refresh()
                    XCTAssertEqual([status.status, status.state.rawValue], ["in_progress", "accepted"])
                    XCTAssertTrue(status.receiptVerified)
                    XCTAssertEqual(world.folder.names, [main])
                    continue
                }
                gateway.nextRead { _ in refusing(410, "batch_expired") }
                let read = await refused("batch_expired") { try await job.refresh() }
                XCTAssertTrue(read?.message.contains("25-day") == true)
                XCTAssertEqual(try world.stored().state, .sealed)
                XCTAssertEqual(world.folder.names, [bodyFile, main])
            }
        }
    }

    /// While a create's one request is under way, another call sends the same
    /// body from the job file, and the order is taken. This call then meets an
    /// instance that takes no such orders. What it can know is what the other
    /// call recorded in the job file.
    func testAnOrderThatAnotherCallMadeMeanwhileIsNotDenied() async throws {
        for recorded in ["its acceptance", "a refusal", "nothing"] {
            let world = try SealedWorld(self)
            let (gateway, lostAnswer, notNow) = (world.gateway, takenThenLost(world.gateway), self.notNow)
            gateway.nextCreate { request in
                switch recorded {
                case "its acceptance": try await world.resend()
                case "a refusal":
                    gateway.nextCreate(lostAnswer, { try gateway.refusal($0) })
                    gateway.nextRead { _ in refusing(503, "sealing_key_unavailable") }
                    await self.createError("sealing_key_expired", .refused, status: 409, as: SealedCreateRefusedError.self) {
                        try await world.resend()
                    }
                default:
                    gateway.nextCreate(lostAnswer)
                    await self.uncertain("no_answer") { try await world.resend(timeout: 0) }
                }
                return try await notNow(request)
            }
            switch recorded {
            case "its acceptance":
                let state = try await world.create(pool: terms).state
                XCTAssertEqual(state, .accepted)
            case "a refusal":
                let error = await uncertain("sealed_pool_unavailable", status: 400) { try await world.create(pool: self.terms) }
                XCTAssertEqual(error?.message, maybeAnEarlierOne)
                XCTAssertEqual(try world.stored().state, .refused)
            default:
                let error = await createError("sealed_pool_unavailable", .stopped, status: 400) {
                    try await world.create(pool: self.terms)
                }
                XCTAssertEqual(error?.message, notThisSending)
                XCTAssertEqual(try world.stored().state, .sealed)
            }
            XCTAssertEqual(posts(world).count, recorded == "a refusal" ? 3 : 2)
            XCTAssertEqual(Set(posts(world)).count, 1)
            XCTAssertEqual(gateway.jobs.count, 1)
            let status = try await world.batches().open(world.folder.file(main)).refresh()
            XCTAssertEqual([status.status, status.state.rawValue], ["in_progress", "accepted"])
            XCTAssertTrue(status.receiptVerified)
        }
    }

    /// A result key that is kept elsewhere and opens.
    private struct Kept: ExternalResultKey {
        let holder = SealedHolder()
        let suite = SealedVectors.x25519
        let name = "unit"
        var publicKey: Data { Data(holder.publicHalf) }
        func decapsulate(_ enc: Data) async throws -> Data {
            Data(try SealedHPKE.decapsulate(Array(enc), privateHalf: holder.recipient))
        }
    }

    func testTheRequestThatAnOrderMayNotContainIsNamedToACallerThatPassesItsResultKeyAgain() async throws {
        let world = try SealedWorld(self)
        let (gateway, key) = (world.gateway, Kept())
        let unfit: SealedGateway.Answer = {
            try gateway.detail($0, #"{"index":1,"rule":"pool_request","message":"unit why"}"#)
        }
        gateway.nextCreate({ _ in refusing(503, "sealing_key_unavailable") }, unfit, unfit)
        await uncertain("sealing_key_unavailable", status: 503) {
            try await world.create(pool: self.terms, resultKey: key, timeout: 0)
        }
        await createError("detail_unverified", .unchecked, "(result_key_missing)", status: 400) { try await world.resend() }
        let error = await createError(
            "sealed_request_rejected", .rejected, status: 400, as: SealedRequestRejectedError.self
        ) { try await world.resend(resultKey: key) } as? SealedRequestRejectedError
        XCTAssertEqual(error?.index, 1)
        XCTAssertEqual(error?.detailMessage, "unit why")
    }

    func testWithTheStoredBodyGoneARefreshSaysWhatTheGatewayAnswers() async throws {
        // Without the body a create reads the batch, and takes only what the epoch
        // signed. That the time for reading is over is no such thing.
        let world = try SealedWorld(self)
        world.gateway.nextCreate(takenThenLost(world.gateway))
        await uncertain("no_answer") { try await world.create(pool: self.terms, timeout: 0) }
        unlink(world.folder.file(bodyFile))
        let over: SealedGateway.Answer = { _ in refusing(410, "batch_expired") }
        world.gateway.nextRead(over, over)
        let text = "The batch may exist all the same: refresh the job to see what the gateway says of it"
        await uncertain("body_missing", text) { try await world.resend() }
        let job = try await world.batches().open(world.folder.file(main))
        let error = await refused("batch_expired") { try await job.refresh() }
        XCTAssertTrue(error?.message.contains("25-day") == true)
        XCTAssertEqual(posts(world).count, 1)
        XCTAssertEqual(try world.stored().state, .sealed)
    }

    // MARK: - An order that is taken

    /// A new order is answered 202, and one that is there 200, however far it is.
    func testARepeatedCreateOfAnOrderGivesTheJobHoweverFarItIs() async throws {
        for status in ["validating", "in_progress", "failed"] {
            let world = try SealedWorld(self)
            let gateway = world.gateway
            gateway.nextCreate(takenThenLost(gateway), { request in
                var body = try gateway.running(try gateway.open(request))
                body["status"] = .text(status)
                return replying(200, body)
            })
            let job = try await world.create(pool: terms)
            let state = try await job.state
            XCTAssertEqual(state, .accepted)
            XCTAssertEqual(posts(world).count, 2)
            XCTAssertEqual(Set(posts(world)).count, 1)
            XCTAssertEqual(gateway.jobs.map(\.batchId), [job.id])
            XCTAssertNotNil(try world.stored().receipt)
        }
    }

    func testAnOrderIsFollowedToItsEndAndEachAnswerSaysWhatBecameOfItsRequest() async throws {
        for (end, runs, kept, codes, cost) in [
            ("completed", ["8-1", "9-1", "8-1"], [("8-1", "0,2"), ("9-1", "1")], [nil, nil, nil], 120),
            // One portion more, and a request that none of them had.
            ("expired", ["8-1", "9-1", "11-2"], [("8-1", "0"), ("9-1", "1"), ("11-2", "2")], [nil, nil, "batch_item_not_run"], 80),
            // An order that was refused: nothing ran.
            ("failed", ["8-1", "8-1", "8-1"], [("8-1", "0-2")], [String?](repeating: "pool_insufficient_balance", count: 3), 0)
        ] as [(String, [String], [(String, String)], [String?], Int64)] {
            let world = try SealedWorld(self)
            let gateway = world.gateway
            let job = try await world.create(pool: terms)
            let batch = try XCTUnwrap(gateway.jobs.first)
            let failed = Int64(codes.compactMap { $0 }.count)
            let summary = try gateway.summary(batch) {
                $0["status"] = .text(end)
                ($0["completed"], $0["failed"]) = (.number(3 - failed), .number(failed))
                $0["kept"] = .list(kept.map { ["run": .text($0.0), "items": .text($0.1)] })
                $0["usage"] = ["prompt_tokens": .number(cost / 4), "completion_tokens": .number(cost / 8),
                               "cost_microdollars": .number(cost), "is_byok": false]
            }
            let ids = ["first", "second", "third"]
            let answers = try (0..<3).map { index in
                try gateway.answer(batch, index, run: runs[index], plaintext: codes[index].map {
                    #"{"custom_id":"\#(ids[index])","response":null,"error":{"code":"\#($0)","message":"unit why"}}"#
                })
            }
            // Its order is placed, it runs, and it is brought to its end: a job in each of these goes on.
            let says = try ["validating", "in_progress", "finalizing"].map { status -> MadeJSON in
                var body = try gateway.running(batch)
                body["status"] = .text(status)
                return body
            }
            for body in says {
                gateway.nextRead(body)
                gateway.nextRead(body)
                let now = try await job.refresh()
                XCTAssertFalse(now.ended)
                XCTAssertNil(now.summary)
                XCTAssertTrue(now.receiptVerified)
                let error = await refused("not_finished") { try await self.all(job.results()) }
                XCTAssertTrue(error?.message.contains("its status is \(now.status ?? "")") == true)
            }
            // `wait` goes on past all three, and gives whichever end the summary says.
            says.forEach { gateway.nextRead($0) }
            gateway.nextRead(try gateway.finished(batch, summary: summary, answers: answers))
            let done = try await job.wait(timeout: 30 * 3600)
            XCTAssertEqual([done.status, done.state.rawValue], [end, "accepted"])
            XCTAssertTrue(done.ended)
            XCTAssertEqual(world.time.pauses.count, 3)
            XCTAssertEqual(done.summary?.status.rawValue, end)
            XCTAssertEqual(done.summary?.completed, 3 - failed)
            XCTAssertEqual(done.summary?.failed, failed)
            XCTAssertEqual(done.summary?.usage.costMicrodollars, cost)
            gateway.nextRead(try gateway.finished(batch, summary: summary, answers: answers))
            let results = try await all(job.results())
            XCTAssertEqual(results.map(\.customId), ids)
            XCTAssertEqual(results.map(\.run), runs)
            XCTAssertEqual(results.map(\.error), codes.map { code in
                code.map { .object(["code": .string($0), "message": .string("unit why")]) }
            })
            XCTAssertEqual(results.map { $0.response == nil }, codes.map { $0 != nil })
        }
    }
}
#endif
