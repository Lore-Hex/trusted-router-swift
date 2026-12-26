#if canImport(CryptoKit)
import XCTest
@testable import TrustedRouter

// A create up to its first send: what is sealed, to which key, whose it is, and
// that nothing is sealed, sent or left when something is not in order.
final class SealedCreateTests: XCTestCase {
    private let main = "orders.sealed.json"
    private let bodyFile = "orders.sealed.body"
    private let (keyPath, createPath) = ("GET /sealing-key", "POST /api/beta/batches")

    /// Nothing was sent and nothing is left. `asked` is what the gateway was asked.
    private func assertNothingMade(_ world: SealedWorld, asked: [String] = [], line: UInt = #line) {
        XCTAssertEqual(world.folder.names, [], line: line)
        XCTAssertEqual(world.gateway.asked, asked, line: line)
    }

    // MARK: - A batch that is taken

    func testACreateWritesTheJobFileAndTheBodyBeforeItSendsThem() async throws {
        let world = try SealedWorld(self)
        let (folder, gateway) = (world.folder, world.gateway)
        gateway.nextCreate { request in
            XCTAssertEqual(try folder.bytes("orders.sealed.body"), request.body)
            XCTAssertEqual(folder.names, ["orders.sealed.body", "orders.sealed.json"])
            for name in folder.names { XCTAssertEqual(try folder.mode(name), 0o600) }
            let stored = try world.stored()
            XCTAssertEqual(stored.state, .sealed)
            XCTAssertEqual(stored.body, SealedText("orders.sealed.body"))
            XCTAssertNil(stored.receipt)
            return try gateway.accept(request)
        }
        let job = try await world.create()
        let batch = try XCTUnwrap(gateway.jobs.first)
        XCTAssertEqual(gateway.jobs.count, 1)
        XCTAssertEqual(gateway.asked, [keyPath, createPath])
        XCTAssertEqual([job.id, job.jobFile], [batch.batchId, folder.file(main)])
        XCTAssertEqual([job.suite, job.resultSuite], [SealedVectors.x25519, SealedVectors.x25519])
        // Accepted: the receipt is kept, and the body is gone.
        let (state, stored) = (try await job.state, try world.stored())
        XCTAssertEqual(state, .accepted)
        XCTAssertEqual(folder.names, [main])
        XCTAssertEqual(try folder.mode(main), 0o600)
        XCTAssertEqual(stored.state, .accepted)
        XCTAssertNotNil(stored.receipt)
        XCTAssertNil(stored.body)
        XCTAssertEqual(stored.customIds, ["first", "second", "third"].map { SealedText($0) })
        // The requests are what the caller gave.
        XCTAssertEqual(batch.requests, [
            #"{"custom_id":"first","body":{"messages":[{"content":"Hello.","role":"user"}]}}"#,
            "{\"custom_id\":\"second\",\"body\":{\"messages\":[{\"content\":\"Bonjour, caf\u{e9}.\",\"role\":\"user\"}]}}",
            #"{"custom_id":"third","body":{"messages":[],"temperature":0.5}}"#
        ].map { Array($0.utf8) })
        XCTAssertEqual([batch.view.parsed.endpoint, batch.view.parsed.model], ["/v1/chat/completions", "unit/model"])
        // The answers open with what is in the job file, for another process too.
        gateway.end(batch)
        let later = try await world.batches().open(folder.file(main))
        let results = try await all(later.results())
        XCTAssertEqual(results.map(\.customId), ["first", "second", "third"])
    }

    func testWhatWasSealedToAndWhoseItIsStandsInTheJobFile() async throws {
        let world = try SealedWorld(self)
        try await world.create()
        let (stored, epoch) = (try world.stored(), world.gateway.epoch)
        XCTAssertEqual(stored.epoch.id, epoch.epochId)
        XCTAssertEqual(stored.epoch.resultSigningKey, epoch.signing.publicKey)
        XCTAssertEqual(stored.epoch.sealNotAfter, unitNow + 86_400)
        XCTAssertEqual(stored.epoch.openNotAfter, unitNow + 5 * 86_400)
        XCTAssertEqual(stored.evidence.document, epoch.document())
        XCTAssertEqual(stored.evidence.custodyList, epoch.list())
        XCTAssertFalse(stored.evidence.custodyBundle.isEmpty)
        XCTAssertEqual(try stored.view().parsed.owner, hexText(sha(Array(unitCaller.utf8))))
        XCTAssertEqual([stored.endpoint, stored.model], ["/v1/chat/completions", "unit/model"])
        XCTAssertEqual(stored.count, 3)
        XCTAssertNil(stored.replaces)
    }

    func testTheResultKeysPrivateHalfIsInTheJobFileAndNowhereElse() async throws {
        let world = try SealedWorld(self)
        world.gateway.nextCreate(lost)
        let error = await uncertain("no_answer") { try await world.create(timeout: 0) }
        let job = try await world.resend()
        guard case .seed(let seed) = try world.stored().holder else { return XCTFail("no seed") }
        let hidden = [base64(seed), base64url(seed), hexText(seed), "\(seed)"]
        var texts = [error?.message ?? "", "\(String(reflecting: error))"]
        for request in world.gateway.seen {
            texts += [request.url, "\(request.headers)", String(decoding: request.body, as: UTF8.self)]
            XCTAssertNil(request.body.count < 32 ? nil : (0...(request.body.count - 32)).first {
                Array(request.body[$0..<$0 + 32]) == seed
            })
        }
        for value in [job, error as Any] as [Any] {
            var dumped = ""
            dump(value, to: &dumped)
            texts.append(dumped)
        }
        for text in texts { for word in hidden { XCTAssertFalse(text.contains(word)) } }
        XCTAssertTrue(try world.folder.read(main).contains(hidden[0]))
    }

    func testEveryBatchHasAResultKeyASealIdAndAnEncapsulationOfItsOwn() async throws {
        let world = try SealedWorld(self)
        try await world.create()
        try await world.create("second.sealed.json")
        let (first, second) = (try world.stored(), try world.stored("second.sealed.json"))
        XCTAssertNotEqual(first.resultPublic, second.resultPublic)
        XCTAssertNotEqual(first.enc, second.enc)
        XCTAssertNotEqual(try first.view().parsed.sealId, try second.view().parsed.sealId)
        XCTAssertNotEqual(first.batchId, second.batchId)
    }

    func testTheSealingKeyIsFetchedWithoutAnythingOfTheClients() async throws {
        let world = try SealedWorld(self)
        try await world.create(by: try world.client(headers: ["x-unit": "1", "x-api-key": "unit", "cookie": "a=b"]))
        let asked = try XCTUnwrap(world.gateway.seen.first)
        XCTAssertEqual(asked.url, "https://\(world.host)/sealing-key")
        XCTAssertEqual(asked.headers.keys.sorted(), ["accept", "accept-encoding", "accept-language", "user-agent"])
        XCTAssertEqual(asked.headers["accept-encoding"], "identity")
        XCTAssertEqual(asked.body, [])
    }

    func testACreateGoesWithTheKeyThatItsOwnerWasHashedFromWhateverTheDefaultHeadersSay() async throws {
        let world = try SealedWorld(self)
        let headers = ["Authorization": "Bearer another", "X-Api-Key": "another", "x-unit": "1"]
        try await world.create(by: try world.client(headers: headers))
        let sent = try XCTUnwrap(world.gateway.seen.last)
        XCTAssertEqual(sent.url, "https://\(world.host)/api/beta/batches")
        XCTAssertEqual(sent.headers["authorization"], "Bearer \(unitCaller)")
        XCTAssertEqual(sent.headers["content-type"], "application/json")
        XCTAssertEqual(sent.headers["x-unit"], "1")
        XCTAssertNil(sent.headers["x-api-key"])
    }

    func testTelemetryHearsNothingOfAnEncryptedBatch() async throws {
        let world = try SealedWorld(self)
        var options = TrustedRouterOptions(
            apiKey: unitCaller, baseUrl: "https://\(world.host)/v1", urlSession: StandInHosts.session(),
            telemetry: true, telemetrySampleRate: 1)
        options.telemetryURLSession = StandInHosts.session()
        let client = try TrustedRouter(options: options)
        let heard = try XCTUnwrap(client.telemetryReporterStore)
        // An attempt that fails, one that is taken, the answers, and a create that ends with an error.
        world.gateway.nextCreate { _ in refusing(503, "busy") }
        let job = try await world.create(by: client)
        world.gateway.end(try XCTUnwrap(world.gateway.jobs.first))
        let results = try await all(job.results())
        XCTAssertEqual(results.count, 3)
        world.gateway.nextKey { _ in StandInAnswer(500) }
        do {
            try await world.create("second.sealed.json", by: client)
            XCTFail("sealed without a key")
        } catch {}
        XCTAssertEqual(world.gateway.asked.count, 5)
        XCTAssertNil(heard.existing())
        for request in world.gateway.seen { XCTAssertNil(request.headers["x-tr-client"]) }
        // It hears of the client's calls for one request.
        _ = try? await client.chatCompletions(messages: [.user("Hello.")])
        XCTAssertNotNil(heard.existing())
        await client.shutdown()
    }

    func testCustomIdsStayOutOfTheJobFileWhenTheyAreNotToBeKept() async throws {
        let world = try SealedWorld(self)
        try await world.create(keepCustomIds: false)
        XCTAssertNil(try world.stored().customIds)
        XCTAssertFalse(try world.folder.read(main).contains("first"))
    }

    func testAPoolOrdersTermsAreBoundToTheBatchAndGoAsTheyWereGiven() async throws {
        let world = try SealedWorld(self)
        let job = try await world.create(
            model: "professional", pool: BatchPool(maxPrice: "85%", finishWithin: "4h", onDeadline: "cancel"))
        XCTAssertTrue(job.id.hasPrefix("batch_pool_"))
        let sent = try XCTUnwrap(SealedJSON.read(world.gateway.seen[1].body)).value
        XCTAssertEqual(
            sent.spelling(of: "pool").map { String(decoding: $0, as: UTF8.self) },
            #"{"max_price":"85%","finish_within":"4h","on_deadline":"cancel"}"#)
        XCTAssertEqual(try XCTUnwrap(world.gateway.jobs.first).view.parsed.pool, SealedPoolTerms(
            maxPrice: "85%", finishWithin: "4h", onDeadline: "cancel", minPrivacy: "confidential"))
        // What is left out has a meaning, and only the header writes it out.
        try await world.create("second.sealed.json", pool: BatchPool(maxPrice: "0.5", finishWithin: "24h"))
        XCTAssertEqual(try XCTUnwrap(world.gateway.jobs.last).view.parsed.pool, SealedPoolTerms(
            maxPrice: "0.5", finishWithin: "24h", onDeadline: "spot", minPrivacy: "confidential"))
    }

    func testAnAnswer200ThatHandsTheReceiptOnIsAnAcceptance() async throws {
        let world = try SealedWorld(self)
        let gateway = world.gateway
        gateway.nextCreate { try gateway.accept($0, status: 200) }
        let state = try await world.create().state
        XCTAssertEqual(state, .accepted)
    }

    // MARK: - The sealing key

    func testWithoutASealingKeyNothingIsSealedOrLeft() async throws {
        for (name, reason, text, answer) in [
            ("answered 503", "sealing_key_unavailable", "status 503; nothing was sealed", { _ in refusing(503, "unit") }),
            ("a redirect", "sealing_key_unavailable", "status 307;", { _ in StandInAnswer(307) }),
            ("no answer", "sealing_key_unavailable", "no answer (URLError -1005, the connection was lost); nothing", lost),
            ("not decoded", "invalid_envelope", "the answer does not decode",
             { _ in throw URLError(.cannotDecodeContentData) }),
            ("over 1 MiB", "invalid_envelope", "1048576",
             { _ in StandInAnswer(200, [UInt8](repeating: 32, count: 1_048_577)) }),
            ("not the evidence", "invalid_envelope", "", { _ in StandInAnswer(200, Array("{}".utf8)) })
        ] as [(String, String, String, SealedGateway.Answer)] {
            let world = try SealedWorld(self)
            world.gateway.nextKey(answer)
            do {
                _ = try await world.create()
                XCTFail("made: \(name)")
            } catch {
                isRefusal(error, 1, reason, name)
                XCTAssertTrue(text.isEmpty || "\(error)".contains(text), "\(error)")
            }
            assertNothingMade(world, asked: [keyPath])
        }
    }

    func testEveryCaseOfTheSharedKeyChecksThroughACreate() async throws {
        var sent = 0
        try await runVectors("sealing-document.json", sets: ["cases": runsWhole { [self] entry in
            let (world, checker, senders) = (try SealedWorld(self), try VectorChecker(entry), SealedCounter())
            world.time.unix = VectorChecker.now
            world.checker = checker
            world.onSender = { senders.next() }
            world.gateway.nextKey { _ in StandInAnswer(200, checker.answer) }
            world.gateway.nextCreate(unknownSeal)
            let (expect, name) = (entry["expect"], entry["variant"].text)
            guard expect["accepted"].flag else {
                await refused(expect["check"].number, VectorChecker.reason(expect), name) { try await world.create() }
                XCTAssertEqual(senders.count, 0, name)
                return assertNothingMade(world, asked: [keyPath])
            }
            sent += 1
            await createError(
                "sealed_batches_not_taken", .notTaken, status: 400, as: SealedBatchesNotTakenError.self
            ) { try await world.create() }
            XCTAssertEqual(senders.count, 1, name)
            XCTAssertEqual(world.gateway.asked, [keyPath, createPath], name)
            XCTAssertEqual(world.folder.names, [bodyFile, main], name)
            // What was sent is what is on the disk, and the job file keeps the evidence that was checked.
            XCTAssertEqual(world.gateway.seen.last?.body, try world.folder.bytes(bodyFile), name)
            let (stored, answer) = (try world.stored(), try XCTUnwrap(SealedJSON.read(checker.answer)).value)
            XCTAssertEqual(stored.epoch.id, expect["epoch_id"].text, name)
            XCTAssertEqual(stored.evidence, SealedKeyEvidence(
                document: try answer.checkedBytes("document"), att: try XCTUnwrap(answer["att"]?.string),
                custodyList: checker.pair.raw, custodyBundle: checker.pair.bundle), name)
        }])
        XCTAssertEqual(sent, 11)
    }

    func testAURLThatHoldsUserInformationIsAskedNothing() async throws {
        let world = try SealedWorld(self)
        let client = try TrustedRouter(options: TrustedRouterOptions(
            apiKey: unitCaller, baseUrl: "https://a:b@\(world.host)/v1", urlSession: StandInHosts.session()))
        await refused(1, "sealing_key_unavailable", ending: "holds user information); nothing was sealed") {
            try await world.create(by: client)
        }
        assertNothingMade(world)
    }

    /// A checker after whose check something happens, or whose decision is another.
    private struct Between: SealingKeyChecker {
        let inner: any SealingKeyChecker
        var checked: @Sendable () -> Void = {}
        var decided: @Sendable () throws -> Void = {}

        func check(_ answer: [UInt8], now: Int64, suites: [SealedSuite]) async throws -> CheckedSealingKey {
            let key = try await inner.check(answer, now: now, suites: suites)
            checked()
            return key
        }

        func deciding<Made>(_ key: CheckedSealingKey, _ held: (RememberCustodyList) throws -> Made) throws -> Made {
            try decided()
            return try inner.deciding(key, held)
        }
    }

    func testEvidenceThatWentStaleBeforeTheDecisionIsLookedAtOnceMoreAndOnlyOnce() async throws {
        let world = try SealedWorld(self)
        let time = world.time
        // The token's hour goes by between each check and its decision.
        world.checker = Between(inner: world.checker, checked: { time.unix = unitNow + 3601 })
        let gateway = world.gateway
        let answer: SealedGateway.Answer = { _ in
            time.unix = unitNow
            return StandInAnswer(200, gateway.epoch.answer())
        }
        gateway.nextKey(answer, answer, { _ in refusing(503, "unit") })
        await refused(2, "token_expired") { try await world.create() }
        assertNothingMade(world, asked: [keyPath, keyPath])
    }

    func testABatchIsSealedOnTheEvidenceOfTheSecondCheckWhenTheFirstWentStale() async throws {
        let world = try SealedWorld(self)
        let (gateway, first, decisions) = (world.gateway, world.gateway.epoch, SealedCounter())
        world.checker = Between(inner: world.checker, decided: {
            guard decisions.next() > 0 else {
                gateway.renew() // The next answer names another epoch.
                throw SealingKeyError(step: 4, "custody_list_superseded", "unit")
            }
        })
        let job = try await world.create()
        XCTAssertEqual(gateway.asked, [keyPath, keyPath, createPath])
        XCTAssertEqual(decisions.count, 2)
        XCTAssertNotEqual(gateway.epoch.epochId, first.epochId)
        XCTAssertEqual(try world.stored().epoch.id, gateway.epoch.epochId)
        XCTAssertEqual(gateway.jobs.map(\.batchId), [job.id])
        XCTAssertEqual(gateway.jobs.first?.view.binding.epoch, gateway.epoch.epochId)
    }

    func testTwoListsThatDifferAtOneTimeEndTheCallAndAreNotAskedAboutAgain() async throws {
        let world = try SealedWorld(self)
        world.checker = Between(inner: world.checker, decided: {
            throw SealingKeyError(step: 4, "custody_list_conflict", "unit")
        })
        await refused(4, "custody_list_conflict") { try await world.create() }
        assertNothingMade(world, asked: [keyPath])
    }

    func testTheClockIsReadAfreshRightBeforeTheEncapsulationAndOnceMoreRightAfterIt() async throws {
        // The reading, counted from each check's own, at which the token's time is over: none, that before the
        // encapsulation, or that after it. And after how many readings an encapsulation was made.
        for (late, readings, made) in [(nil, 3, [2]), (1, 4, []), (2, 6, [2, 5])] as [(Int?, Int, [Int])] {
            let world = try SealedWorld(self)
            let (read, senders) = (SealedCounter(), Seen<Int>())
            world.onSender = { senders.add(read.count) }
            var machine = world.machine()
            machine.clock = {
                let place = read.next()
                return late.map { place % ($0 + 1) == $0 } == true ? unitNow + 3601 : unitNow
            }
            let batches = Batches(try world.client(), leavingProductionTrustForTests: machine)
            let create = {
                try await batches.create(
                    endpoint: "/v1/chat/completions", model: "unit/model", requests: unitRequests,
                    jobFile: world.folder.file(self.main))
            }
            if late == nil {
                _ = try await create()
                XCTAssertEqual(world.gateway.asked, [keyPath, createPath])
            } else {
                await refused(2, "token_expired") { try await create() }
                assertNothingMade(world, asked: [keyPath, keyPath])
            }
            XCTAssertEqual(read.count, readings)
            XCTAssertEqual(senders.all, made)
        }
    }

    func testAnEpochsKeyThatCannotBeSealedToRefuses() async throws {
        let world = try SealedWorld(self)
        // Every shared secret with this point is zero.
        world.gateway.renew(SealedHolder(publicHalf: [UInt8](repeating: 0, count: 32)))
        await refused(6, "public_key_unusable") { try await world.create() }
        assertNothingMade(world, asked: [keyPath, keyPath])
    }

    // MARK: - What cannot be sealed

    func testRequestsThatCannotBeSealedAreRefusedByTheirPositionBeforeAnythingIsAsked() async throws {
        let deep = (0..<300).reduce(1 as Any) { inner, _ in [inner] }
        for (requests, text, index) in [
            ([], "at least one request", nil),
            ([BatchRequest(customId: "a", body: ["unit words": Double.infinity])], "a request that is not JSON", 0),
            ([unitRequests[0], BatchRequest(customId: "b", body: ["unit words": Date()])], "a request that is not JSON", 1),
            ([BatchRequest(customId: "a", body: ["unit words": deep])], "more than 256 objects and lists", 0)
        ] as [([BatchRequest], String, Int?)] {
            let world = try SealedWorld(self)
            let error = await refused("invalid_request") { try await world.create(requests: requests) } as? SealedFormatError
            XCTAssertEqual(error?.index, index)
            XCTAssertTrue(error?.message.contains(text) == true, "\(String(describing: error))")
            XCTAssertFalse(String(reflecting: error).contains("unit words"))
            assertNothingMade(world)
        }
    }

    func testMoreThan50000RequestsAreRefused() async throws {
        let world = try SealedWorld(self)
        let one = BatchRequest(customId: "a", itemForTests: Array("{}".utf8))
        let error = await refused("invalid_request") {
            try await world.create(requests: [BatchRequest](repeating: one, count: 50_001))
        } as? SealedFormatError
        XCTAssertNil(error?.index)
        XCTAssertTrue(error?.message.contains("more than 50000 requests") == true)
        assertNothingMade(world)
        try await world.create(requests: [BatchRequest](repeating: one, count: 50_000), keepCustomIds: false)
        XCTAssertEqual(world.gateway.jobs.first?.count, 50_000)
    }

    func testABodyOver10MiBIsRefusedBeforeTheKeyIsFetchedWithTheNumberThatFits() async throws {
        let world = try SealedWorld(self)
        let large = BatchRequest(customId: "a", body: ["text": String(repeating: "x", count: 3 << 20)])
        let error = await refused("create_too_large") { try await world.create(requests: [large, large, large]) }
        XCTAssertTrue(error?.message.hasSuffix("the first 2 of the 3 requests fit") == true)
        // One that was given up while it was written has no size, and fits nowhere.
        let endless = BatchRequest(customId: "a", body: ["text": String(repeating: "x", count: 11 << 20)])
        let other = await refused("create_too_large") { try await world.create(requests: [unitRequests[0], endless, large]) }
        XCTAssertTrue(other?.message.hasSuffix("the first 1 of the 3 requests fit") == true)
        assertNothingMade(world)
    }

    func testABodyOfExactly10MiBGoesAndNotOneByteMore() async throws {
        let world = try SealedWorld(self)
        // Of the endpoint's text and of the request's, whose base64 grows by four.
        let sized = { (request: Int, endpoint: Int) in
            try await world.create(
                requests: [BatchRequest(customId: "a", itemForTests: [UInt8](repeating: 32, count: request))],
                endpoint: "/v1/" + String(repeating: "x", count: endpoint), keepCustomIds: false)
        }
        var request = 7_800_000
        try await sized(request, 0)
        let first = try XCTUnwrap(world.gateway.seen.last).body.count
        try FileManager.default.removeItem(atPath: world.folder.file(main))
        let room = SealedLimits.body - first
        request += room / 4 * 3
        try await sized(request, room % 4)
        XCTAssertEqual(world.gateway.seen.last?.body.count, SealedLimits.body)
        try FileManager.default.removeItem(atPath: world.folder.file(main))
        world.gateway.forget()
        await refused("create_too_large") { try await sized(request, room % 4 + 1) }
        await refused("create_too_large") { try await sized(request + 3, room % 4) }
        assertNothingMade(world)
    }

    func testWhatDoesNotGoTogetherIsRefusedBeforeAnythingIsAsked() async throws {
        let world = try SealedWorld(self)
        for (endpoint, model, pool, reason) in [
            ("a\"", "unit/model", nil, "invalid_value"), ("/v1/responses", "", nil, "invalid_value"),
            ("", "unit/model", nil, "invalid_value"), ("/v1/responses", "unit\nmodel", nil, "invalid_value"),
            ("/v1/responses", "unit/model", BatchPool(maxPrice: "", finishWithin: "4h"), "invalid_value"),
            ("/v1/responses", "unit/model", BatchPool(maxPrice: "1", finishWithin: "4h\""), "invalid_value"),
            ("/v1/responses", "unit/model", BatchPool(maxPrice: "1", finishWithin: "4h", onDeadline: ""), "invalid_value"),
            ("/v1/responses", "unit/model", BatchPool(maxPrice: "1", finishWithin: "4h", minPrivacy: "\u{e9}"), "invalid_value")
        ] as [(String, String, BatchPool?, String)] {
            let error = await refused(reason) { try await world.create(endpoint: endpoint, model: model, pool: pool) }
            XCTAssertTrue(error is SealedFormatError)
        }
        for timeout in [-1, .nan, -.infinity] as [TimeInterval] {
            await refused("invalid_argument") { try await world.create(timeout: timeout) }
            await refused("invalid_argument") { try await world.resend(timeout: timeout) }
        }
        assertNothingMade(world)
    }

    func testABatchHasNoOwnerWithoutAnAPIKeyThatAHeaderCanCarry() async throws {
        for (apiKey, reason) in [
            (nil, "api_key_missing"), ("", "api_key_missing"), ("unit caller", "api_key_invalid"),
            ("unit-\u{e9}", "api_key_invalid"), ("unit\n", "api_key_invalid"), ("unit\u{7f}", "api_key_invalid")
        ] as [(String?, String)] {
            let world = try SealedWorld(self)
            let error = await refused(reason) { try await world.create(by: try world.client(apiKey: apiKey)) }
            XCTAssertTrue(error is SealedFormatError)
            if let apiKey, !apiKey.isEmpty { XCTAssertFalse(error?.message.contains(apiKey) == true) }
            assertNothingMade(world)
        }
    }

    /// A result key that is kept elsewhere.
    private struct Elsewhere: ExternalResultKey {
        var suite = SealedVectors.x25519
        var publicKey = Data(SealedHolder().publicHalf)
        var name = "unit slot"
        func decapsulate(_ enc: Data) async throws -> Data { throw URLError(.unknown) }
    }

    func testAnAnswerCanBeSealedToAKeyThatTheCallerHolds() async throws {
        let world = try SealedWorld(self)
        let key = Elsewhere()
        try await world.create(resultKey: key)
        let stored = try world.stored()
        XCTAssertEqual(stored.resultPublic, Array(key.publicKey))
        guard case .external(let name) = stored.holder else { return XCTFail("a seed") }
        XCTAssertEqual(name.string, "unit slot")
        XCTAssertFalse(try world.folder.read(main).contains("private_seed"))
        XCTAssertEqual(world.gateway.jobs.first?.view.parsed.resultPublic, Array(key.publicKey))
    }

    func testAKeyOfTheCallersThatCannotBeOneIsRefusedBeforeAnythingIsAsked() async throws {
        let world = try SealedWorld(self)
        for (key, reason) in [
            (Elsewhere(suite: "unit"), "unknown_suite"), (Elsewhere(publicKey: Data([1])), "public_key_unusable"),
            (Elsewhere(publicKey: Data(count: 32)), "public_key_unusable"), (Elsewhere(name: ""), "invalid_argument")
        ] {
            await refused(reason) { try await world.create(resultKey: key) }
        }
        let key = Elsewhere(suite: SealedVectors.xwing)
        let error = await refused("xwing_unavailable") { try await world.create(resultKey: key) }
        XCTAssertEqual(
            error?.message,
            "the X-Wing suite needs ML-KEM-768, which this version of the library does not carry; the X25519 suite works "
                + "here, and the Python and Go clients open an X-Wing job")
        assertNothingMade(world)
    }

    // MARK: - Cancellation

    func testACallThatIsCancelledBeforeItBeginsDoesNothing() async throws {
        let world = try SealedWorld(self)
        try await world.create()
        world.gateway.forget()
        for call in [{ try await world.create("new.json") }, { try await world.create() }, { try await world.resend() }]
            as [@Sendable () async throws -> SealedBatchJob] {
            await cancelling {
                while !Task.isCancelled { await Task.yield() }
                return try await call()
            } when: { cancel in Task { cancel() } }
        }
        XCTAssertEqual(world.gateway.asked, [])
        XCTAssertEqual(world.folder.names, [main])
    }

    func testACancellationDuringTheKeysFetchLeavesNothing() async throws {
        let world = try SealedWorld(self)
        await cancelling { try await world.create() } when: { cancel in
            world.gateway.nextKey { _ in
                cancel()
                // It never answers. Only the cancellation ends the wait.
                try await Task.sleep(nanoseconds: 60_000_000_000)
                return refusing(503, "unit")
            }
        }
        assertNothingMade(world, asked: [keyPath])
    }

    func testACancellationWhileTheCreateIsUnderWayLeavesTheFilesAsTheyAre() async throws {
        for timeout in [300, 0] as [TimeInterval] { // With time for another attempt, and without.
            let world = try SealedWorld(self)
            await cancelling { try await world.create(timeout: timeout) } when: { cancel in
                world.gateway.nextCreate { _ in
                    cancel()
                    try await Task.sleep(nanoseconds: 60_000_000_000)
                    return refusing(503, "unit")
                }
            }
            XCTAssertEqual(world.gateway.asked, [keyPath, createPath])
            XCTAssertEqual(world.folder.names, [bodyFile, main])
            XCTAssertEqual(try world.stored().state, .sealed)
            // The job goes on from its file.
            let state = try await world.resend().state
            XCTAssertEqual(state, .accepted)
        }
    }

    func testACancellationDuringAPauseSendsNoMore() async throws {
        let world = try SealedWorld(self)
        world.gateway.nextCreate(lost)
        await cancelling { try await world.create() } when: { cancel in
            world.onPause = { _ in
                cancel()
                try await SealedMachine.production.sleep(60)
            }
        }
        XCTAssertEqual(world.gateway.asked, [keyPath, createPath])
        XCTAssertEqual(try world.stored().state, .sealed)
    }
}
#endif
