#if canImport(CryptoKit)
import XCTest
@testable import TrustedRouter

// How a create that was sent ends: every answer that a gateway can give, what
// it proves, and that the same bytes, and nothing else, go again.
final class SealedOutcomeTests: XCTestCase {
    private let other = SignerForTests()
    private let bodyFile = "orders.sealed.body"
    private let main = "orders.sealed.json"
    private let (keyPath, createPath) = ("GET /sealing-key", "POST /api/beta/batches")
    private func readPath(_ id: String) -> String { "GET /api/beta/batches/\(id)" }

    /// What was sent for the creates, each the same bytes.
    private func assertSameBytes(_ world: SealedWorld, times: Int, line: UInt = #line) {
        let sent = world.gateway.seen.filter { $0.method == "POST" }.map(\.body)
        XCTAssertEqual(sent.count, times, line: line)
        XCTAssertTrue(sent.allSatisfy { $0 == sent[0] }, line: line)
    }

    /// Both files are there, and the job file says that nothing is known.
    private func assertKept(_ world: SealedWorld, _ state: SealedBatchState = .sealed, line: UInt = #line) {
        XCTAssertEqual(world.folder.names, [bodyFile, main], line: line)
        XCTAssertEqual(try world.stored().state, state, line: line)
    }

    // MARK: - An outcome that is not known

    /// Answers after which the batch may exist: a name, the answer, the reason, the status, and words of the message.
    private var uncertainAnswers: [(String, (SealedGateway) -> SealedGateway.Answer, String, Int?, String)] {
        let other = self.other
        return [
            ("no answer", { _ in lost }, "no_answer", nil, "no answer (URLError -1005, the connection was lost)"),
            ("a 500", { _ in { _ in refusing(500, "unit") } }, "unknown_code", 500,
             "500 with a code that this library does not name"),
            ("a 502 without a body", { _ in { _ in StandInAnswer(502) } }, "502", 502, "last answer was 502, and"),
            ("a 503 with a code", { _ in { _ in refusing(503, "sealing_key_unavailable") } }, "sealing_key_unavailable",
             503, "503 sealing_key_unavailable"),
            ("a 599", { _ in { _ in StandInAnswer(599) } }, "599", 599, "599"),
            ("a 429", { _ in { _ in refusing(429, "bad_request") } }, "bad_request", 429, "429 bad_request"),
            ("a 409 of an instance without the key", { _ in { _ in refusing(409, "sealing_key_unknown") } },
             "sealing_key_unknown", 409, "409 sealing_key_unknown"),
            ("a 409 without a code", { _ in { _ in replying(409, [:]) } }, "conflict", 409, "last answer was 409, and"),
            ("a 409 that is too long to be read", { _ in { _ in
                refusing(409, "batch_id_conflict", more: [("note", .text(String(repeating: "x", count: 4096)))])
            } }, "conflict", 409, "409"),
            ("a receipt of another key", { gateway in { request in
                let job = try gateway.open(request)
                return replying(202, gateway.batch(job, [("seal", try gateway.seal(job, by: other))]))
            } }, "receipt_unverified", 202, "a 202 without a receipt that verifies (receipt_signature)"),
            ("a receipt of another batch", { gateway in { request in
                let job = try gateway.open(request)
                let world = SealedHolder()
                var seal = try gateway.seal(job)
                seal["epoch"] = .text(world.epochId)
                return replying(202, gateway.batch(job, [("seal", seal)]))
            } }, "receipt_unverified", 202, "without a receipt that verifies"),
            ("a 200 without a receipt", { gateway in { replying(200, gateway.batch(try gateway.open($0))) } },
             "receipt_unverified", 200, "a 200 without a receipt that verifies"),
            ("a 202 that is no JSON", { _ in { _ in StandInAnswer(202, Array("unit words".utf8)) } },
             "receipt_unverified", 202, "without a receipt that verifies"),
            ("a refusal of another key", { gateway in { try gateway.refusal($0, by: other) } }, "refusal_unverified", 409,
             "without a refusal that verifies (refusal_signature)"),
            ("a refusal without a signature", { _ in { _ in refusing(409, "sealing_key_expired") } },
             "refusal_unverified", 409, "without a refusal")
        ]
    }

    func testAfterAnAnswerThatSettlesNothingTheSameBytesAreSentAgain() async throws {
        for (name, answer, _, _, _) in uncertainAnswers {
            let world = try SealedWorld(self)
            world.gateway.nextCreate(answer(world.gateway))
            let state = try await world.create().state
            XCTAssertEqual(state, .accepted, name)
            XCTAssertEqual(world.gateway.asked, [keyPath, createPath, createPath], name)
            XCTAssertEqual(world.time.pauses, [1], name)
            assertSameBytes(world, times: 2)
            XCTAssertEqual(world.gateway.jobs.count, 1, name)
        }
    }

    func testACreateThatEndsWithSuchAnAnswerMayExistAndBothFilesStay() async throws {
        for (name, answer, reason, status, text) in uncertainAnswers {
            let world = try SealedWorld(self)
            world.gateway.nextCreate(answer(world.gateway))
            let error = await uncertain(reason, text, status: status) { try await world.create(timeout: 0) }
            XCTAssertEqual(error?.jobFile, world.folder.file(main), name)
            XCTAssertFalse(error?.message.contains("unit words") == true, name)
            assertKept(world)
            XCTAssertEqual(world.gateway.asked, [keyPath, createPath], name)
        }
    }

    func testAnUncertainCreateSaysThatTheBatchMayExistAndWhatCanBeDone() async throws {
        let world = try SealedWorld(self)
        world.gateway.nextCreate(lost)
        let error = await uncertain("no_answer") { try await world.create(timeout: 0) }
        XCTAssertTrue(error?.message.contains("The batch may exist and may be running. The job file and the stored body are kept: create it again from the job file (the same bytes), refresh it, or seal the requests again with `replaces` (then a second batch may run and be charged beside the first).") == true)
    }

    func testAPauseDoublesUpTo30SecondsAndNoneIsMadeThatWouldEndAfterTheTimeAllowed() async throws {
        let world = try SealedWorld(self)
        for _ in 0..<20 { world.gateway.nextCreate(lost) }
        await uncertain("no_answer") { try await world.create(timeout: 100) }
        XCTAssertEqual(world.time.pauses, [1, 2, 4, 8, 16, 30, 30])
        assertSameBytes(world, times: 8)
    }

    func testACreateGoesOnFor300SecondsUnlessATimeIsGiven() async throws {
        let world = try SealedWorld(self)
        for _ in 0..<40 { world.gateway.nextCreate(lost) }
        let batches = try world.batches()
        await uncertain("no_answer") {
            try await batches.create(
                endpoint: "/v1/chat/completions", model: "unit/model", requests: unitRequests,
                jobFile: world.folder.file(self.main))
        }
        XCTAssertTrue(270...300 ~= world.time.now, "\(world.time.now)")
        let before = world.time.now
        await uncertain("no_answer") { try await batches.create(jobFile: world.folder.file(self.main)) }
        XCTAssertTrue(270...300 ~= world.time.now - before, "\(world.time.now)")
    }

    func testAPauseThatEndsLateMakesNoFurtherAttempt() async throws {
        let world = try SealedWorld(self)
        world.time.late = 60
        world.gateway.nextCreate(lost)
        await uncertain("no_answer") { try await world.create(timeout: 30) }
        XCTAssertEqual(world.time.pauses, [1])
        assertSameBytes(world, times: 1)
    }

    func testOnlyA429AndA5xxSayWhenToAskAgainAndTheirHintIsAFloor() async throws {
        for (status, hint, pause) in [(429, "7", 7), (500, "7", 7), (503, "7", 7), (429, "0", 1), (503, "0", 1), (409, "7", 1),
                                      (202, "7", 1)] as [(Int, String, TimeInterval)] {
            let world = try SealedWorld(self)
            let gateway = world.gateway
            gateway.nextCreate { request in
                guard status == 202 else {
                    return refusing(status, "sealing_key_unknown", headers: ["retry-after": hint])
                }
                return replying(202, gateway.batch(try gateway.open(request)), ["retry-after": hint])
            }
            let state = try await world.create(timeout: 7).state
            XCTAssertEqual(state, .accepted)
            XCTAssertEqual(world.time.pauses, [pause], "\(status)")
        }
        // A hint beyond the time allowed ends the call at once.
        let world = try SealedWorld(self)
        world.gateway.nextCreate { _ in refusing(503, "unit", headers: ["retry-after": "31"]) }
        await uncertain("unknown_code", status: 503) { try await world.create(timeout: 30) }
        XCTAssertEqual(world.time.pauses, [])
    }

    func testTheTimeOfACreateCountsFromItsFirstSend() async throws {
        let world = try SealedWorld(self)
        let (gateway, time) = (world.gateway, world.time)
        gateway.nextKey { _ in
            time.pass(500)
            return StandInAnswer(200, gateway.epoch.answer())
        }
        gateway.nextCreate(lost)
        try await world.create(timeout: 1)
        assertSameBytes(world, times: 2)
    }

    func testAnAnswerLostAfterTheBatchWasStoredIsSettledByTheSameBytes() async throws {
        let world = try SealedWorld(self)
        let gateway = world.gateway
        gateway.nextCreate { request in
            _ = try gateway.open(request)
            throw URLError(.networkConnectionLost)
        }
        try await world.create()
        XCTAssertEqual(gateway.jobs.count, 1)
        assertSameBytes(world, times: 2)
        XCTAssertEqual(world.folder.names, [main])
    }

    func testAFailureIsNamedByItsKindAndNothingOfItIsQuoted() async throws {
        for (thrown, name) in [
            (URLError(.timedOut, userInfo: [NSLocalizedDescriptionKey: "unit words"]), "URLError -1001, it timed out"),
            (NSError(domain: "unit words", code: 7, userInfo: [NSLocalizedDescriptionKey: "unit words"]), "NSURLError)"),
            (POSIXError(.ECONNRESET), "POSIXError 54")
        ] as [(Error, String)] {
            let world = try SealedWorld(self)
            world.gateway.nextCreate { _ in throw thrown }
            let error = await uncertain("no_answer", "no answer (\(name)") { try await world.create(timeout: 0) }
            XCTAssertFalse(String(reflecting: error).contains("unit words"))
        }
    }

    // MARK: - A signed refusal

    func testASignedRefusalEndsTheCreateWhenNothingSignedIsFoundByTheId() async throws {
        let world = try SealedWorld(self)
        let gateway = world.gateway
        gateway.nextCreate { try gateway.refusal($0) }
        gateway.nextRead { _ in refusing(404, "not_found") }
        let error = await createError(
            "sealing_key_expired", .refused, "refused the batch, under its signature (seal_window_closed)", status: 409,
            as: SealedCreateRefusedError.self) { try await world.create() }
        XCTAssertEqual((error as? SealedCreateRefusedError)?.refusalReason, "seal_window_closed")
        XCTAssertEqual(error?.jobFile, world.folder.file(main))
        XCTAssertTrue(error?.message.contains("may exist all the same") == true)
        let batch = try XCTUnwrap(gateway.jobs.first)
        XCTAssertEqual(gateway.asked, [keyPath, createPath, readPath(batch.batchId)])
        assertKept(world, .refused)
        let stored = try world.stored()
        XCTAssertNotNil(stored.refusal)
        XCTAssertNil(stored.receipt)
        let state = try await world.batches().open(world.folder.file(main)).state
        XCTAssertEqual(state, .refused)
    }

    func testAfterASignedRefusalAnythingThatTheEpochSignedForTheBatchIsAnAcceptance() async throws {
        for (name, answer, hasReceipt) in [
            ("a receipt", { try $0.running($1) }, true),
            ("a signed summary", { gateway, job in gateway.batch(job, [("final", try gateway.summary(job))]) }, false),
            ("one signed answer", { gateway, job in
                gateway.batch(job, [("results", [[:], try gateway.answer(job, 1)])])
            }, false)
        ] as [(String, @Sendable (SealedGateway, GatewayJob) throws -> MadeJSON, Bool)] {
            let world = try SealedWorld(self)
            let gateway = world.gateway
            gateway.nextCreate { try gateway.refusal($0) }
            gateway.nextRead { _ in replying(200, try answer(gateway, try XCTUnwrap(gateway.jobs.first))) }
            let state = try await world.create().state
            XCTAssertEqual(state, .accepted, name)
            let stored = try world.stored()
            XCTAssertNil(stored.refusal, name)
            XCTAssertEqual(stored.receipt != nil, hasReceipt, name)
            XCTAssertEqual(world.folder.names, [main], name)
        }
    }

    func testAfterASignedRefusalNothingElseProvesAnything() async throws {
        let other = self.other
        for (name, answer) in [
            ("signed by another key", { gateway, job in
                gateway.batch(job, [
                    ("seal", try gateway.seal(job, by: other)), ("final", try gateway.summary(job, by: other)),
                    ("results", [try gateway.answer(job, 0, by: other)])
                ])
            }),
            ("not said to be sealed", { gateway, job in
                var read = try gateway.finished(job)
                read["seal"] = try gateway.seal(job)
                read["sealed"] = false
                return read
            }),
            ("of another batch", { gateway, job in
                var read = try gateway.running(job)
                read["id"] = .text("batch_" + String(repeating: "0", count: 32))
                return read
            }),
            ("no object", { _, _ in .list([]) })
        ] as [(String, @Sendable (SealedGateway, GatewayJob) throws -> MadeJSON)] {
            let world = try SealedWorld(self)
            let gateway = world.gateway
            gateway.nextCreate { try gateway.refusal($0) }
            gateway.nextRead { _ in replying(200, try answer(gateway, try XCTUnwrap(gateway.jobs.first))) }
            await createError("sealing_key_expired", .refused, status: 409, as: SealedCreateRefusedError.self) {
                try await world.create()
            }
            assertKept(world, .refused)
            XCTAssertEqual(gateway.asked.count, 3, name)
        }
    }

    // MARK: - A request that is not valid

    private let detail = #"{"index":1,"rule":"unit_rule","message":"messages must not be empty"}"#

    func testARequestThatIsNotValidIsNamedByTheDetailThatTheGatewaySealed() async throws {
        let world = try SealedWorld(self)
        let (gateway, detail) = (world.gateway, self.detail)
        gateway.nextCreate { try gateway.detail($0, detail) }
        let error = await createError(
            "sealed_request_rejected", .rejected, "request 1 is not valid (unit_rule): messages must not be empty",
            status: 400, as: SealedRequestRejectedError.self) { try await world.create() } as? SealedRequestRejectedError
        XCTAssertEqual(error?.index, 1)
        XCTAssertEqual(error?.rule, "unit_rule")
        XCTAssertEqual(error?.detailMessage, "messages must not be empty")
        XCTAssertEqual(error?.jobFile, world.folder.file(main))
        assertKept(world)
        assertSameBytes(world, times: 1)
    }

    func testADetailThatCannotBeCheckedIsNotShown() async throws {
        let (other, detail) = (self.other, self.detail)
        for (name, answer, why) in [
            ("signed by another key", { gateway in { try gateway.detail($0, detail, by: other) } }, "detail_signature"),
            ("without its form", { gateway in { try gateway.detail($0, #"{"unit words":1}"#) } }, "detail_"),
            ("sealed for another key", { gateway in { request in
                try gateway.detail(request, detail) { $0["enc"] = .text(base64(SealedHolder().publicHalf)) }
            } }, "detail_signature"),
            ("not there", { _ in { _ in refusing(400, "sealed_request_rejected") } }, "")
        ] as [(String, (SealedGateway) -> SealedGateway.Answer, String)] {
            let world = try SealedWorld(self)
            world.gateway.nextCreate(answer(world.gateway))
            let error = await createError(
                "detail_unverified", .unchecked, "its answer could not be checked (\(why)", status: 400
            ) { try await world.create() }
            for word in ["unit_rule", "messages must", "unit words"] {
                XCTAssertFalse(String(reflecting: error).contains(word), name)
            }
            assertKept(world)
        }
    }

    /// A result key that is kept elsewhere, whose holder never answers.
    private struct Silent: ExternalResultKey {
        let suite = SealedVectors.x25519
        let publicKey = Data(SealedHolder().publicHalf)
        let name = "unit slot"
        let asked: @Sendable () -> Void
        func decapsulate(_ enc: Data) async throws -> Data {
            asked()
            // Whatever it throws once it is cancelled is not what the caller gets.
            do { try await Task.sleep(nanoseconds: 60_000_000_000) } catch { throw URLError(.unknown) }
            return Data()
        }
    }

    /// A result key that is kept elsewhere, whose holder throws, or gives something else than the shared secret.
    private struct Refusing: ExternalResultKey {
        let suite = SealedVectors.x25519
        let publicKey = Data(SealedHolder().publicHalf)
        let name = "unit slot"
        let given: @Sendable () throws -> Data
        func decapsulate(_ enc: Data) async throws -> Data { try given() }
    }

    func testAKeyKeptElsewhereIsAskedOnceForAGenuineDetailAndNeverForAnother() async throws {
        for (signer, reason, calls) in [(other, "detail_unverified", 0), (nil, "sealed_request_rejected", 1)]
            as [(SignerForTests?, String, Int)] {
            let world = try SealedWorld(self)
            let (gateway, detail, asked) = (world.gateway, self.detail, SealedCounter())
            let answer: SealedGateway.Answer = { try gateway.detail($0, detail, by: signer) }
            gateway.nextCreate(answer, answer)
            let key = try SealedReadingTests.KeptElsewhere { asked.next(); return $0 }
            await refused(reason) { try await world.create(resultKey: key) }
            XCTAssertEqual(asked.count, calls, reason)
            await refused(reason) { try await world.resend(resultKey: key) }
            XCTAssertEqual(asked.count, 2 * calls, reason)
        }
    }

    func testWhatTheCallersKeyThrowsAtADetailEndsTheCreateAsItIsWhateverItsType() async throws {
        for error in [SealedFormatError("unit"), SealedJobFileError("unit", reason: "unit")] {
            let world = try SealedWorld(self)
            let (gateway, detail) = (world.gateway, self.detail)
            gateway.nextCreate { try gateway.detail($0, detail) }
            do {
                _ = try await world.create(resultKey: Refusing { throw error })
                XCTFail("made")
            } catch let thrown {
                XCTAssertTrue((thrown as? SealedBatchError) === error, "\(thrown)")
            }
            assertKept(world)
        }
        // What is no shared secret has an error of its own. With another batch's the detail does not open.
        for (length, reason) in [(31, "invalid_shared_secret"), (32, "detail_unverified")] {
            let world = try SealedWorld(self)
            let (gateway, detail) = (world.gateway, self.detail)
            gateway.nextCreate { try gateway.detail($0, detail) }
            await refused(reason) { try await world.create(resultKey: Refusing { Data(count: length) }) }
            assertKept(world)
        }
    }

    func testACancellationEndsTheWaitForAResultKeyThatIsKeptElsewhere() async throws {
        let world = try SealedWorld(self)
        let (gateway, detail) = (world.gateway, self.detail)
        gateway.nextCreate { try gateway.detail($0, detail) }
        let cancel = Seen<@Sendable () -> Void>()
        let key = Silent { cancel.all.first?() }
        await cancelling { try await world.create(resultKey: key) } when: { cancel.add($0) }
        assertKept(world)
    }

    // MARK: - An answer that nobody signed

    func testAnyOtherAnswerEndsTheCreate() async throws {
        let helps = "sending the same body again now would not help, and the library does not seal again by itself. The "
            + "job file and the stored body are kept: once that is put right, create(jobFile:) sends the same bytes "
            + "again. The answer is not signed"
        let lostForGood = "sending the same body again would not help"
        for (status, code, outcome, text, reason) in [
            (400, "sealed_request_invalid", .stopped, lostForGood, nil),
            (400, "sealed_pool_unavailable", .stopped, lostForGood, nil), (400, "bad_request", .stopped, lostForGood, nil),
            (400, nil, .stopped, lostForGood, "bad_request"), (401, "invalid_api_key", .stopped, helps, nil),
            (403, "sealed_model_unavailable", .stopped, helps, nil), (404, "not_found", .stopped, helps, nil),
            (413, "batch_too_large", .stopped, helps, nil), (404, "batch_deleted", .stopped, lostForGood, nil),
            (402, nil, .stopped, lostForGood, "402"), (409, "batch_id_conflict", .stopped, lostForGood, nil),
            (307, nil, .stopped, lostForGood, "307"), (410, "batch_deleted", .gone, lostForGood, nil),
            (410, "sealing_key_lost", .gone, "contact support with the batch ID", nil),
            (410, "batch_expired", .gone, "The 28-day read window from endedAt has closed", nil),
            (410, nil, .gone, lostForGood, "gone"), (201, nil, .stopped, lostForGood, "201"),
            (418, "a code of its own", .stopped, "418 with a code that this library does not name", "unknown_code")
        ] as [(Int, String?, SealedCreateOutcome, String, String?)] {
            let world = try SealedWorld(self)
            world.gateway.nextCreate { _ in code.map { refusing(status, $0) } ?? StandInAnswer(status) }
            let error = await createError(try XCTUnwrap(reason ?? code), outcome, text, status: status) {
                try await world.create()
            }
            XCTAssertEqual(error?.jobFile, world.folder.file(main))
            XCTAssertTrue(error?.message.hasSuffix("The answer is not signed, so it proves nothing about the batch.") == true)
            XCTAssertEqual(world.gateway.asked, [keyPath, createPath], "\(status)")
            assertKept(world)
        }
    }

    func testA400OverItsLimitIsNotReadForACode() async throws {
        let world = try SealedWorld(self)
        world.gateway.nextCreate { _ in
            refusing(400, "sealed_request_invalid", more: [("note", .text(String(repeating: "x", count: 16_438)))])
        }
        await createError("too_large", .stopped, "over 16438 bytes", status: 400) { try await world.create() }
    }

    func testAGatewayThatDoesNotKnowTheSealBlockDoesNotTakeSealedBatches() async throws {
        let world = try SealedWorld(self)
        world.gateway.nextCreate(unknownSeal)
        await createError(
            "sealed_batches_not_taken", .notTaken, "This sending of the body created nothing.", status: 400,
            as: SealedBatchesNotTakenError.self) { try await world.create() }
        assertKept(world)
    }

    /// The system can send a request again by itself, and only its count tells.
    func testAfterTwoSendingsOfOneRequestTheSameAnswerSettlesNothing() async throws {
        for (isPool, sendings) in [(false, 1), (false, 2), (true, 1), (true, 2)] {
            let world = try SealedWorld(self)
            let terms = isPool
                ? try SealedPoolAsSent(maxPrice: "85%", finishWithin: "4h", onDeadline: "cancel", minPrivacy: nil) : nil
            _ = try world.files(known: false, pool: terms)
            let body = try world.folder.bytes(bodyFile)
            let answer = isPool ? refusing(400, "sealed_pool_unavailable", param: "pool").body
                : refusing(400, "bad_request", param: "seal").body
            let call = SealedCall(
                machine: world.machine(), apiKey: unitCaller, send: { _ in
                    .answer(SealedHTTPAnswer(status: 400, retryAfter: nil, body: Array(answer), sendings: sendings))
                }, timeout: 0, resultKey: nil)
            let (place, job) = (try world.folder.place(main), try world.stored())
            let send = { try await call.sendCreate(place, job, body, isNew: true) }
            switch (isPool, sendings) {
            case (false, 1):
                await createError(
                    "sealed_batches_not_taken", .notTaken, status: 400, as: SealedBatchesNotTakenError.self, send)
            case (true, 1):
                await createError("sealed_pool_unavailable", .stopped, "It did not take this sending", status: 400, send)
            case (false, _):
                await uncertain("sealed_batches_not_taken", "another instance may have taken it", status: 400, send)
            default:
                await uncertain("sealed_pool_unavailable", "an earlier sending may have been accepted", status: 400, send)
            }
            XCTAssertEqual(try world.stored(), job)
            XCTAssertEqual(try world.folder.bytes(bodyFile), body)
        }
    }

    func testAfterALostAnswerAGatewayThatDoesNotKnowTheSealBlockSettlesNothing() async throws {
        let world = try SealedWorld(self)
        world.gateway.nextCreate(lost, unknownSeal, unknownSeal)
        let text = "another instance may have taken it"
        await uncertain("sealed_batches_not_taken", text, status: 400) { try await world.create() }
        // A stored body may have been sent before, by a call that nobody remembers.
        await uncertain("sealed_batches_not_taken", text, status: 400) { try await world.resend() }
        assertSameBytes(world, times: 3)
    }

    func testARefusalInTheJobFileSaysThatTheBodyWasSentBefore() async throws {
        // Another process sends the stored body, and is refused, before this call has its answer.
        for isPool in [false, true] {
            let answer: SealedGateway.Answer = isPool
                ? { _ in refusing(400, "sealed_pool_unavailable", param: "pool") } : unknownSeal
            let world = try SealedWorld(self)
            let gateway = world.gateway
            gateway.nextCreate { request in
                gateway.nextCreate { try gateway.refusal($0) }
                gateway.nextRead { _ in refusing(404, "not_found") }
                await self.createError("sealing_key_expired", .refused, status: 409, as: SealedCreateRefusedError.self) {
                    try await world.resend()
                }
                return try await answer(request)
            }
            if isPool {
                await uncertain("sealed_pool_unavailable", status: 400) { try await world.create() }
            } else {
                // This answer is about its own sending alone, and says so.
                await createError(
                    "sealed_batches_not_taken", .notTaken, "that batch may exist", status: 400,
                    as: SealedBatchesNotTakenError.self) { try await world.create() }
            }
            assertKept(world, .refused)
        }
    }

    func testA400AboutSomethingElseDoesNotSayThatSealedBatchesAreNotTaken() async throws {
        for (answer, param) in [
            ({ _ in refusing(400, "bad_request", param: "model") }, "model"),
            ({ _ in refusing(400, "bad_request", param: "seal ") }, nil),
            ({ _ in refusing(400, "sealed_request_invalid", param: "seal") }, nil)
        ] as [(SealedGateway.Answer, String?)] {
            let world = try SealedWorld(self)
            world.gateway.nextCreate(answer)
            let error = await refused { try await world.create() } as? SealedCreateError
            XCTAssertEqual(error?.outcome, .stopped)
            XCTAssertEqual(error?.param, param)
        }
    }

    // MARK: - The same bytes from the job file

    func testALaterProcessSendsTheStoredBodyWithNoNewLookAtTheKey() async throws {
        let world = try SealedWorld(self)
        world.gateway.nextCreate(lost)
        await uncertain("no_answer") { try await world.create(timeout: 0) }
        // The key that it was sealed to is not the one that is answered now.
        world.gateway.renew()
        let state = try await world.resend().state
        XCTAssertEqual(state, .accepted)
        XCTAssertEqual(world.gateway.asked, [keyPath, createPath, createPath])
        assertSameBytes(world, times: 2)
        XCTAssertEqual(world.folder.names, [main])
        try await world.resend()
        XCTAssertEqual(world.gateway.asked.count, 3, "an accepted job is not sent again")
    }

    /// A create whose answer was lost after the gateway had stored the batch.
    private func unanswered() async throws -> SealedWorld {
        let world = try SealedWorld(self)
        let gateway = world.gateway
        gateway.nextCreate { request in
            _ = try gateway.open(request)
            throw URLError(.networkConnectionLost)
        }
        await uncertain("no_answer") { try await world.create(timeout: 0) }
        gateway.forget()
        return world
    }

    func testAStoredBodyGoesOnlyWithItsOwnersKey() async throws {
        let world = try await unanswered()
        let file = world.folder.file(main)
        let error = await createError("owner_mismatch", .stopped, "sealed for another API key") {
            try await world.resend(by: try world.client(apiKey: "unit-other"))
        }
        XCTAssertEqual(error?.jobFile, file)
        await refused("api_key_missing") { try await world.resend(by: try world.client(apiKey: nil)) }
        XCTAssertEqual(world.gateway.asked, [])
        assertKept(world)
    }

    func testWithTheBodyGoneTheBatchIsReadByItsIdAndNothingIsSealed() async throws {
        let world = try await unanswered()
        unlink(world.folder.file(bodyFile))
        world.gateway.nextRead { _ in refusing(404, "not_found") }
        await uncertain("body_missing", "found nothing that the epoch signed") { try await world.resend() }
        // The batch is in this answer, whose status says that it is none.
        let running = try world.gateway.running(try XCTUnwrap(world.gateway.jobs.first))
        world.gateway.nextRead { _ in replying(503, running) }
        await uncertain("body_missing", "found nothing that the epoch signed") { try await world.resend() }
        XCTAssertEqual(try world.stored().state, .sealed)
        let job = try await world.resend()
        let state = try await job.state
        XCTAssertEqual(state, .accepted)
        XCTAssertEqual(world.gateway.asked, [String](repeating: readPath(job.id), count: 3))
        XCTAssertNotNil(try world.stored().receipt)
    }

    func testARefusedJobCanStillBeSentAgainAndBeAccepted() async throws {
        let world = try await unanswered()
        let gateway = world.gateway
        gateway.nextCreate { try gateway.refusal($0) }
        gateway.nextRead { _ in refusing(404, "not_found") }
        await createError("sealing_key_expired", .refused, status: 409, as: SealedCreateRefusedError.self) {
            try await world.resend()
        }
        assertKept(world, .refused)
        let state = try await world.resend().state
        XCTAssertEqual(state, .accepted)
        XCTAssertNil(try world.stored().refusal)
        XCTAssertEqual(gateway.jobs.count, 1)
    }

    // MARK: - A batch that replaces another

    func testTheRequestsOfAnUncertainCreateAreSealedAgainOnlyOnTheCallersWord() async throws {
        let world = try await unanswered()
        let job = try await world.create("second.sealed.json", replaces: main)
        let (first, second) = (try world.stored(), try world.stored("second.sealed.json"))
        XCTAssertNotEqual(first.batchId, second.batchId)
        XCTAssertEqual(world.gateway.jobs.map(\.batchId), [first.batchId, job.id])
        XCTAssertEqual(second.replaces, SealedJobRecord.Replaces(
            batchId: first.batchId, header: first.header, enc: first.enc, epochId: first.epoch.id,
            resultSigningKey: first.epoch.resultSigningKey, jobFile: SealedText(world.folder.file(main))))
        // The earlier job stays as it is, and a read of the new one finds it.
        XCTAssertEqual(first.state, .sealed)
        XCTAssertEqual(world.folder.names, [bodyFile, main, "second.sealed.json"])
        let status = try await job.refresh()
        XCTAssertEqual(status.replaced, ReplacedBatch(
            batchId: first.batchId, jobFile: world.folder.file(main), accepted: true, jobFileFound: true,
            evidence: .receipt))
    }

    func testAJobWhoseAcceptanceIsKnownIsNotReplaced() async throws {
        let world = try SealedWorld(self)
        try await world.create()
        world.gateway.forget()
        let error = await refused("already_accepted") {
            try await world.create("second.sealed.json", replaces: self.main)
        } as? SealedJobFileError
        XCTAssertEqual(error?.path, world.folder.file(main))
        await refused("job_file_missing") { try await world.create("second.sealed.json", replaces: "none.json") }
        XCTAssertEqual(world.gateway.asked, [])
        XCTAssertEqual(world.folder.names, [main])
    }

    func testAJobThatIsAcceptedOrChangedWhileTheNewOneIsPreparedIsNotReplaced() async throws {
        for reason in ["already_accepted", "job_file_changed"] {
            let world = try await unanswered()
            let (gateway, main) = (world.gateway, self.main)
            // Another call comes between the first look at the earlier job and the send of the new one.
            gateway.nextKey { _ in
                if reason == "already_accepted" {
                    try await world.resend()
                } else {
                    _ = try world.files("other.sealed.json", known: false)
                    var other = try world.stored("other.sealed.json")
                    other.body = SealedText("orders.sealed.body")
                    try world.folder.write(main, other.encoded())
                }
                return StandInAnswer(200, gateway.epoch.answer())
            }
            let error = await refused(reason) {
                try await world.create("second.sealed.json", replaces: main)
            } as? SealedJobFileError
            XCTAssertEqual(error?.path, world.folder.file(main))
            XCTAssertFalse(world.folder.names.contains { $0.hasPrefix("second") }, "\(world.folder.names)")
            XCTAssertFalse(world.folder.names.contains { $0.hasSuffix(".tmp") }, "\(world.folder.names)")
        }
    }
}
#endif
