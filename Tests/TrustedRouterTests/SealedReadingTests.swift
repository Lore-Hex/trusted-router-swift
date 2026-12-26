#if canImport(CryptoKit)
import XCTest
@testable import TrustedRouter

// What a client reads of an encrypted batch: its state, its signed summary, its
// answers, and the batch that it replaces, against a stand-in gateway.
final class SealedReadingTests: XCTestCase {
    private let other = SignerForTests()
    private let main = "orders.sealed.json"

    /// Runs what has to end with a read error, and gives the error.
    @discardableResult
    private func readError<T>(
        _ reason: String, _ outcome: SealedReadOutcome, _ text: String = "", status: Int? = nil,
        proof: Bool = false, line: UInt = #line, _ run: () async throws -> T
    ) async -> SealedBatchReadError? {
        let error = await refused(reason, line: line, run) as? SealedBatchReadError
        XCTAssertEqual(error?.outcome, outcome, line: line)
        XCTAssertEqual(error?.proofOfAcceptance, proof, line: line)
        if let status { XCTAssertEqual(error?.statusCode, status, line: line) }
        XCTAssertTrue(
            text.isEmpty || error?.message.contains(text) == true, "\(String(describing: error))", line: line)
        return error
    }

    private func assertCheck<T>(
        _ check: Int, _ reason: String, index: Int? = nil, line: UInt = #line, _ run: () async throws -> T
    ) async {
        let error = await refused(reason, line: line, run) as? SealedCheckError
        XCTAssertEqual(error?.check, check, line: line)
        if let index { XCTAssertEqual(error?.index, index, line: line) }
    }

    // MARK: - refresh

    func testWhileAJobRunsItsReceiptIsCheckedAndTheRestIsTheGatewaysWord() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given()
        let status = try await job.refresh()
        XCTAssertEqual(status, SealedBatchStatus(
            id: batch.batchId, state: .accepted, status: "in_progress", ended: false,
            requestCounts: .object(["total": .integer(3), "completed": .integer(0), "failed": .integer(0)]),
            summary: nil, receiptVerified: true, replaced: nil, retryAfter: nil))
        let seen = try XCTUnwrap(world.gateway.seen.first)
        XCTAssertEqual(world.gateway.seen.count, 1)
        XCTAssertEqual(seen.url, "https://\(world.host)/api/beta/batches/\(batch.batchId)")
        XCTAssertEqual(seen.headers["tr-sealed-header"], base64(batch.view.header))
        XCTAssertEqual(seen.headers["tr-sealed-enc"], base64(batch.view.enc))
        XCTAssertEqual(seen.headers["authorization"], "Bearer \(unitCaller)")
    }

    func testTheServersHintForTheNextReadIsHandedOn() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given()
        let running = try world.gateway.running(batch)
        world.gateway.nextRead { _ in replying(200, running, ["Retry-After": "9"]) }
        let status = try await job.refresh()
        XCTAssertEqual(status.retryAfter, 9)
    }

    func testAFinishedJobsStatusIsTheOneOfItsSignedSummary() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given()
        var read = try world.gateway.finished(
            batch, summary: world.gateway.summary(batch) { $0["status"] = "expired" })
        read["status"] = "x"
        world.gateway.nextRead(read)
        let status = try await job.refresh()
        XCTAssertEqual(status.status, "expired")
        XCTAssertTrue(status.ended)
        XCTAssertFalse(status.receiptVerified)
        XCTAssertEqual(status.summary, SealedBatchSummary(
            status: .expired, count: 3, completed: 3, failed: 0, createdAt: unitNow, finalizedAt: unitNow + 600,
            endedAt: unitNow + 600, usage: SealedBatchUsage(
                promptTokens: 10, completionTokens: 20, costMicrodollars: 30, isByok: false)))
    }

    func testAReadSettlesACreateWhoseOutcomeWasNotKnown() async throws {
        for ended in [false, true] {
            let world = try SealedWorld(self)
            let (job, _) = try await world.given(known: false, ended: ended)
            let before = try await job.state
            XCTAssertEqual(before, .sealed)
            XCTAssertEqual(world.folder.names.count, 2)
            let status = try await job.refresh()
            XCTAssertEqual(status.state, .accepted)
            let stored = try world.stored()
            XCTAssertEqual(stored.state, .accepted)
            // A summary proves that the batch was accepted. It is no receipt.
            XCTAssertEqual(stored.receipt == nil, ended)
            XCTAssertEqual(world.folder.names, [main])
        }
    }

    func testAReceiptThatIsVerifiedLaterIsAddedAndThenStays() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given(known: false, ended: true)
        _ = try await job.refresh()
        XCTAssertNil(try world.stored().receipt)
        world.gateway.end(batch, false)
        let status = try await job.refresh()
        XCTAssertTrue(status.receiptVerified)
        XCTAssertNoThrow(try SealedReply.storedReceipt(batch.view.binding, try world.stored().receipt ?? ""))
        let info = try SealedFileInfo(named: job.jobFile)
        _ = try await job.refresh()
        XCTAssertEqual(try SealedFileInfo(named: job.jobFile), info, "the same file, not one like it")
    }

    func testAReceiptThatAnotherProgramSavesMeanwhileStays() async throws {
        let world = try SealedWorld(self)
        let (first, batch) = try await world.given(known: false, ended: true)
        var accepted = try world.stored()
        (accepted.state, accepted.body) = (.accepted, nil)
        accepted.receipt = try world.gateway.seal(batch)["receipt"]?.string
        let theirs = accepted.encoded()
        let folder = world.folder
        let job = try await world.batches(files: .meanwhile {
            try? folder.write("orders.sealed.json", theirs)
            unlink(folder.file("orders.sealed.body"))
        }).open(first.jobFile)
        let status = try await job.refresh()
        XCTAssertEqual(status.state, .accepted)
        XCTAssertEqual(try folder.bytes(main), theirs)
    }

    func testAReceiptIsAddedToAnAcceptanceWithoutOneThatAnotherProgramSavesMeanwhile() async throws {
        let world = try SealedWorld(self)
        let (first, batch) = try await world.given(known: false)
        var accepted = try world.stored()
        (accepted.state, accepted.body) = (.accepted, nil)
        let theirs = accepted.encoded()
        let folder = world.folder
        let job = try await world.batches(files: .meanwhile {
            try? folder.write("orders.sealed.json", theirs)
        }).open(first.jobFile)
        let status = try await job.refresh()
        XCTAssertEqual(status.state, .accepted)
        XCTAssertNoThrow(try SealedReply.storedReceipt(batch.view.binding, try world.stored().receipt ?? ""))
    }

    func testAReceiptThatDoesNotVerifyLeavesTheJobAsItWas() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given(known: false)
        let gateway = world.gateway
        var elsewhere = try gateway.batch(batch, [("seal", gateway.seal(batch))])
        elsewhere["sealed"] = false
        for read in [try gateway.batch(batch, [("seal", gateway.seal(batch, by: other))]), elsewhere] {
            gateway.nextRead(read)
            let status = try await job.refresh()
            XCTAssertEqual(status.state, .sealed)
            XCTAssertFalse(status.receiptVerified)
            XCTAssertEqual(status.status, "in_progress")
        }
        XCTAssertEqual(try world.stored().state, .sealed)
        XCTAssertEqual(world.folder.names.count, 2)
    }

    func testASummaryThatFailsItsCheckIsRefusedAndAnAnswerBesideItIsStillEvidence() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given(known: false)
        let gateway = world.gateway
        let summary = try gateway.summary(batch, by: other)
        gateway.nextRead(gateway.batch(batch, [("final", summary), ("results", [])]))
        await assertCheck(1, "summary_signature") { try await job.refresh() }
        XCTAssertEqual(try world.stored().state, .sealed)
        // One answer of another key proves nothing either.
        gateway.nextRead(gateway.batch(batch, [("final", summary), ("results", [try gateway.answer(batch, 2, by: other)])]))
        await assertCheck(1, "summary_signature") { try await job.refresh() }
        XCTAssertEqual(try world.stored().state, .sealed)
        gateway.nextRead(gateway.batch(batch, [("final", summary), ("results", [try gateway.answer(batch, 2)])]))
        await assertCheck(1, "summary_signature") { try await job.refresh() }
        XCTAssertEqual(try world.stored().state, .accepted)
    }

    func testAnswersThatCannotBeReadAreRefused() async throws {
        let world = try SealedWorld(self)
        let (job, _) = try await world.given()
        for (body, reason) in [
            (Array("no".utf8), "not_json"), (Array("\u{feff}{}".utf8), "byte_order_mark"), ([0x22, 0xFF, 0x22], "not_utf8")
        ] as [([UInt8], String)] {
            world.gateway.nextRead { _ in StandInAnswer(200, body) }
            let error = await refused(reason) { try await job.refresh() }
            XCTAssertTrue(error is SealedFormatError)
        }
    }

    // MARK: - The gateway says no

    func testAReadThatIsAnsweredWithSomethingElseEndsWithItsName() async throws {
        for (status, code, outcome, text, reason) in [
            (410, "batch_deleted", .deleted, "was deleted", "batch_deleted"),
            (410, "batch_expired", .expired, "28-day read window", "batch_expired"),
            (410, "sealing_key_lost", .keyLost, "contact support with the batch ID", "sealing_key_lost"),
            (410, "not_found", .stopped, "the read was answered 410 not_found", "not_found"),
            (403, "batch_deleted", .stopped, "the read was answered 403 batch_deleted", "batch_deleted"),
            (401, "invalid_api_key", .stopped, "401 invalid_api_key", "invalid_api_key"),
            (500, nil, .stopped, "answered 500", "500"),
            (400, "a code of its own", .stopped, "400 with a code that this library does not name", "unknown_code"),
            (307, nil, .stopped, "answered 307", "307")
        ] as [(Int, String?, SealedReadOutcome, String, String)] {
            let world = try SealedWorld(self)
            let (job, _) = try await world.given()
            let answer: SealedGateway.Answer = { _ in
                code.map { refusing(status, $0) } ?? StandInAnswer(status, [], ["location": "https://elsewhere.test/"])
            }
            world.gateway.nextRead(answer, answer)
            let first = await readError(reason, outcome, text, status: status) { try await job.refresh() }
            XCTAssertFalse(first?.message.contains("a code of its own") == true)
            await readError(reason, outcome, text, status: status) { try await self.all(job.results()) }
            XCTAssertEqual(world.gateway.seen.count, 2, "\(status)")
            XCTAssertEqual(try world.stored().state, .accepted)
        }
    }

    func testThePoolsReadingWindowIsShorter() async throws {
        let world = try SealedWorld(self)
        let pool = try SealedPoolAsSent(maxPrice: "85%", finishWithin: "4h", onDeadline: "cancel", minPrivacy: nil)
        let (job, _) = try await world.given(pool: pool)
        world.gateway.nextRead { _ in refusing(410, "batch_expired") }
        await readError("batch_expired", .expired, "25-day read window") { try await job.refresh() }
    }

    func testA404ProvesNothingUnlessTheJobFileHoldsTheEpochsReceipt() async throws {
        let absent: SealedGateway.Answer = { _ in refusing(404, "not_found") }
        let sealed = try SealedWorld(self)
        let (first, _) = try await sealed.given(known: false)
        sealed.gateway.nextRead(absent)
        await readError("not_found", .notFound, "A 404 is not signed and proves nothing") { try await first.refresh() }
        XCTAssertEqual(try sealed.stored().state, .sealed)
        let accepted = try SealedWorld(self)
        let (second, _) = try await accepted.given()
        accepted.gateway.nextRead(absent)
        await readError("not_found", .notFound, "holds proof, signed by the epoch", proof: true) {
            try await second.refresh()
        }
        let without = try SealedWorld(self)
        let (third, _) = try await without.given(known: false, ended: true)
        _ = try await third.refresh()
        without.gateway.nextRead(absent)
        await readError("not_found", .notFound, "accepted batch without a saved receipt") { try await third.refresh() }
    }

    func testAReadIsMadeAgainAfterAnAnswerThatAnotherMomentCanChange() async throws {
        let lost: SealedGateway.Answer = { _ in throw URLError(.networkConnectionLost) }
        for (name, answer) in [
            ("no answer", lost), ("429", { _ in refusing(429, "unit") }), ("502", { _ in refusing(502, "unit") }),
            ("503", { _ in refusing(503, "unit") }), ("504", { _ in refusing(504, "unit") })
        ] as [(String, SealedGateway.Answer)] {
            let world = try SealedWorld(self)
            let (job, _) = try await world.given()
            world.gateway.nextRead(answer, answer)
            let status = try await job.refresh()
            XCTAssertEqual(status.state, .accepted)
            XCTAssertEqual(world.gateway.seen.count, 3, name)
            XCTAssertEqual(world.time.pauses, [1, 2], name)
        }
    }

    func testAReadGoesOnForAMinuteUnlessATimeIsGiven() async throws {
        let world = try SealedWorld(self)
        let (job, _) = try await world.given()
        for _ in 0..<20 { world.gateway.nextRead { _ in refusing(503, "unit", headers: ["retry-after": "5"]) } }
        await readError("unavailable", .unavailable, "503 with a code", status: 503) { try await job.refresh() }
        XCTAssertEqual(world.time.pauses, [5, 5, 5, 8, 16])
        world.gateway.forget()
        await readError("unavailable", .unavailable) { try await job.refresh(timeout: 0) }
        XCTAssertEqual(world.gateway.seen.count, 1)
        for timeout in [-1, .nan, -.infinity] as [TimeInterval] {
            await refused("invalid_argument") { try await job.refresh(timeout: timeout) }
            await refused("invalid_argument") { try await job.wait(timeout: timeout) }
            await refused("invalid_argument") { try await self.all(job.results(timeout: timeout)) }
        }
        XCTAssertEqual(world.gateway.seen.count, 1)
    }

    func testNoFurtherReadIsMadeAfterAPauseThatEndedLate() async throws {
        let world = try SealedWorld(self)
        let (job, _) = try await world.given()
        world.time.late = 60
        world.gateway.nextRead { _ in refusing(503, "unit") }
        await readError("unavailable", .unavailable) { try await job.refresh() }
        XCTAssertEqual(world.gateway.seen.count, 1)
        XCTAssertEqual(world.time.pauses, [1])
    }

    // MARK: - Cancellation

    func testACallThatIsCancelledWhileItsReadIsUnderWayEndsAndAsksNoMore() async throws {
        let world = try SealedWorld(self)
        let (job, _) = try await world.given()
        await cancelling { try await job.refresh() } when: { cancel in
            world.gateway.nextRead { _ in
                cancel()
                // It never answers. Only the cancellation ends the read.
                try await Task.sleep(nanoseconds: 60_000_000_000)
                return refusing(503, "unit")
            }
        }
        XCTAssertEqual(world.gateway.seen.count, 1)
        // A call that is cancelled before it begins asks for nothing.
        await cancelling {
            while !Task.isCancelled { await Task.yield() }
            return try await job.refresh()
        } when: { cancel in Task { cancel() } }
        XCTAssertEqual(world.gateway.seen.count, 1)
    }

    func testACancellationDuringAPauseEndsItAndNothingMoreIsAsked() async throws {
        for call in [{ try await $0.refresh() }, { try await $0.wait(timeout: 60) }]
            as [@Sendable (SealedBatchJob) async throws -> SealedBatchStatus] {
            let world = try SealedWorld(self)
            let (job, _) = try await world.given()
            world.gateway.nextRead { _ in refusing(503, "unit") }
            await cancelling { try await call(job) } when: { cancel in
                world.onPause = { _ in
                    cancel()
                    // As the library's own pause: it ends as soon as its task is cancelled.
                    try await SealedMachine.production.sleep(60)
                }
            }
            XCTAssertEqual(world.gateway.seen.count, 1)
            XCTAssertEqual(world.time.pauses.count, 1)
        }
    }

    // MARK: - wait

    func testWaitReadsUntilTheJobHasEndedAtLongerAndLongerPauses() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given(ended: true)
        for _ in 0..<12 { world.gateway.nextRead(try world.gateway.running(batch)) }
        let status = try await job.wait(timeout: 3600)
        XCTAssertTrue(status.ended)
        XCTAssertEqual(status.status, "completed")
        XCTAssertEqual(world.gateway.seen.count, 13)
        XCTAssertEqual(Array(world.time.pauses.prefix(4)), [2, 3, 4.5, 6.75])
        XCTAssertEqual(world.time.pauses.max(), 60)
    }

    func testWaitGivesUpWhenNoFurtherReadFitsInItsTime() async throws {
        let world = try SealedWorld(self)
        let (job, _) = try await world.given()
        await readError("timeout", .timeout, "its status was in_progress, as the gateway said it; not signed") {
            try await job.wait(timeout: 6)
        }
        XCTAssertEqual(world.gateway.seen.count, 3)
        XCTAssertEqual(world.time.pauses, [2, 3])
    }

    func testWaitPausesForAsLongAsTheGatewaySaysAndNoLongerThanItsOwnTime() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given(ended: true)
        let body = try world.gateway.running(batch)
        let running: SealedGateway.Answer = { _ in replying(200, body, ["retry-after": "7"]) }
        world.gateway.nextRead(running)
        let status = try await job.wait(timeout: 60)
        XCTAssertTrue(status.ended)
        XCTAssertEqual(world.time.pauses, [7])
        XCTAssertEqual(world.gateway.seen.count, 2)
        world.gateway.nextRead(running)
        await readError("timeout", .timeout) { try await job.wait(timeout: 6) }
        XCTAssertEqual(world.time.pauses, [7], "no pause")
        XCTAssertEqual(world.gateway.seen.count, 3, "and no further read")
    }

    func testReadingTheJobFileAgainBeforeAReadTakesOfTheTimeToo() async throws {
        let world = try SealedWorld(self)
        let (first, _) = try await world.given()
        var calls = SealedFileCalls()
        let (open, time, file) = (calls.open, world.time, first.jobFile)
        calls.open = { path, flags in
            if path == file, time.pauses.count == 1 { time.pass(60) }
            return open(path, flags)
        }
        let job = try await world.batches(files: calls).open(file)
        await readError("timeout", .timeout) { try await job.wait(timeout: 6) }
        XCTAssertEqual(world.gateway.seen.count, 1)
        XCTAssertEqual(world.time.pauses, [2])
    }

    func testAStatusThatTheLibraryDoesNotNameReachesNoError() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given()
        var odd = try world.gateway.running(batch)
        odd["status"] = "unit words"
        for _ in 0..<3 { world.gateway.nextRead(odd) }
        await readError("timeout", .timeout, "its status was unknown,") { try await job.wait(timeout: 0) }
        await readError("not_finished", .notFinished, "its status is unknown,") { try await self.all(job.results()) }
        let status = try await job.refresh()
        XCTAssertEqual(status.status, "unit words")
    }

    // MARK: - The results

    func testResultsComeInTheOrderOfTheRequestsEachVerifiedAndOpened() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given()
        let gateway = world.gateway
        gateway.nextRead(try gateway.finished(batch, answers: [2, 0, 1].map { try gateway.answer(batch, $0) }))
        let results = try await all(job.results())
        XCTAssertEqual(results.map(\.index), [0, 1, 2])
        XCTAssertEqual(results.map(\.customId), ["first", "second", "third"])
        XCTAssertEqual(results.map(\.run), ["", "", ""])
        XCTAssertEqual(results.map(\.error), [nil, nil, nil])
        XCTAssertEqual(results[2].response, .object([
            "status_code": .integer(200),
            "body": .object(["echo": .object(["messages": .array([]), "temperature": .number(0.5)])])
        ]))
        XCTAssertEqual(String(decoding: results[1].plaintext, as: UTF8.self), try gateway.plaintext(batch, 1))
    }

    func testAnAnswerThatIsNoResultObjectIsGivenAsItOpened() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given()
        let gateway = world.gateway
        let texts = ["[]", #"{"custom_id":7,"response":null}"#, #"{"error":{"code":"unit"}}"#]
        gateway.nextRead(try gateway.finished(batch, answers: texts.enumerated().map { index, text in
            try gateway.answer(batch, index, plaintext: text)
        }))
        let results = try await all(job.results())
        XCTAssertEqual(results.map(\.customId), [nil, nil, nil])
        XCTAssertEqual(results.map(\.response), [nil, nil, nil])
        XCTAssertEqual(results.map(\.error), [nil, nil, .object(["code": .string("unit")])])
        XCTAssertEqual(results.map { String(decoding: $0.plaintext, as: UTF8.self) }, texts)
    }

    /// Small objects take far more memory than their text. So there is a limit, and an answer beyond it is given as
    /// it opened.
    func testAnAnswerOfVeryManyObjectsIsGivenAsItOpened() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given()
        let gateway = world.gateway
        // 21 for each object, and 35 for what is around them: an object with 3 names, two lists, a string and a number.
        let (objects, numbers) = (16_000_000 - 35).quotientAndRemainder(dividingBy: 21)
        let text = { (numbers: Int) in
            "{\"custom_id\":\"many\",\"error\":[0],\"response\":[" + String(repeating: "0,", count: numbers)
                + String(repeating: "{},", count: objects - 1) + "{}]}"
        }
        let texts = [text(numbers), text(numbers + 1), try gateway.plaintext(batch, 2)]
        gateway.nextRead(try gateway.finished(batch, answers: texts.enumerated().map { index, text in
            try gateway.answer(batch, index, plaintext: text)
        }))
        let results = try await all(job.results())
        XCTAssertEqual(results.map(\.customId), ["many", nil, "third"])
        XCTAssertEqual(results.map(\.error), [.array([.integer(0)]), nil, nil])
        guard case .array(let entries)? = results[0].response else { return XCTFail("no list") }
        XCTAssertEqual(entries.count, objects + numbers)
        XCTAssertNil(results[1].response)
        XCTAssertNotNil(results[2].response)
        for (result, text) in zip(results, texts) {
            XCTAssertTrue(result.plaintext == Data(text.utf8), "\(result.index)")
        }
    }

    func testTheAnswersOfAPoolOrderComeFromTheRunsThatItsSummaryKeeps() async throws {
        let world = try SealedWorld(self)
        let pool = try SealedPoolAsSent(maxPrice: "85%", finishWithin: "4h", onDeadline: "cancel", minPrivacy: nil)
        let (job, batch) = try await world.given(ended: true, pool: pool)
        let results = try await all(job.results())
        XCTAssertEqual(results.map(\.run), ["9-1", "9-1", "9-1"])
        let gateway = world.gateway
        gateway.nextRead(try gateway.finished(batch, answers: (0..<3).map { try gateway.answer(batch, $0, run: "9-2") }))
        await assertCheck(3, "answer_run") { try await self.all(job.results()) }
    }

    func testNothingIsGivenOfASetThatFailsACheck() async throws {
        for (check, reason, index) in [(1, "summary_signature", nil), (2, "answer_set", nil), (3, "answer_signature", 2)]
            as [(Int, String, Int?)] {
            let world = try SealedWorld(self)
            let (job, batch) = try await world.given(known: false)
            let gateway = world.gateway
            switch check {
            case 1: gateway.nextRead(try gateway.finished(batch, summary: gateway.summary(batch, by: other)))
            case 2: gateway.nextRead(try gateway.finished(batch, answers: [0, 1].map { try gateway.answer(batch, $0) }))
            default: gateway.nextRead(try gateway.finished(batch, answers: (0..<3).map {
                try gateway.answer(batch, $0, by: $0 == 2 ? other : nil)
            }))
            }
            let given = SealedCounter()
            await assertCheck(check, reason, index: index) {
                for try await _ in job.results() { given.next() }
            }
            XCTAssertEqual(given.count, 0)
            // What did verify in the read is still evidence that the batch exists.
            XCTAssertEqual(try world.stored().state, .accepted)
        }
    }

    /// Swift 6.0 ends the process at the first answer when this is a structure. Newer compilers do not show it.
    func testAFinishedJobIsHandedOnAsAnObject() {
        let type: Any.Type = SealedFinishedJob.self
        XCTAssertTrue(type is AnyClass)
    }

    func testAnAnswerThatDoesNotOpenEndsTheSequenceAtThatAnswer() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given()
        let gateway = world.gateway
        let elsewhere = SealedHolder().publicHalf
        gateway.nextRead(try gateway.finished(batch, answers: (0..<3).map {
            try gateway.answer(batch, $0, to: $0 == 1 ? elsewhere : nil)
        }))
        var iterator = job.results().makeAsyncIterator()
        let first = try await iterator.next()
        XCTAssertEqual(first?.index, 0)
        do {
            _ = try await iterator.next()
            XCTFail("opened")
        } catch let error as SealedCheckError {
            XCTAssertEqual([error.check, error.index], [4, 1])
            XCTAssertEqual(error.reason, "answer_open")
        }
        let after = try await iterator.next()
        XCTAssertNil(after)
        XCTAssertEqual(gateway.seen.count, 1)
    }

    /// A result key that is kept elsewhere, and is asked through `asked`.
    struct KeptElsewhere: ExternalResultKey {
        let privateHalf: [UInt8]
        let suite: String
        let publicKey: Data
        let name = "unit hsm slot 1"
        let asked: @Sendable (_ shared: Data) async throws -> Data

        init(suite: String = SealedVectors.x25519, asked: @escaping @Sendable (Data) async throws -> Data = { $0 }) throws {
            privateHalf = try SealedHPKE.privateHalf(seed: try SealedCrypto.random(32))
            publicKey = Data(try SealedCrypto.x25519Public(privateHalf))
            self.suite = suite
            self.asked = asked
        }

        func decapsulate(_ enc: Data) async throws -> Data {
            try await asked(Data(try SealedHPKE.decapsulate(Array(enc), privateHalf: privateHalf)))
        }
    }

    func testACancellationBetweenTwoResultsEndsTheSequence() async throws {
        let asked = SealedCounter()
        let elsewhere = try KeptElsewhere { asked.next(); return $0 }
        // Whether the second answer would open does not matter.
        for (key, opens) in [(nil, true), (nil, false), (elsewhere, true), (elsewhere, false)] as [(KeptElsewhere?, Bool)] {
            let world = try SealedWorld(self)
            let (job, batch) = try await world.given(resultKey: key)
            let gateway = world.gateway
            gateway.nextRead(try gateway.finished(batch, answers: (0..<3).map {
                try gateway.answer(batch, $0, to: $0 == 1 && !opens ? SealedHolder().publicHalf : nil)
            }))
            let over = Seen<Bool>()
            let task = Task {
                var iterator = job.results().makeAsyncIterator()
                let first = try await iterator.next()
                XCTAssertEqual(first?.index, 0)
                withUnsafeCurrentTask { $0?.cancel() }
                do {
                    _ = try await iterator.next()
                } catch {
                    over.add(error is CancellationError)
                }
                let after = try await iterator.next()
                over.add(after == nil)
            }
            try await task.value
            XCTAssertEqual(over.all, [true, true])
        }
        // The key that is kept elsewhere was not asked for the second answer.
        XCTAssertEqual(asked.count, 2)
    }

    func testACancelledIterationOpensNothingMoreAndEndsAsOne() async throws {
        let world = try SealedWorld(self)
        let (_, batch) = try await world.given()
        let view = try world.stored().view()
        let read = try SealedAnswers.read(Array(try world.gateway.finished(batch).utf8), "read answer")
        let answers = try SealedAnswers.finished(read).answers
        for (name, isBefore, count, opened) in [
            ("before", true, 0, { [] }),
            ("while an answer opened", false, 1, { [] }),
            ("while an answer did not open", false, 1, { throw SealedFormatError("open") })
        ] as [(String, Bool, Int, @Sendable () throws -> [UInt8])] {
            let asked = SealedCounter()
            let job = SealedFinishedJob(view: view, answers: answers) { _ in
                { _, _ in
                    asked.next()
                    withUnsafeCurrentTask { $0?.cancel() }
                    return try opened()
                }
            }
            let task = Task {
                if isBefore { withUnsafeCurrentTask { $0?.cancel() } }
                _ = try await job.result(at: 0)
            }
            await assertCancelled { try await task.value }
            XCTAssertEqual(asked.count, count, name)
        }
    }

    func testTheWorkOfACancelledCallIsToldToStop() async throws {
        let (begun, told) = (Gate(), Seen<Bool>())
        let task = Task {
            try await unlessCancelled {
                begun.open()
                do { try await Task.sleep(nanoseconds: 5_000_000_000) } catch { told.add(true) }
            }
        }
        await begun.wait()
        task.cancel()
        await assertCancelled { try await task.value }
        // The work ends in its own time, a moment after the call.
        for _ in 0..<600 where told.all.isEmpty { try await Task.sleep(nanoseconds: 10_000_000) }
        XCTAssertEqual(told.all, [true])
    }

    func testACancellationEndsTheWaitForAResultKeyThatIsKeptElsewhere() async throws {
        let world = try SealedWorld(self)
        let asked = SealedCounter()
        let begun = Seen<Task<Int, Error>>()
        let hasBegun = Gate()
        let key = try KeptElsewhere { shared in
            asked.next()
            await hasBegun.wait()
            begun.all.first?.cancel()
            // It does not listen to the cancellation. Its late answer is dropped.
            await Task.detached { usleep(300_000) }.value
            return shared
        }
        let (job, _) = try await world.given(ended: true, resultKey: key)
        let task = Task { try await self.all(job.results()).count }
        begun.add(task)
        hasBegun.open()
        let start = Date()
        await assertCancelled { try await task.value }
        XCTAssertLessThan(Date().timeIntervalSince(start), 0.29)
        XCTAssertEqual(asked.count, 1)
    }

    func testAJobThatHasNotEndedHasNoResultsYet() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given()
        await readError("not_finished", .notFinished, "its status is in_progress") { try await self.all(job.results()) }
        // Answers without the summary are not looked at.
        var early = try world.gateway.running(batch)
        early["results"] = .list(try world.gateway.answers(batch))
        world.gateway.nextRead(early)
        await readError("not_finished", .notFinished, "its status is in_progress") { try await self.all(job.results()) }
    }

    func testASavedAnswerIsVerifiedWithoutTheNetwork() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given()
        let saved = Data(try world.gateway.finished(batch).utf8)
        let summary = try await job.verify(saved)
        XCTAssertEqual(summary.status, .completed)
        XCTAssertEqual(summary.count, 3)
        let running = Data(try world.gateway.running(batch).utf8)
        await refused("read_answer") { try await job.verify(running) }
        await refused("not_json") { try await job.verify(Data("no".utf8)) }
        // By its size alone: the system gives zeros their memory only once they are read.
        await refused("too_large") { try await job.verify(Data(count: SealedJSON.maxText + 1)) }
        let answers = try world.gateway.answers(batch)
        let without = Data(try world.gateway.finished(batch, answers: Array(answers.dropLast())).utf8)
        await assertCheck(2, "answer_set") { try await job.verify(without) }
        XCTAssertEqual(world.gateway.asked, [])
    }

    // MARK: - A result key that is kept elsewhere

    func testAResultKeyKeptElsewhereNeverReachesTheJobFileAndOpensTheAnswers() async throws {
        let world = try SealedWorld(self)
        let key = try KeptElsewhere()
        let (job, _) = try await world.given(ended: true, resultKey: key)
        let stored = try world.folder.read(main)
        XCTAssertTrue(stored.contains(
            #""result_key":{"suite":"\#(key.suite)","public_key":"\#(base64(Array(key.publicKey)))","external":"unit hsm slot 1"}"#))
        XCTAssertFalse(stored.contains(base64(key.privateHalf)))
        let count = try await all(job.results()).count
        XCTAssertEqual(count, 3)
        let without = try await world.batches().open(job.jobFile)
        let error = await refused("result_key_missing") { try await self.all(without.results()) }
        XCTAssertTrue(error?.message.contains("kept elsewhere (unit hsm slot 1); pass it as resultKey") == true)
    }

    func testAKeyKeptElsewhereIsAskedOnceForEachAnswerAndOnlyAfterEveryCheck() async throws {
        let world = try SealedWorld(self)
        let asked = SealedCounter()
        let (job, batch) = try await world.given(resultKey: try KeptElsewhere { asked.next(); return $0 })
        let gateway = world.gateway
        let wrong = try gateway.finished(
            batch, answers: (0..<3).map { try gateway.answer(batch, $0, by: $0 == 2 ? other : nil) })
        gateway.nextRead(wrong)
        await assertCheck(3, "answer_signature", index: 2) { try await self.all(job.results()) }
        await assertCheck(3, "answer_signature", index: 2) { try await job.verify(Data(wrong.utf8)) }
        let whole = try gateway.finished(batch)
        _ = try await job.verify(Data(whole.utf8))
        XCTAssertEqual(asked.count, 0)
        gateway.nextRead(whole)
        var given = 0
        for try await _ in job.results() {
            given += 1
            XCTAssertEqual(asked.count, given)
        }
        XCTAssertEqual(given, 3)
    }

    func testWhatTheCallersKeyThrowsEndsTheSequenceAsItIsWhateverItsType() async throws {
        for error in [
            SealedFormatError("unit"), SealedCheckError(check: 2, "unit"), SealedJobFileError("unit", reason: "unit"),
            URLError(.userAuthenticationRequired)
        ] as [any Error] {
            let world = try SealedWorld(self)
            let (job, _) = try await world.given(ended: true, resultKey: try KeptElsewhere { _ in throw error })
            do {
                _ = try await all(job.results())
                XCTFail("opened")
            } catch let thrown {
                XCTAssertTrue((thrown as? SealedBatchError) === (error as? SealedBatchError), "\(thrown)")
                XCTAssertEqual(thrown is URLError, error is URLError, "\(thrown)")
            }
        }
        // What is no shared secret has an error of its own, and one that is another batch's is check 4's.
        for (length, reason) in [(0, "invalid_shared_secret"), (31, "invalid_shared_secret"), (32, "answer_open")] {
            let world = try SealedWorld(self)
            let (job, _) = try await world.given(ended: true, resultKey: try KeptElsewhere { _ in Data(count: length) })
            let thrown = await refused(reason) { try await self.all(job.results()) }
            XCTAssertEqual((thrown as? SealedCheckError)?.check, length == 32 ? 4 : nil)
        }
    }

    func testAJobWhoseXWingKeyIsKeptElsewhereIsFollowedAndVerifiedAndItsAnswersDoNotOpen() async throws {
        let world = try SealedWorld(self)
        let answers = SealedVectors.file("answers.json")["cases"].entries
        let read = try XCTUnwrap(answers.first { $0["name"].text == "managed-xwing" })["read_response_json"].utf8
        try world.folder.write("xwing_external.json", SealedJobTests.text("xwing_external"))
        try world.folder.write("xwing_accepted.json", SealedJobTests.text("xwing_accepted"))
        for _ in 0..<3 { world.gateway.nextRead { _ in StandInAnswer(200, read) } }
        let job = try await world.batches().open(world.folder.file("xwing_external.json"))
        XCTAssertEqual(job.resultSuite, SealedVectors.xwing)
        let status = try await job.refresh()
        let summary = try await job.verify(Data(read))
        XCTAssertEqual(status.status, "completed")
        XCTAssertTrue(status.ended)
        XCTAssertEqual(status.summary, summary)
        await refused("result_key_missing") { try await self.all(job.results()) }
        let key = try KeptElsewhere(suite: SealedVectors.xwing) { _ in XCTFail("asked"); return Data() }
        let held = try await world.batches().open(job.jobFile, resultKey: key)
        await refused("xwing_unavailable") { try await self.all(held.results()) }
        XCTAssertEqual(world.gateway.seen.count, 3)
        // With the seed in the file, its key pair cannot be checked, so the same job does not open at all.
        await refused("xwing_unavailable") { try await world.batches().open(world.folder.file("xwing_accepted.json")) }
    }

    // MARK: - A batch that replaces another

    private func replacing(
        _ world: SealedWorld, named: String? = nil, renewed: Bool = false
    ) async throws -> (job: SealedBatchJob, first: GatewayJob, batch: GatewayJob) {
        let first = try world.files(known: false)
        let old = try world.stored()
        if renewed { world.gateway.renew() }
        let batch = try world.files("second.sealed.json", replaces: SealedJobRecord.Replaces(
            batchId: old.batchId, header: old.header, enc: old.enc, epochId: old.epoch.id,
            resultSigningKey: old.epoch.resultSigningKey, jobFile: SealedText(named ?? world.folder.file(main))))
        return (try await world.batches().open(world.folder.file("second.sealed.json")), first, batch)
    }

    func testEachReadOfAReplacementLooksForTheBatchThatItReplacesToo() async throws {
        let world = try SealedWorld(self)
        let (job, first, batch) = try await replacing(world)
        let gateway = world.gateway
        let file = world.folder.file(main)
        let running = try gateway.running(batch)
        let report = { (accepted: Bool, isFound: Bool) in
            ReplacedBatch(batchId: first.batchId, jobFile: file, accepted: accepted, jobFileFound: isFound,
                          evidence: accepted ? .receipt : nil)
        }
        let absent: SealedGateway.Answer = { _ in refusing(404, "not_found") }
        gateway.nextRead(running)
        gateway.nextRead(absent)
        let unknown = try await job.refresh()
        XCTAssertEqual(unknown.replaced, report(false, true))
        let found = try await job.refresh()
        XCTAssertEqual(found.replaced, report(true, true))
        // Once verified it stays known, and only the file is looked for again.
        unlink(file)
        gateway.nextRead(running)
        gateway.nextRead(absent)
        let later = try await job.refresh()
        XCTAssertEqual(later.replaced, report(true, false))
        XCTAssertEqual(gateway.seen.count, 6)
        XCTAssertEqual(gateway.asked[1], "GET /api/beta/batches/\(first.batchId)")
    }

    func testTheReplacedBatchIsCheckedWithItsOwnEpochsKey() async throws {
        let world = try SealedWorld(self)
        let (job, first, batch) = try await replacing(world, renewed: true)
        let gateway = world.gateway
        XCTAssertNotEqual(first.view.binding.epoch, batch.view.binding.epoch)
        for (signer, accepted) in [(other, false), (batch.signer, false), (first.signer, true)] {
            gateway.nextRead(try gateway.running(batch))
            gateway.nextRead(try gateway.batch(first, [("seal", gateway.seal(first, by: signer))]))
            let status = try await job.refresh()
            XCTAssertEqual(status.replaced?.accepted, accepted)
        }
        // Its files stay as they are.
        XCTAssertEqual(try world.stored().state, .sealed)
        XCTAssertTrue(world.folder.names.contains("orders.sealed.body"))
    }

    func testAnErrorOfTheJobsOwnReadTellsWhatWasFoundOfTheBatchThatItReplaces() async throws {
        let world = try SealedWorld(self)
        let (job, first, _) = try await replacing(world)
        let file = world.folder.file(main)
        let absent: SealedGateway.Answer = { _ in refusing(404, "not_found") }
        world.gateway.nextRead(absent, absent)
        let unknown = await readError(
            "not_found", .notFound, "Nothing that its epoch signed was found for the batch this job replaces",
            proof: true) { try await job.refresh() }
        XCTAssertEqual(unknown?.replaced?.accepted, false)
        world.gateway.nextRead(absent)
        let found = await readError(
            "not_found", .notFound, "was accepted after all, by something its epoch signed; its job file is \(file). "
                + "This job's own state is still accepted.", proof: true) { try await job.refresh() }
        XCTAssertEqual(found?.replaced?.accepted, true)
        XCTAssertEqual(found?.replaced?.batchId, first.batchId)
        unlink(file)
        world.gateway.nextRead(absent)
        await readError(
            "not_found", .notFound, "its job file (\(file)) cannot be found: put the original job file back to open that "
                + "batch's answers, and supply its result key if that was kept elsewhere", proof: true
        ) { try await job.refresh() }
        await readError("timeout", .timeout, "was accepted after all") { try await job.wait(timeout: 0) }
    }

    func testTheReplacedBatchsJobFileIsLookedForBesideTheJobFileAndMustBeThatBatchs() async throws {
        let world = try SealedWorld(self)
        // A name beside the job file.
        let (job, _, _) = try await replacing(world, named: main)
        let isFound = { (job: SealedBatchJob) in try await job.refresh().replaced?.jobFileFound }
        let beside = try await isFound(job)
        XCTAssertEqual(beside, true)
        let held = try world.stored("second.sealed.json")
        // A slash in front names the root, though it is one letter with the mark behind it.
        let marked = "\u{301}/\(main)"
        try FileManager.default.createDirectory(atPath: world.folder.file("\u{301}"), withIntermediateDirectories: true)
        try world.folder.write(marked, try world.folder.bytes(main))
        for (name, isThere) in [(marked, true), ("/" + marked, false)] {
            var another = held
            another.replaces?.jobFile = SealedText(name)
            try world.folder.write("second.sealed.json", another.encoded())
            let opened = try await world.batches().open(job.jobFile)
            let found = try await isFound(opened)
            XCTAssertEqual(found, isThere, name)
        }
        // What has the name must be that very batch's file, and name its epoch.
        for edit in [
            { $0.epochId = String(repeating: "0", count: 32) }, { $0.resultSigningKey = [UInt8](repeating: 9, count: 32) },
            { $0.jobFile = SealedText("second.sealed.json") }, { $0.jobFile = SealedText("a\0b") }
        ] as [(inout SealedJobRecord.Replaces) -> Void] {
            var another = held
            var replaces = try XCTUnwrap(held.replaces)
            edit(&replaces)
            another.replaces = replaces
            try world.folder.write("second.sealed.json", another.encoded())
            let opened = try await world.batches().open(job.jobFile)
            let found = try await isFound(opened)
            XCTAssertEqual(found, false)
        }
        // A name goes through a link and `..` as the system goes.
        try FileManager.default.createDirectory(atPath: world.folder.file("elsewhere/child"), withIntermediateDirectories: true)
        symlink("elsewhere/child", world.folder.file("current"))
        rename(world.folder.file(main), world.folder.file("elsewhere/\(main)"))
        var through = held
        through.replaces?.jobFile = SealedText("current/../\(main)")
        try world.folder.write("second.sealed.json", through.encoded())
        let opened = try await world.batches().open(job.jobFile)
        let found = try await isFound(opened)
        XCTAssertEqual(found, true)
    }

    // MARK: - A job keeps to its own batch

    func testAJobNeverFollowsAFileThatNowHoldsAnotherBatch() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given()
        _ = try world.files("second.sealed.json")
        try world.folder.write(main, try world.folder.bytes("second.sealed.json"))
        let saved = Data(try world.gateway.finished(batch).utf8)
        await refused("job_file_changed") { try await job.state }
        await refused("job_file_changed") { try await job.refresh() }
        await refused("job_file_changed") { try await job.wait(timeout: 0) }
        await refused("job_file_changed") { try await self.all(job.results()) }
        await refused("job_file_changed") { try await job.verify(saved) }
        XCTAssertEqual(world.gateway.asked, [])
    }

    func testOpeningAJobFileNeedsNoNetworkAndNoAPIKey() async throws {
        let world = try SealedWorld(self)
        let (first, batch) = try await world.given()
        let job = try await world.batches(try world.client(apiKey: nil)).open(first.jobFile)
        let state = try await job.state
        XCTAssertEqual([job.id, job.jobFile, job.suite, job.resultSuite, state.rawValue],
                       [batch.batchId, first.jobFile, SealedVectors.x25519, SealedVectors.x25519, "accepted"])
        await refused("job_file_missing") { try await world.batches().open(world.folder.file("none.json")) }
        await refused("job_file_invalid") { try await world.batches().open("") }
        XCTAssertEqual(world.gateway.asked, [])
    }

    func testNothingOfAJobOrAClientIsPrinted() async throws {
        let world = try SealedWorld(self)
        let (job, batch) = try await world.given(ended: true)
        guard case .seed(let seed) = try world.stored().holder else { return XCTFail("no seed") }
        let results = try await all(job.results())
        let batches = try world.batches()
        let hidden = [base64(seed), "\(seed)", unitCaller, "Hello.", "echo", "first"]
        XCTAssertEqual("\(job)", "SealedBatchJob(id: \(batch.batchId))")
        XCTAssertEqual("\(results[0])", "SealedBatchResult(index: 0, content not shown)")
        for value in [job, results[0]] as [Any] { XCTAssertEqual(Mirror(reflecting: value).children.count, 0) }
        let values: [Any] = [job, batches, results[0], results, job.results(), job.results().makeAsyncIterator()]
        for value in values {
            var dumped = ""
            dump(value, to: &dumped)
            for text in [dumped, "\(value)", String(reflecting: value)] {
                for word in hidden { XCTAssertFalse(text.contains(word), text) }
            }
        }
    }
}
#endif
