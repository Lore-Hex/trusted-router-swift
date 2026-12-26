import Foundation

// Sending a stored create, and what each answer to it means. The body on the
// disk goes out, byte for byte, until something settles its outcome or the time
// allowed is over. Only what the epoch signed says that the batch was taken or
// refused. Nothing here seals anything.

/// What an answer to a create says.
private enum CreateAnswer {
    case accepted(receipt: String)
    case refused(reason: String, refusal: String)
    /// A request is not valid. Which one stands in a sealed and signed detail.
    case rejected
    /// This instance does not take what was sent: the `seal` block is an unknown
    /// field to it, or, with `pool` for what it said, it takes no sealed Pool orders.
    case notTaken(pool: String?)
    /// The batch may exist.
    case uncertain(reason: String, detail: String)
    case declined(Declined)

    /// The gateway said no, which nothing signs. `param` is what the answer
    /// names of the create, if it does.
    struct Declined {
        var outcome = SealedCreateOutcome.stopped
        var reason: String
        var detail: String
        var param: String?
    }

    init(_ received: SealedReceived, _ view: SealedBatchView) throws {
        let detail = try SealedWords.describe(received)
        guard case .answer(let answer) = received else {
            self = .uncertain(reason: "no_answer", detail: detail)
            return
        }
        switch answer.status {
        case 200, 202: self = try Self.taken(answer, view)
        case 409: self = try Self.conflict(answer, view, detail)
        case 400: self = try Self.invalid(answer, detail)
        case 410:
            self = .declined(Declined(outcome: .gone, reason: try SealedWords.code(answer) ?? "gone", detail: detail))
        default:
            let reason = try SealedWords.code(answer) ?? "\(answer.status)"
            self = answer.isBusy ? .uncertain(reason: reason, detail: detail)
                : .declined(Declined(reason: reason, detail: detail))
        }
    }

    /// What the epoch signed in the answer, or the rule by which it does not verify.
    private static func signed(
        _ answer: SealedHTTPAnswer, _ view: SealedBatchView
    ) throws -> Result<SealedReply, SealedFormatError> {
        do {
            return .success(try SealedReply.read(view, status: answer.status, answer.body))
        } catch let error as SealedFormatError {
            return .failure(error)
        }
    }

    private static func taken(_ answer: SealedHTTPAnswer, _ view: SealedBatchView) throws -> CreateAnswer {
        var why = "no receipt"
        switch try signed(answer, view) {
        case .success(.receipt(let receipt)): return .accepted(receipt: receipt)
        case .success: break
        case .failure(let error): why = error.reason
        }
        return .uncertain(
            reason: "receipt_unverified", detail: "a \(answer.status) without a receipt that verifies (\(why))")
    }

    private static func conflict(
        _ answer: SealedHTTPAnswer, _ view: SealedBatchView, _ detail: String
    ) throws -> CreateAnswer {
        let code = try SealedWords.code(answer, limit: SealedLimits.refusalAnswer)
        guard code == "sealing_key_expired" else {
            let reason = code ?? "conflict"
            // Another instance may hold the key that this one does not.
            return code == nil || code == "sealing_key_unknown" ? .uncertain(reason: reason, detail: detail)
                : .declined(Declined(reason: reason, detail: detail))
        }
        var why = "no refusal"
        switch try signed(answer, view) {
        case .success(.refusal(let reason, let refusal)): return .refused(reason: reason, refusal: refusal)
        case .success: break
        case .failure(let error): why = error.reason
        }
        return .uncertain(
            reason: "refusal_unverified", detail: "409 sealing_key_expired without a refusal that verifies (\(why))")
    }

    private static func invalid(_ answer: SealedHTTPAnswer, _ detail: String) throws -> CreateAnswer {
        let limit = SealedLimits.rejectedAnswer
        guard answer.body.count <= limit else {
            return .declined(Declined(reason: "too_large", detail: "400 with an answer over \(limit) bytes"))
        }
        let code = try SealedWords.code(answer, limit: limit)
        if code == "sealed_request_rejected" { return .rejected }
        // An unknown field is answered so, and `seal` is the field that is named.
        if code == "bad_request", try SealedWords.errorParam(answer)?.isSame(as: "seal") == true {
            return .notTaken(pool: nil)
        }
        let param = try SealedWords.param(answer)
        let named = detail + (param.map { ", param \($0)" } ?? "")
        if code == "sealed_pool_unavailable", param == "pool" { return .notTaken(pool: named) }
        return .declined(Declined(reason: code ?? "bad_request", detail: named, param: param))
    }
}

extension SealedHTTPAnswer {
    /// The gateway cannot answer now. Another answer to a create may say when
    /// to ask again, and that does not count.
    fileprivate var isBusy: Bool { status == 429 || status >= 500 }
}

extension SealedCall {
    /// Sends the stored body until its outcome is known or the time is over.
    /// The first attempt is always made. `isNew` says that this very call wrote
    /// the body, which nothing had sent before.
    func sendCreate(
        _ place: SealedPlace, _ job: SealedJobRecord, _ body: [UInt8], isNew: Bool
    ) async throws -> SealedJobRecord {
        let deadline = machine.elapsed() + timeout
        let view = try job.view()
        let request = SealedRequest(
            method: "POST", path: Self.batchesPath, headers: ["content-type": "application/json"], body: body,
            limit: SealedLimits.createReply)
        var pause: TimeInterval = 1
        var isFirst = isNew
        while true {
            let received = try await send(request)
            var answer: SealedHTTPAnswer?
            if case .answer(let given) = received { answer = given }
            switch try CreateAnswer(received, view) {
            case .accepted(let receipt):
                return try accept(place, job, receipt: receipt)
            case .refused(let reason, let refusal):
                return try await refused(place, job, view, reason: reason, refusal)
            case .rejected:
                throw try await rejected(answer?.body ?? [], view, job, place)
            case .notTaken(let pool):
                let held = try files.readJobFile(place, expected: job.batchId)
                // Another sending of this body was accepted meanwhile.
                guard held.state != .accepted else { return held }
                // The system can send a request again by itself.
                let isOnly = isFirst && answer?.sendings == 1
                // A refusal in the job file is another call's, which had sent this body before.
                throw pool.map { Self.poolNotTaken(place, $0, isOnly: isOnly && held.state == .sealed) }
                    ?? Self.notTaken(place, isOnly: isOnly)
            case .declined(let answered):
                throw Self.stopped(place, job.batchId, answered, status: answer?.status)
            case .uncertain(let reason, let detail):
                let wait = Self.pause(answer?.isBusy == true ? answer?.retryAfter : nil, pause)
                pause = min(pause * 2, Self.longestPause)
                guard try await pausedWithin(deadline, wait) else {
                    throw SealedCreateUncertainError(
                        "the outcome of the create is not known: the last answer was \(detail), and no further attempt "
                            + "fits in the time allowed. \(Self.mayExist)",
                        reason: reason, jobFile: place.given, statusCode: answer?.status)
                }
                isFirst = false
            }
        }
    }

    // MARK: - What the epoch signed

    /// One holder of the key refused the body. An earlier attempt can have got
    /// through all the same, so the batch is read once by its id.
    private func refused(
        _ place: SealedPlace, _ job: SealedJobRecord, _ view: SealedBatchView, reason: String, _ refusal: String
    ) async throws -> SealedJobRecord {
        if let found = try Self.proof(in: try await read(view), view) {
            return try accept(place, job, receipt: found.receipt)
        }
        let after = try files.updateJobFile(place, batchId: job.batchId) { current in
            guard current.state != .accepted else { return nil }
            var refused = current
            refused.state = .refused
            refused.refusal = refusal
            refused.receipt = nil
            return refused
        }.after
        // Another program may hold what the epoch signed.
        guard after.state != .accepted else { return after }
        throw SealedCreateRefusedError(
            "an instance that holds the sealing key refused the batch, under its signature (\(reason)), and a read of "
                + "the batch by its id found nothing that the epoch signed. The library stops and does not seal again. "
                + "The batch may exist all the same if an earlier attempt got through. \(Self.mayExist)",
            refusalReason: reason, jobFile: place.given, statusCode: 409)
    }

    /// The error for a request that is not valid. What the gateway says of it is
    /// shown only once its signature verified and it opened under the result key.
    private func rejected(
        _ body: [UInt8], _ view: SealedBatchView, _ job: SealedJobRecord, _ place: SealedPlace
    ) async throws -> SealedCreateError {
        let unchecked = { (error: SealedBatchError) in
            SealedCreateError(
                "the gateway said a request was not valid, and its answer could not be checked (\(error.reason)). The "
                    + "library stops and does not seal again.",
                reason: "detail_unverified", outcome: .unchecked, jobFile: place.given, statusCode: 400)
        }
        let (signed, open): (SealedReply.SignedDetail, SealedOpen)
        do {
            guard case .detail(let read) = try SealedReply.read(view, status: 400, body) else {
                throw SealedFormatError("rejected_answer")
            }
            (signed, open) = (read, try opener(job))
        } catch let error as SealedBatchError where error is SealedFormatError || error is SealedJobFileError {
            return unchecked(error)
        }
        let message = try await open(signed.enc)
        do {
            let detail = try signed.open(message)
            return SealedRequestRejectedError(
                "request \(detail.index) is not valid (\(detail.rule)): \(detail.message)", index: detail.index,
                rule: detail.rule, detailMessage: detail.message, jobFile: place.given)
        } catch let error as SealedFormatError {
            return unchecked(error)
        }
    }

    // MARK: - What nobody signed

    private static let mayExist = "The batch may exist and may be running. The job file and the stored body are kept: "
        + "create it again from the job file (the same bytes), refresh it, or seal the requests again with `replaces` "
        + "(then a second batch may run and be charged beside the first)."

    /// An instance answered the `seal` block as an unknown field, so this
    /// sending created nothing. This call knows only its own attempts, so it
    /// never says that the files can go.
    private static func notTaken(_ place: SealedPlace, isOnly: Bool) -> SealedCreateError {
        let reason = "sealed_batches_not_taken"
        guard isOnly else {
            return SealedCreateUncertainError(
                "an instance of the gateway answered the create's seal block as an unknown field: it does not take "
                    + "sealed batches from this account. This body may have been sent before, without an answer that "
                    + "settled it, so another instance may have taken it. \(mayExist)",
                reason: reason, jobFile: place.given, statusCode: 400)
        }
        return SealedBatchesNotTakenError(
            "the gateway does not take sealed batches from this account: it answered the create's seal block as an "
                + "unknown field. This sending of the body created nothing. If anything else sent the same body "
                + "(another call with this job file, say), that batch may exist, and reading it takes the job file.",
            reason: reason, jobFile: place.given, statusCode: 400)
    }

    /// An instance takes no sealed Pool orders from this account now. It says so
    /// to a repeated create too, also when the batch exists: the gateway can
    /// stop taking such creates while it goes on with the orders that it has. So
    /// after an earlier sending nothing is settled, and a read may tell more: how
    /// the order stands, or that the time for reading it is over. This call knows
    /// its own attempts and what the job file records. Another sending of the
    /// body is recorded there only once something signed has come back for it.
    private static func poolNotTaken(_ place: SealedPlace, _ detail: String, isOnly: Bool) -> SealedCreateError {
        let reason = "sealed_pool_unavailable"
        guard isOnly else {
            return SealedCreateUncertainError(
                "an instance of the gateway takes no sealed Pool orders from this account now (\(detail)). This body "
                    + "may have been sent before, and an earlier sending may have been accepted: refresh the job "
                    + "first, once no other call is working on its job file. \(mayExist)",
                reason: reason, jobFile: place.given, statusCode: 400, param: "pool")
        }
        return SealedCreateError(
            "the gateway takes no sealed Pool orders from this account now (\(detail)). It did not take this sending "
                + "of the body, and the library does not seal again by itself. If anything else may have sent the same "
                + "body (another call with this job file, say), an order may exist: refresh the job first, once no "
                + "other call is working on its job file. The job file and the stored body are kept. As long as no "
                + "acceptance is known, create(jobFile:) can send the same bytes again once the gateway takes sealed "
                + "Pool orders. The answer is not signed, so it proves nothing about the batch.",
            reason: reason, outcome: .stopped, jobFile: place.given, statusCode: 400, param: "pool")
    }

    /// Answers after which the same bytes may go through later, once their cause
    /// is put right: a key, an access, a route, or a size limit on the way.
    private static let sendLater = [401, 403, 404, 413]
    private static let lostForGood = ["batch_deleted", "batch_expired", "sealing_key_lost"]

    private static func stopped(
        _ place: SealedPlace, _ batchId: String, _ answered: CreateAnswer.Declined, status: Int?
    ) -> SealedCreateError {
        var hint = ""
        if status == 410, answered.reason == "sealing_key_lost" { hint = " \(SealedWords.keyLost)" }
        if status == 410, answered.reason == "batch_expired" { hint = " \(SealedWords.readingIsOver(batchId))" }
        if let rule = answered.param.flatMap({ SealedWords.poolTakes[$0] }), SealedForm.isPoolBatch(batchId) {
            hint = " \(rule) The model and the terms are part of what was sealed: to change one, create a new batch "
                + "with a new job file."
        }
        let helpsLater = status.map(sendLater.contains) == true && !lostForGood.contains(answered.reason)
        let again = helpsLater
            ? "sending the same body again now would not help, and the library does not seal again by itself. The job "
                + "file and the stored body are kept: once that is put right, create(jobFile:) sends the same bytes "
                + "again."
            : "sending the same body again would not help, and the library does not seal again by itself."
        return SealedCreateError(
            "the gateway said no (\(answered.detail)); \(again)\(hint) The answer is not signed, so it proves nothing "
                + "about the batch.",
            reason: answered.reason, outcome: answered.outcome, jobFile: place.given, statusCode: status,
            param: answered.param)
    }
}
