import Foundation

// Reads of an encrypted batch: its state, its signed summary, its answers, and
// the batch that it replaces. Only what the batch's epoch signed counts, checked
// with the key in the job file. A status code settles nothing.

/// Something that the epoch signed for a batch, verified.
struct SealedProof: Sendable {
    let kind: ReplacedBatch.Evidence
    var receipt: String?
}

/// The batch that a job replaces, and the first report that it was accepted, for the life of a job object.
final class SealedHistory: @unchecked Sendable {
    let original: SealedJobRecord.Replaces?
    private let lock = NSLock()
    private var verified: ReplacedBatch?

    init(_ original: SealedJobRecord.Replaces?) {
        self.original = original
    }

    /// The first report that says "accepted" stays. Whether the job file is there is always the latest.
    func report(_ replaces: SealedJobRecord.Replaces, _ proof: SealedProof?, jobFileFound: Bool) -> ReplacedBatch {
        lock.lock()
        defer { lock.unlock() }
        let evidence = verified?.evidence ?? proof?.kind
        let report = ReplacedBatch(
            batchId: replaces.batchId, jobFile: replaces.jobFile.string, accepted: evidence != nil,
            jobFileFound: jobFileFound, evidence: evidence)
        if evidence != nil { verified = report }
        return report
    }
}

/// A finished job whose summary and whole set of answers have passed checks 1 to 3.
///
/// A class because of a fault of Swift 6.0: when one case of an enum holds an
/// async closure that returns a large structure and another case holds such a
/// structure, as `SealedBatchResults.AsyncIterator.Stage` would, the closure
/// does not return to its caller and the process ends.
final class SealedFinishedJob: Sendable, ContentNotShown {
    let view: SealedBatchView
    /// In the order of the requests.
    let answers: [SealedReturnedAnswer]
    let open: SealedOpen

    init(view: SealedBatchView, answers: [SealedReturnedAnswer], open: @escaping SealedOpen) {
        self.view = view
        self.answers = answers
        self.open = open
    }

    /// Check 4 of one answer, and what it says. A cancelled iteration opens
    /// nothing more, and ends as one whatever came of the answer that it was at.
    func result(at position: Int) async throws -> SealedBatchResult {
        let answer = answers[position]
        try Task.checkCancellation()
        let opened: Result<[UInt8], Error>
        do {
            opened = .success(try await SealedResults.open(answer, view, open))
        } catch {
            opened = .failure(error)
        }
        try Task.checkCancellation()
        let plaintext = try opened.get()
        let item = SealedJSON.isUTF8(plaintext)
            ? SealedJSON.read(plaintext, maxValues: SealedJSON.maxOpenedValues)?.value : nil
        let member = { (name: String) in item?[name].flatMap { $0.isNull ? nil : $0.publicValue } }
        return SealedBatchResult(
            index: Int(clamping: answer.index), customId: item?["custom_id"]?.string?.string,
            response: member("response"), error: member("error"), run: answer.run, plaintext: Data(plaintext))
    }
}

extension SealedCall {
    // MARK: - What an answer proves

    /// A receipt, a final summary or one answer in a read, each checked on its
    /// own with the key that the client holds. No key and no statement is taken
    /// from the answer.
    static func proof(in document: SealedValue, _ view: SealedBatchView) throws -> SealedProof? {
        guard document["sealed"]?.bool == true else { return nil }
        if let receipt = try unlessRefused({ try SealedReply.batchObject(view.binding, document) }) {
            return SealedProof(kind: .receipt, receipt: receipt)
        }
        if try unlessRefused({ try SealedResults.checkSummary(try SealedAnswers.summary(document), view) }) != nil {
            return SealedProof(kind: .summary)
        }
        for answer in document["results"]?.list ?? [] {
            try Task.checkCancellation()
            if try unlessRefused({ try SealedResults.checkSingle(try SealedAnswers.answer(answer), view) }) != nil {
                return SealedProof(kind: .answer)
            }
        }
        return nil
    }

    static func proof(in received: SealedReceived, _ view: SealedBatchView) throws -> SealedProof? {
        guard case .answer(let answer) = received, answer.status == 200,
              let document = try unlessRefused({ try SealedAnswers.read(answer.body, "read answer") })
        else { return nil }
        return try proof(in: document, view)
    }

    // MARK: - One read

    /// Asks once for the batch by its id, with its header and its encapsulation.
    func read(_ view: SealedBatchView) async throws -> SealedReceived {
        try await send(SealedRequest(
            path: "\(Self.batchesPath)/\(view.batchId)",
            headers: ["TR-Sealed-Header": SealedBytes.base64(view.header),
                      "TR-Sealed-Enc": SealedBytes.base64(view.enc)]))
    }

    /// An answer that is no batch and that another read would not change.
    private static func ended(_ answer: SealedHTTPAnswer, _ job: SealedJobRecord) throws -> SealedBatchReadError {
        let code = try SealedWords.code(answer)
        let status = answer.status
        switch (status, code) {
        case (410, "batch_deleted"?):
            return SealedBatchReadError(
                "the batch was deleted; its answers are gone", reason: "batch_deleted", outcome: .deleted,
                statusCode: status)
        case (410, "batch_expired"?):
            return SealedBatchReadError(
                SealedWords.readingIsOver(job.batchId), reason: "batch_expired", outcome: .expired, statusCode: status)
        case (410, "sealing_key_lost"?):
            return SealedBatchReadError(
                SealedWords.keyLost, reason: "sealing_key_lost", outcome: .keyLost, statusCode: status)
        case (404, _):
            let isProven = job.state == .accepted && job.receipt != nil
            var known = "A 404 is not signed and proves nothing: whether the batch exists is still not known"
            if isProven {
                known = "The job file holds proof, signed by the epoch, that the batch was accepted: storage may have "
                    + "removed it since"
            } else if job.state == .accepted {
                known = "The file records an accepted batch without a saved receipt"
            }
            return SealedBatchReadError(
                "the gateway says it has no such batch. \(known)", reason: "not_found", outcome: .notFound,
                statusCode: status, proofOfAcceptance: isProven)
        default:
            return SealedBatchReadError(
                "the read was answered \(try SealedWords.describe(.answer(answer)))", reason: code ?? "\(status)",
                outcome: .stopped, statusCode: status)
        }
    }

    /// One read of the batch, made again while its answer says that another
    /// instance or a later moment answers better, and while the next read would
    /// start in time. Anything but a 200 ends it with an error.
    func readAnswering(
        _ view: SealedBatchView, _ job: SealedJobRecord, deadline: TimeInterval
    ) async throws -> (document: SealedValue, retryAfter: Double?) {
        var pause: TimeInterval = 1
        while true {
            let received = try await read(view)
            var (hint, status): (Double?, Int?) = (nil, nil)
            if case .answer(let answer) = received {
                if answer.status == 200 {
                    return (try SealedAnswers.read(answer.body, "read answer"), answer.retryAfter)
                }
                guard [429, 502, 503, 504].contains(answer.status) else { throw try Self.ended(answer, job) }
                (hint, status) = (answer.retryAfter, answer.status)
            }
            let wait = Self.pause(hint, pause)
            pause = min(pause * 2, Self.longestPause)
            guard try await pausedWithin(deadline, wait) else {
                throw SealedBatchReadError(
                    "the read gave no usable answer, and no further one fits in the time allowed: "
                        + (try SealedWords.describe(received)),
                    reason: "unavailable", outcome: .unavailable, statusCode: status)
            }
        }
    }

    // MARK: - The state of a job

    /// One read of the job, and what it says of the job now.
    func refresh(_ place: SealedPlace, _ batchId: String, _ history: SealedHistory) async throws -> SealedBatchStatus {
        let deadline = machine.elapsed() + timeout
        return try await refreshed(
            place, try files.readJobFile(place, expected: batchId), deadline: deadline, history)
    }

    private func refreshed(
        _ place: SealedPlace, _ held: SealedJobRecord, deadline: TimeInterval, _ history: SealedHistory
    ) async throws -> SealedBatchStatus {
        var job = held
        let view = try job.view()
        do {
            let (document, retryAfter) = try await readAnswering(view, job, deadline: deadline)
            var summary: SealedBatchSummary?
            var receiptVerified = false
            if document["final"] != nil {
                do {
                    summary = try SealedResults.checkSummary(try SealedAnswers.summary(document), view).summary
                } catch let error as SealedFormatError {
                    job = try acceptProof(place, job, document, view)
                    throw error
                }
                job = try accept(place, job, receipt: nil)
            } else if let receipt = try unlessRefused({ try SealedReply.batchObject(view.binding, document) }) {
                receiptVerified = true
                job = try accept(place, job, receipt: receipt)
            } else {
                job = try acceptProof(place, job, document, view)
            }
            var replaced: ReplacedBatch?
            if let original = history.original {
                replaced = try await replacedReport(place, original, history)
            }
            return SealedBatchStatus(
                id: job.batchId, state: job.state,
                status: summary?.status.rawValue ?? document["status"]?.string?.string, ended: summary != nil,
                requestCounts: document["request_counts"].flatMap { $0.isNull ? nil : $0.publicValue },
                summary: summary, receiptVerified: receiptVerified, replaced: replaced, retryAfter: retryAfter)
        } catch let error as SealedBatchError where error is SealedBatchReadError || error is SealedFormatError {
            guard let original = history.original else { throw error }
            // The job has no usable answer of its own. What is known of the
            // batch that it replaces is reported all the same.
            throw Self.withReplaced(error, try await replacedReport(place, original, history), job.state)
        }
    }

    /// The job is accepted when anything in the read is signed for it.
    func acceptProof(
        _ place: SealedPlace, _ job: SealedJobRecord, _ document: SealedValue, _ view: SealedBatchView
    ) throws -> SealedJobRecord {
        guard let found = try Self.proof(in: document, view) else { return job }
        return try accept(place, job, receipt: found.receipt)
    }

    private static func withReplaced(
        _ error: SealedBatchError, _ report: ReplacedBatch, _ state: SealedBatchState
    ) -> SealedBatchError {
        let place = report.jobFileFound ? "its job file is \(report.jobFile)"
            : "its job file (\(report.jobFile)) cannot be found: put the original job file back to open that batch's "
                + "answers, and supply its result key if that was kept elsewhere"
        error.message += report.accepted
            ? " The batch this job replaces (\(report.batchId)) was accepted after all, by something its epoch signed; "
                + "\(place). This job's own state is still \(state.rawValue)."
            : " Nothing that its epoch signed was found for the batch this job replaces (\(report.batchId))."
        error.replaced = report
        return error
    }

    /// The batch that this job replaces, read by its id with its own header and
    /// encapsulation, and checked with its own epoch's key. Its files stay as they are.
    private func replacedReport(
        _ place: SealedPlace, _ replaces: SealedJobRecord.Replaces, _ history: SealedHistory
    ) async throws -> ReplacedBatch {
        let view = try SealedBatchView(
            header: replaces.header, enc: replaces.enc, epoch: replaces.epochId,
            signingKey: replaces.resultSigningKey)
        let proof = try Self.proof(in: try await read(view), view)
        // Beside this job, or from the process's own folder. The system resolves both.
        let given = replaces.jobFile.string
        let spelled = SealedPlace.isWhole(given) ? [given] : [SealedPlace.split(place.file).folder + given, given]
        let isFound = spelled.contains { path in
            guard let old = try? SealedPlace(path, whole: try SealedPlace.whole(path)),
                  let job = try? files.readJobFile(old, expected: replaces.batchId) else { return false }
            return job.epoch.id == replaces.epochId && job.epoch.resultSigningKey == replaces.resultSigningKey
        }
        return history.report(replaces, proof, jobFileFound: isFound)
    }

    /// `refresh` until the job has ended, by one deadline for the whole call. The first read is always made.
    func wait(_ place: SealedPlace, _ batchId: String, _ history: SealedHistory) async throws -> SealedBatchStatus {
        let deadline = machine.elapsed() + timeout
        var pause: TimeInterval = 2
        var job = try files.readJobFile(place, expected: batchId)
        while true {
            let status = try await refreshed(place, job, deadline: deadline, history)
            if status.ended { return status }
            let wait = Self.pause(status.retryAfter, pause)
            pause = min(pause * 1.5, Self.longestWaitPause)
            var isInTime = try await pausedWithin(deadline, wait)
            if isInTime {
                // The file is read again for each read, and that takes time too.
                job = try files.readJobFile(place, expected: batchId)
                isInTime = machine.elapsed() <= deadline
            }
            guard isInTime else {
                let error = SealedBatchReadError(
                    "the job had not ended, and no further read fits in the time allowed (its status was "
                        + "\(SealedWords.status(status.status)), as the gateway said it; not signed)",
                    reason: "timeout", outcome: .timeout)
                throw status.replaced.map { Self.withReplaced(error, $0, status.state) } ?? error
            }
        }
    }

    // MARK: - The results

    /// Reads the finished job, and checks its summary and the whole set of its
    /// answers. Nothing is opened yet.
    func finished(_ place: SealedPlace, _ batchId: String) async throws -> SealedFinishedJob {
        let deadline = machine.elapsed() + timeout
        let job = try files.readJobFile(place, expected: batchId)
        let view = try job.view()
        let document = try await readAnswering(view, job, deadline: deadline).document
        guard document["final"] != nil else {
            let status = SealedWords.status(document["status"]?.string?.string)
            throw SealedBatchReadError(
                "the job has not ended (its status is \(status), as the gateway says it; not signed); its answers are "
                    + "served once it has",
                reason: "not_finished", outcome: .notFinished)
        }
        let answers: [SealedReturnedAnswer]
        do {
            let read = try SealedAnswers.finished(document)
            answers = try SealedResults.check(summary: read.summary, answers: read.answers, view).answers
        } catch let error as SealedFormatError {
            _ = try acceptProof(place, job, document, view)
            throw error
        }
        _ = try accept(place, job, receipt: nil)
        let open = try opener(try files.readJobFile(place, expected: batchId))
        return SealedFinishedJob(view: view, answers: answers, open: open)
    }

    /// Checks 1 to 3 on the saved answer to a read of a finished job, without
    /// the network. Nothing is opened, so a job whose result key is elsewhere
    /// verifies too.
    static func verify(
        _ saved: [UInt8], _ place: SealedPlace, _ batchId: String, _ files: SealedFiles
    ) throws -> SealedBatchSummary {
        let read = try SealedAnswers.finished(try SealedAnswers.read(saved, "saved answer"))
        let view = try files.readJobFile(place, expected: batchId).view()
        return try SealedResults.check(summary: read.summary, answers: read.answers, view).summary
    }
}
