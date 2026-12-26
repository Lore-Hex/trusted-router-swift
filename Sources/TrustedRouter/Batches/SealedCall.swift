import Foundation

// What every call about an encrypted batch works with: the machine that it
// runs on, the client's key and connection, the time it has, and the words in
// which an answer that nobody signed may be named.

/// What a call takes from the machine that it runs on. The library uses
/// `production`, and only a test puts something else in place.
struct SealedMachine: Sendable {
    /// Unix seconds, for the dates of the evidence.
    var clock: @Sendable () -> Int64
    /// Seconds that setting the time of day does not move, for a call's own time.
    var elapsed: @Sendable () -> TimeInterval
    /// Waits, and ends with CancellationError as soon as the task is cancelled.
    var sleep: @Sendable (_ seconds: TimeInterval) async throws -> Void
    var files = SealedFiles()
    /// Checks the gateway's sealing key before anything is sealed to it.
    var checker: any SealingKeyChecker

    static let production = SealedMachine(
        clock: now, elapsed: passed,
        sleep: { seconds in
            // Every pause is bounded, so this fits.
            try await Task.sleep(nanoseconds: UInt64(min(max(seconds, 0), 3600) * 1e9))
        }, checker: ProductionSealingKeyChecker.shared)

    @Sendable static func now() -> Int64 {
        Int64(exactly: Date().timeIntervalSince1970.rounded(.down)) ?? 0
    }

    private static let begun = ContinuousClock.now
    @Sendable static func passed() -> TimeInterval {
        let passed = begun.duration(to: .now).components
        return TimeInterval(passed.seconds) + TimeInterval(passed.attoseconds) / 1e18
    }
}

/// What one call brings with it.
struct SealedCall: Sendable, ContentNotShown {
    let machine: SealedMachine
    /// The client's API key, which a batch belongs to and goes with.
    let apiKey: String?
    /// Sends a request once.
    let send: @Sendable (SealedRequest) async throws -> SealedReceived
    /// How long after the call began another request may start, in seconds.
    let timeout: TimeInterval
    let resultKey: (any ExternalResultKey)?

    static let batchesPath = "/api/beta/batches"
    static let longestPause: TimeInterval = 30
    static let longestWaitPause: TimeInterval = 60

    var files: SealedFiles { machine.files }

    func ask(_ request: SealedRequest) async throws -> SealedReceived {
        try Task.checkCancellation()
        return try await send(request)
    }

    // MARK: - The time of a call

    /// The server's hint is a floor under the client's own pause. It never takes the pause away.
    static func pause(_ hint: Double?, _ own: TimeInterval) -> TimeInterval { max(own, hint ?? 0) }

    /// Pauses before another request, and says whether it may still be made.
    /// No pause is made that would end after `deadline`, and the clock is
    /// looked at again after it, since a pause can end late.
    func pausedWithin(_ deadline: TimeInterval, _ seconds: TimeInterval) async throws -> Bool {
        guard machine.elapsed() + seconds <= deadline else { return false }
        try await machine.sleep(seconds)
        try Task.checkCancellation()
        return machine.elapsed() <= deadline
    }
}

/// What `read` gives, or nil when what it reads is refused.
func unlessRefused<Value>(_ read: () throws -> Value) throws -> Value? {
    do {
        return try read()
    } catch is SealedFormatError {
        return nil
    }
}

/// How an answer that nobody signed is named in an error. Its text is never repeated.
enum SealedWords {
    /// The codes that go into an error. Any other one is named only as unknown.
    private static let codes: Set<String> = [
        "bad_request", "batch_creates_closed", "batch_deleted", "batch_expired", "batch_format_newer",
        "batch_format_old", "batch_id_conflict", "batch_not_finished", "batch_state_invalid", "batch_too_large",
        "invalid_api_key", "not_found", "pool_rule_refused", "pool_unavailable", "result_key_unusable",
        "sealed_header_required", "sealed_model_unavailable", "sealed_pool_unavailable", "sealed_request_invalid",
        "sealed_request_rejected", "sealing_key_expired", "sealing_key_lost", "sealing_key_unavailable",
        "sealing_key_unknown", "unsupported_endpoint"
    ]
    static let unknownCode = "unknown_code"
    private static let statuses: Set<String> = [
        "validating", "in_progress", "finalizing", "completed", "failed", "expired", "cancelling", "cancelled"
    ]

    /// The answer's code, when it is one that this library names.
    static func code(_ answer: SealedHTTPAnswer, limit: Int = SealedLimits.createReply) throws -> String? {
        let document = try unlessRefused { try SealedAnswers.read(answer.body, limit: limit, "answer") }
        guard let code = document.flatMap(SealedAnswers.errorCode) else { return nil }
        return codes.contains(code) ? code : unknownCode
    }

    /// What came back, in a few words.
    static func describe(_ received: SealedReceived) throws -> String {
        switch received {
        case .nothing(let failure, _): return "no answer (\(failure))"
        case .answer(let answer):
            guard let code = try code(answer) else { return "\(answer.status)" }
            return code == unknownCode ? "\(answer.status) with a code that this library does not name"
                : "\(answer.status) \(code)"
        }
    }

    /// A job's status as the gateway gives it, when it is one of its words.
    static func status(_ status: String?) -> String {
        status.flatMap { statuses.contains($0) ? $0 : nil } ?? "unknown"
    }

    /// What `410 batch_expired` says of a batch. A Pool order can be read for a shorter time than the others.
    static func readingIsOver(_ batchId: String) -> String {
        "The \(SealedForm.isPoolBatch(batchId) ? 25 : 28)-day read window from endedAt has closed. The gateway no "
            + "longer serves the results. Keep the job file and any results you saved."
    }

    static let keyLost = "The gateway reports that the sealing key was lost before the batch finished. Keep the job "
        + "file and any saved body private. As the owner, contact support with the batch ID to request a refund of all "
        + "charges for this job. If you still need results after confirming the loss, submit a new batch with a new "
        + "job file. The library will not resubmit automatically."
}
