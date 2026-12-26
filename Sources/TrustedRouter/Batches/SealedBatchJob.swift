import Foundation

/// An encrypted batch, by its job file. ``Batches`` gives it when it makes a
/// batch or opens a job file.
///
/// A job keeps to its own batch: every call reads the job file again, and ends
/// with an error if the file now holds another one. Printing a job shows its id
/// alone.
public final class SealedBatchJob: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    /// The batch's id.
    public let id: String
    /// The path of the job file, as you gave it.
    public let jobFile: String
    /// The suite that the requests are sealed with.
    public let suite: String
    /// The suite that the answers are sealed with.
    public let resultSuite: String

    private let place: SealedPlace
    private let files: SealedFiles
    private let history: SealedHistory
    private let call: @Sendable (_ timeout: TimeInterval) throws -> SealedCall

    init(
        _ job: SealedJobRecord, _ place: SealedPlace, _ files: SealedFiles,
        call: @escaping @Sendable (_ timeout: TimeInterval) throws -> SealedCall
    ) throws {
        id = job.batchId
        jobFile = place.given
        let header = try job.view().parsed
        suite = header.suite.rawValue
        resultSuite = header.resultSuite.rawValue
        self.place = place
        self.files = files
        self.call = call
        history = SealedHistory(job.replaces)
    }

    /// What the job file says now.
    public var state: SealedBatchState {
        get async throws { try files.readJobFile(place, expected: id).state }
    }

    /// Reads the job.
    ///
    /// While it runs, `status` and `requestCounts` are the gateway's word,
    /// unsigned and unchecked, and its receipt is checked. Once it has ended,
    /// its signed summary alone is, and the status is that summary's. Whether
    /// the answers are all there, and verify, is for ``results(timeout:)``.
    ///
    /// - Parameter timeout: Seconds within which another request may start. It
    ///   neither stops the first one nor cuts short one under way.
    public func refresh(timeout: TimeInterval = 60) async throws -> SealedBatchStatus {
        try await call(timeout).refresh(place, id, history)
    }

    /// Reads the job until it has ended, and gives that status.
    ///
    /// A job that ended as `expired` or `failed` is given like one that
    /// `completed`: what became of each request is in its answer. Between reads
    /// the call pauses as the server suggests, for at most 60 seconds at a time.
    /// For a job made with `replaces`, each read is followed by one of the batch
    /// that it replaces.
    ///
    /// A Pool order runs for at most its `finishWithin` and 25 hours, counted
    /// from the create. The summary normally comes right after the order's end,
    /// and later if the gateway was interrupted. When `timeout` is over first,
    /// call this again on the same job.
    ///
    /// - Parameter timeout: Seconds within which another read may start.
    @discardableResult
    public func wait(timeout: TimeInterval) async throws -> SealedBatchStatus {
        try await call(timeout).wait(place, id, history)
    }

    /// Every answer of the finished job, in the order of the requests, each
    /// verified and opened.
    ///
    /// The job is read when the first answer is asked for. Nothing is given
    /// before the signed summary and the whole set of answers have passed their
    /// checks. An answer that then does not open ends the sequence with
    /// ``SealedCheckError`` (check 4). What your own `decapsulate` throws ends it
    /// as it is, and a shared secret that is not 32 bytes long ends it with the
    /// reason `invalid_shared_secret`. Answers are opened one at a time.
    ///
    /// - Parameter timeout: Seconds within which another request for the answers may start.
    public func results(timeout: TimeInterval = 60) -> SealedBatchResults {
        let (call, place, batchId) = (self.call, self.place, self.id)
        return SealedBatchResults { try await call(timeout).finished(place, batchId) }
    }

    /// Checks, without the network, the answer to a read of the finished job
    /// that you saved as it came: the signed summary, one answer for every
    /// request, and each answer's signature. Nothing is opened.
    public func verify(_ saved: Data) async throws -> SealedBatchSummary {
        guard saved.count <= SealedJSON.maxText else {
            throw SealedFormatError("too_large", "the saved answer is larger than this library reads")
        }
        return try SealedCall.verify(Array(saved), place, id, files)
    }

    /// The job's id. Nothing else of its file is shown.
    public var description: String { "SealedBatchJob(id: \(id))" }
    /// The same as `description`.
    public var debugDescription: String { description }
    /// A mirror without children, since nothing that a job holds is shown.
    public var customMirror: Mirror { Mirror(self, children: []) }
}

/// The answers of a finished job, in the order of its requests. ``SealedBatchJob/results(timeout:)`` gives them.
///
/// Each iteration reads the job anew, when its first answer is asked for.
public struct SealedBatchResults: AsyncSequence, Sendable {
    /// One answer, verified and opened.
    public typealias Element = SealedBatchResult

    fileprivate let finished: @Sendable () async throws -> SealedFinishedJob

    init(_ finished: @escaping @Sendable () async throws -> SealedFinishedJob) {
        self.finished = finished
    }

    /// Begins an iteration.
    public func makeAsyncIterator() -> AsyncIterator {
        AsyncIterator(stage: .before(finished))
    }

    /// Opens the answers one after another.
    public struct AsyncIterator: AsyncIteratorProtocol, Sendable {
        fileprivate enum Stage: Sendable {
            case before(@Sendable () async throws -> SealedFinishedJob)
            case running(SealedFinishedJob, next: Int)
            case over
        }

        fileprivate var stage: Stage

        /// The next answer, or nil after the last one. After an error there is none either.
        public mutating func next() async throws -> SealedBatchResult? {
            let current = stage
            stage = .over
            switch current {
            case .over: return nil
            case .before(let finished): return try await opened(try await finished(), 0)
            case .running(let job, let position): return try await opened(job, position)
            }
        }

        private mutating func opened(_ job: SealedFinishedJob, _ position: Int) async throws -> SealedBatchResult? {
            guard position < job.answers.count else { return nil }
            let result = try await job.result(at: position)
            stage = .running(job, next: position + 1)
            return result
        }
    }
}
