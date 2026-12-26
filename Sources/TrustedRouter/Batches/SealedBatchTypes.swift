import Foundation

// What the calls for encrypted batches give and take.

/// A value inside the library that holds a key, a request or an answer.
/// Printing it, debugging it and mirroring it show its type and nothing else.
protocol ContentNotShown: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {}

extension ContentNotShown {
    var description: String { "\(Self.self) (content not shown)" }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: []) }
}

/// What the job file says of a job.
public enum SealedBatchState: String, Sendable {
    /// Sealed and written. It is not known that the gateway accepted it.
    case sealed
    /// The gateway signed that it accepted the batch.
    case accepted
    /// An instance of the gateway signed that it refused the batch, and a read
    /// then found nothing signed of it. The batch may exist all the same.
    case refused
}

/// What a job used, as its signed summary counts it.
public struct SealedBatchUsage: Sendable, Equatable {
    /// Tokens of all requests.
    public let promptTokens: Int64
    /// Tokens of all answers.
    public let completionTokens: Int64
    /// The cost in millionths of a US dollar.
    public let costMicrodollars: Int64
    /// Whether the requests ran on a provider key of your own.
    public let isByok: Bool
}

/// The final summary of a job, whose signature and form have been checked. Times are Unix seconds.
public struct SealedBatchSummary: Sendable, Equatable {
    /// How a job ended.
    public enum Status: String, Sendable, CaseIterable {
        /// Every request has an answer of its own, which can be an error.
        case completed
        /// When the job was ended, at least one request had no kept answer.
        case expired
        /// The job was cancelled.
        case cancelled
        /// The job could not run.
        case failed
    }

    /// How the job ended. What became of each request is in its answer.
    public let status: Status
    /// The number of requests.
    public let count: Int
    /// How many requests succeeded.
    public let completed: Int64
    /// How many requests failed or did not run.
    public let failed: Int64
    /// When the gateway took the batch.
    public let createdAt: Int64
    /// When the summary was made.
    public let finalizedAt: Int64
    /// When the job ended. The time for reading counts from here.
    public let endedAt: Int64
    /// What the job used.
    public let usage: SealedBatchUsage
}

/// What a read of a job found.
public struct SealedBatchStatus: Sendable, Equatable {
    /// The batch's id.
    public let id: String
    /// What the job file says of the job after this read.
    public let state: SealedBatchState
    /// The signed summary's status once the job has ended. Before that it is
    /// the gateway's word, which nothing signs.
    public let status: String?
    /// The job has ended, and its signed summary verified.
    public let ended: Bool
    /// The gateway's word as it gave it: not signed, and unchecked.
    public let requestCounts: JSONValue?
    /// The signed summary, once the job has ended.
    public let summary: SealedBatchSummary?
    /// This read of a running job carried a receipt that verified. It is false
    /// for a job that has ended, of which the signed summary alone is checked.
    public let receiptVerified: Bool
    /// For a job made with `replaces`: what was found of the batch that it replaces.
    public let replaced: ReplacedBatch?
    /// The server's hint for the next read, in seconds.
    public let retryAfter: Double?
}

/// One answer, verified and opened. Printing it does not show the answer.
public struct SealedBatchResult: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible,
    CustomReflectable {
    /// The request's position, from 0.
    public let index: Int
    /// Your own name for the request, as its answer gives it. It is nil for an
    /// answer that is not JSON, that has more than 256 objects and lists in one
    /// another (empty ones count), or that has more than 16 million values, where
    /// an object counts as 21, a list as 3 and a member's name as 2: `plaintext`
    /// has the answer all the same.
    public let customId: String?
    /// The endpoint's response, when the request succeeded. It is nil too for an
    /// answer that is not JSON or goes beyond what `customId` says: `plaintext`
    /// has the answer all the same. Two names of one object that differ only in
    /// their Unicode form are one in a Swift dictionary: `plaintext` has both.
    public let response: JSONValue?
    /// What went wrong, when the request failed. It is nil too for an answer
    /// that is not JSON or goes beyond what `customId` says: `plaintext` has the
    /// answer all the same.
    public let error: JSONValue?
    /// Names the run of a Pool order that gave the answer. Otherwise it is empty.
    public let run: String
    /// The answer as it opened, byte for byte. `customId`, `response` and
    /// `error` are read from it as JSON.
    public let plaintext: Data

    /// The request's position. The answer itself is not shown.
    public var description: String { "SealedBatchResult(index: \(index), content not shown)" }
    /// The same as `description`.
    public var debugDescription: String { description }
    /// A mirror without children, since the answer is not shown.
    public var customMirror: Mirror { Mirror(self, children: []) }
}
