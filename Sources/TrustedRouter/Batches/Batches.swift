import Foundation

/// Batches of requests, end-to-end encrypted unless you ask for an unsealed one.
///
/// The library encrypts each request on your machine. The gateway's attested
/// enclave sends it, encrypted, to a confidential provider, and each answer
/// comes back encrypted to a key that only you hold. ``TrustedRouter/batches``
/// gives this value.
///
/// **By default, each encrypted request goes to a confidential provider.** To
/// allow other providers, set `provider.min_privacy` in the request's body:
/// `"zdr"` allows any that keeps nothing, and `"open"` any at all. If a request
/// goes to a provider that is not confidential, that provider sees the request
/// and its answer, and TrustedRouter may be able to see them through its account
/// with that provider. An embeddings request may set no other provider
/// preference, and an encrypted Pool order takes none.
///
/// **The job file is the job.** For a result key that the library made, it holds
/// the key's private seed in the clear: whoever has the file can read the
/// answers, and without it nobody can. Both files of a job are made with mode
/// 0600. Let one program at a time work on a job file: nothing locks it.
///
/// An interrupted write or a failed cleanup can leave temporary files in the
/// job's folder, even if the job file never got its name. When you clear the
/// seed, look for every file like `.orders.sealed.json.<hex>.tmp`: each can hold
/// all that the job file holds, the seed too.
///
/// **A backup of the device holds the job file too.** To leave it out, keep job
/// files in a folder of their own and set `URLResourceValues.isExcludedFromBackup`
/// on that folder: on the file itself it is lost when the library puts a newer
/// one in its place. The system takes it as guidance, not as a promise. What is
/// in no backup is gone with the device, and then nobody can open the answers.
public struct Batches: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    let client: TrustedRouter
    private let machine: SealedMachine

    init(_ client: TrustedRouter) {
        self.client = client
        machine = .production
    }

    /// For tests only: another machine can bring another trust than production's.
    init(_ client: TrustedRouter, leavingProductionTrustForTests machine: SealedMachine) {
        self.client = client
        self.machine = machine
    }

    /// Makes an end-to-end encrypted batch.
    ///
    /// The library gets the gateway's sealing key and checks it, encrypts each
    /// request, writes the job file and the encrypted body beside it (its name
    /// with `.body`), sends the create, checks the signed receipt, marks the job
    /// file accepted, and then removes the stored body if it can. If a check of
    /// the key fails (``SealingKeyError``), nothing is sealed, no batch is sent,
    /// and neither file is published. An empty temporary file can stay when it
    /// cannot be removed.
    ///
    /// The README lists the answers after which a create is sent again, the same
    /// bytes, while `timeout` allows. `sealed_batches_not_taken` and
    /// `sealed_pool_unavailable` end the call at once and, after an earlier
    /// sending, leave its outcome uncertain. ``SealedCreateUncertainError`` says
    /// that the batch may exist, and the library removes neither file then. It
    /// never seals the same requests a second time by itself:
    /// ``create(jobFile:resultKey:timeout:)`` sends the stored bytes again.
    ///
    /// With a `pool` the batch is an order in the Pool, with a grade as its
    /// `model` (`professional`, say) and terms such as `BatchPool(maxPrice:
    /// "85%", finishWithin: "4h", onDeadline: "cancel")`. For now an encrypted
    /// order takes a `finishWithin` from 60 seconds to three days, and not
    /// `"instant"`. Its `onDeadline` has to be given, as `"cancel"`: left out, it
    /// means `"spot"`, which an encrypted order cannot have. Its `minPrivacy` is
    /// `"confidential"`, or left out. The terms are sent as you give them. Terms
    /// without a valid form (an empty text, say) end the call with
    /// ``SealedFormatError``, before anything is sealed or sent. A term that the
    /// gateway does not take ends it with ``SealedCreateError``, whose `param`
    /// names it. The create does not check the credit for the order. If the
    /// gateway records a refusal for too little credit, the job ends as `failed`.
    /// If it first records that the time to place the order is over (one hour
    /// from the create, or `finishWithin` if that is shorter), the job ends as
    /// `expired`. Neither costs anything.
    ///
    /// What goes wrong with the batch is a ``SealedBatchError`` of one kind or
    /// another. An error of another family can come once the create has gone out:
    /// `CancellationError`, or a `POSIXError` when an acceptance could not be
    /// written down or the stored body not removed after it. The batch may exist
    /// then, so keep the files that are there.
    ///
    /// - Parameters:
    ///   - endpoint: `/v1/chat/completions`, `/v1/responses`, `/v1/messages` or
    ///     `/v1/embeddings`. The last one takes no `pool`.
    ///   - model: The model of every request, or the grade of a Pool order.
    ///   - requests: At most 50,000, and about 7.5 MiB in all.
    ///   - jobFile: Where the job is kept. No file may have this name yet, nor
    ///     the name with `.body` in place of `.json`. A relative path starts in
    ///     the folder that the process is in when the call begins, which an iOS
    ///     app cannot write to.
    ///   - pool: The terms of a Pool order.
    ///   - keepCustomIds: False leaves the list of `customId`s out of the job file.
    ///   - replaces: The job file of a batch whose requests these are, sealed
    ///     again on your word: a second batch may then run and be charged beside
    ///     the first. It names only a job that is not known to be accepted.
    ///   - resultKey: A result key of your own. Without one the library makes
    ///     one, whose private seed is then in the job file.
    ///   - timeout: Seconds within which another attempt may start, counted from
    ///     the first one. It neither stops the first one nor cuts short one
    ///     under way.
    public func create(
        endpoint: String, model: String, requests: [BatchRequest], jobFile: String, pool: BatchPool? = nil,
        keepCustomIds: Bool = true, replaces: String? = nil, resultKey: (any ExternalResultKey)? = nil,
        timeout: TimeInterval = 300
    ) async throws -> SealedBatchJob {
        try SealedCrypto.requirePlatform()
        let call = try self.call(timeout: timeout, resultKey)
        // Both paths start in the folder that the process is in now.
        let whole = try SealedPlace.whole(jobFile)
        let old = try replaces.map { ($0, try SealedPlace.whole($0)) }
        let place = try SealedPlace(jobFile, whole: whole)
        let record = try await call.create(place, SealedNewBatch(
            endpoint: endpoint, model: model, requests: requests, pool: pool, keepCustomIds: keepCustomIds,
            replaces: try old.map { try SealedPlace(ofJob: $0, whole: $1) }))
        return try job(place, of: record.batchId, resultKey)
    }

    /// Sends the stored body of a batch again, byte for byte, when the outcome of
    /// its create is not known.
    ///
    /// Nothing is sealed, and the sealing key is not looked at again. A job that
    /// is accepted already is given as it is. When the stored body is gone, the
    /// batch is looked for by its id instead.
    ///
    /// - Parameters:
    ///   - jobFile: Its path. A relative one starts in the folder that the
    ///     process is in when the call begins.
    ///   - resultKey: The job's result key, when it is kept elsewhere.
    ///   - timeout: Seconds within which another attempt may start, counted from
    ///     the first one. It neither stops the first one nor cuts short one
    ///     under way.
    public func create(
        jobFile: String, resultKey: (any ExternalResultKey)? = nil, timeout: TimeInterval = 300
    ) async throws -> SealedBatchJob {
        try SealedCrypto.requirePlatform()
        let call = try self.call(timeout: timeout, resultKey)
        let place = try SealedPlace(ofJob: jobFile, whole: try SealedPlace.whole(jobFile))
        return try job(place, of: try await call.resend(place).batchId, resultKey)
    }

    /// Opens a job file, which is checked to hold together. Nothing is sent.
    ///
    /// - Parameters:
    ///   - jobFile: Its path. A relative one starts in the folder that the
    ///     process is in when the call begins.
    ///   - resultKey: The job's result key, when it is kept elsewhere. It is
    ///     needed to open the answers.
    public func open(_ jobFile: String, resultKey: (any ExternalResultKey)? = nil) async throws -> SealedBatchJob {
        try SealedCrypto.requirePlatform()
        let place = try SealedPlace(ofJob: jobFile, whole: try SealedPlace.whole(jobFile))
        return try job(place, of: nil, resultKey)
    }

    /// The job as its file has it now. With `batchId` the file must still hold that batch.
    private func job(
        _ place: SealedPlace, of batchId: String?, _ resultKey: (any ExternalResultKey)?
    ) throws -> SealedBatchJob {
        let record = try machine.files.readJobFile(place, expected: batchId)
        return try SealedBatchJob(record, place, machine.files) { try call(timeout: $0, resultKey) }
    }

    private func call(timeout: TimeInterval, _ resultKey: (any ExternalResultKey)?) throws -> SealedCall {
        guard timeout >= 0 else { throw SealedBatchError.argument("timeout must be a number of seconds, 0 or more") }
        try Task.checkCancellation()
        let client = self.client
        return SealedCall(
            machine: machine, apiKey: client.apiKey, send: { try await client.sendSealed($0) }, timeout: timeout,
            resultKey: resultKey)
    }

    /// Nothing of the client is shown, since it holds an API key.
    public var description: String { "Batches" }
    /// The same as `description`.
    public var debugDescription: String { description }
    /// A mirror without children, since the client holds an API key.
    public var customMirror: Mirror { Mirror(self, children: []) }
}

extension TrustedRouter {
    /// Batches of requests, end-to-end encrypted unless you ask for an unsealed one.
    public var batches: Batches { Batches(self) }
}
