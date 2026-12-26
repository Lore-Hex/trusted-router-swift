import Foundation

/// Batches of requests.
///
/// The library encrypts a batch, request by request, on this device.
/// ``TrustedRouter/batches`` gives this value.
///
/// **The job file is the job.** For a result key that the library made, it holds
/// the key's private seed in the clear: whoever has the file can read the
/// answers, and without it nobody can. Both files of a job are readable by their
/// owner only. Let one program at a time work on a job file: nothing locks it.
public struct Batches: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    private let client: TrustedRouter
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

    /// Opens a job file, which is checked to hold together. Nothing is sent.
    ///
    /// - Parameters:
    ///   - jobFile: Its path. A relative one starts in the folder that the
    ///     process is in when the call begins.
    ///   - resultKey: The job's result key, when it is kept elsewhere. It is
    ///     needed to open answers, and for nothing else.
    public func open(_ jobFile: String, resultKey: (any ExternalResultKey)? = nil) async throws -> SealedBatchJob {
        try SealedCrypto.requirePlatform()
        let place = try SealedPlace(ofJob: jobFile, whole: try SealedPlace.whole(jobFile))
        return try job(place, try machine.files.readJobFile(place), resultKey)
    }

    private func job(
        _ place: SealedPlace, _ record: SealedJobRecord, _ resultKey: (any ExternalResultKey)?
    ) throws -> SealedBatchJob {
        try SealedBatchJob(record, place, machine.files) { try call(timeout: $0, resultKey) }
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
    /// Batches of requests, encrypted on this device.
    public var batches: Batches { Batches(self) }
}
