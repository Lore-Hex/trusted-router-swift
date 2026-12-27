import Foundation

// A create, from the look at the files' names to the send. Everything that can
// wait or fail for other reasons comes first: the names, the result key, the
// requests in their form and their size, and the body's file under a temporary
// name. From the final decision on the sealing key to the first send nothing
// waits, and nothing is sent before both files are on the disk.

/// What a new batch is made of.
struct SealedNewBatch: Sendable, ContentNotShown {
    let endpoint: String
    let model: String
    let requests: [BatchRequest]
    let pool: BatchPool?
    let keepCustomIds: Bool
    /// The job whose requests these are, sealed again on the caller's word.
    let replaces: SealedPlace?
}

extension SealedCall {
    /// SHA-256, in hexadecimal, of the API key that a batch belongs to and goes with.
    private func owner() throws -> String {
        guard let apiKey, !apiKey.isEmpty else {
            throw SealedFormatError("api_key_missing", "a sealed batch needs the API key it belongs to")
        }
        guard apiKey.utf8.allSatisfy({ 0x21...0x7E ~= $0 }) else {
            throw SealedFormatError(
                "api_key_invalid", "the API key holds white space or a character a header cannot carry")
        }
        return SealedBytes.hex(try SealedCrypto.sha256(Array(apiKey.utf8)))
    }

    // MARK: - A new batch

    /// Gets and checks the sealing key, makes the result key, seals, writes the
    /// body file and the job file, sends the create, and settles its outcome.
    func create(_ place: SealedPlace, _ batch: SealedNewBatch) async throws -> SealedJobRecord {
        let owner = try self.owner()
        let endpoint = try SealedForm.text(batch.endpoint, "endpoint", limit: SealedLimits.endpoint)
        let model = try SealedForm.text(batch.model, "model", limit: SealedLimits.model)
        let pool = try batch.pool.map { try SealedPoolAsSent($0) }
        try requireFree(place)
        let replaced = try batch.replaces.map { try replacesRecord($0) }
        let resultKey = try newResultKey()
        let items = try Self.items(batch.requests)
        let sealId = try machine.draws.sealId()
        let frameFor = { (suite: SealedSuite, keyId: String) in
            try SealedCreateFrame(
                SealedHeader(
                    suite: suite, keyId: keyId, endpoint: endpoint, model: model, count: items.count, owner: owner,
                    sealId: sealId, result: (resultKey.suite, resultKey.publicHalf), pool: pool?.terms),
                pool: pool)
        }
        // Every key id has one length, so the size is known before the key is.
        let fitting = try frameFor(.x25519, String(repeating: "0", count: 32)).fitting(items.map { $0?.count ?? .max })
        guard fitting == items.count else {
            throw SealedFormatError(
                "create_too_large", "the sealed body would exceed the create's 10 MiB; the first \(fitting) of the "
                    + "\(items.count) requests fit")
        }
        let plaintexts = items.compactMap { $0 }

        let written = try SealedFiles.NewFile(files, place.body, shown: place.body)
        defer { written.discard() }
        let (key, frame, begun) = try await decidedKey(frameFor)
        var sender = begun
        let sealed = try frame.body(enc: sender.enc) { index in
            try sender.seal(plaintexts[index], aad: SealedMessages.item(index))
        }
        let job = SealedJobRecord(
            batchId: sealed.batchId, endpoint: endpoint, model: model, count: items.count, header: frame.info,
            enc: sender.enc, resultSuite: resultKey.suite, resultPublic: resultKey.publicHalf,
            holder: resultKey.holder,
            epoch: SealedJobRecord.Epoch(
                id: key.epoch.epochId, resultSigningKey: key.epoch.resultSigningKey,
                sealNotAfter: key.epoch.sealNotAfter, openNotAfter: key.epoch.openNotAfter),
            evidence: key.evidence, state: .sealed, body: SealedText(SealedPlace.bodyName(place.file)), receipt: nil,
            refusal: nil, replaces: replaced,
            customIds: batch.keepCustomIds ? batch.requests.map { SealedText($0.customId) } : nil)
        let encoded = try job.checkedBytes()
        let original = try written.write(sealed.body)
        if let old = batch.replaces, let replaced { try requireReplaceable(old, replaced) }
        try written.publish()
        try publishJobFile(place, job, encoded, original)
        let body = try storedAsSealed(place, job, body: sealed.body, original, encoded)
        return try await sendCreate(place, job, body, isNew: true)
    }

    /// Writes the job file beside its body, which has its name already, and
    /// makes sure that both names outlast a crash.
    private func publishJobFile(
        _ place: SealedPlace, _ job: SealedJobRecord, _ encoded: [UInt8], _ original: SealedFileInfo
    ) throws {
        // The body's name is synced before the job file gets its own. When that
        // fails, the job file is written all the same: the two together are a
        // job, and a body alone is of no use.
        let unsynced = files.syncFolder(of: place.body)
        do {
            try files.writeNewJobFile(place, encoded)
        } catch {
            // The body goes only when its job file did not get its name. With
            // it the two are a job, which a later create(jobFile:) sends.
            if !holds(place.file, encoded) { try removeBody(place.body, job, original) }
            throw error
        }
        try requireSynced(unsynced ?? files.syncFolder(of: place.file), place, "The batch was not sent")
    }

    /// Both files, read back from the disk: what is sent is what is there.
    private func storedAsSealed(
        _ place: SealedPlace, _ job: SealedJobRecord, body: [UInt8], _ original: SealedFileInfo, _ encoded: [UInt8]
    ) throws -> [UInt8] {
        guard let stored = try ownedBody(place.body, job, digest: try SealedCrypto.sha256(body)) else {
            throw SealedJobFileError("the body just sealed is gone", reason: "body_missing", path: place.body)
        }
        guard original.isSameFile(as: stored.info) else {
            throw SealedJobFileError("the body just sealed was replaced", reason: "body_changed", path: place.body)
        }
        guard holds(place.file, encoded) else {
            throw SealedJobFileError(
                "the job file changed before the first send", reason: "job_file_changed", path: place.given)
        }
        return stored.body
    }

    /// Nothing has either of the two names.
    private func requireFree(_ place: SealedPlace) throws {
        for taken in [place.file, place.body] {
            guard let info = try? SealedFileInfo(named: taken) else { continue }
            guard !info.isRegular || info.size > 0 else { throw place.emptyFile(taken) }
            throw SealedJobFileError(
                "\(SealedPlace.lastName(taken)) exists already; a new batch needs new files (to send a stored body "
                    + "again, pass the job file alone)",
                reason: "job_file_exists", path: taken == place.file ? place.given : taken)
        }
    }

    /// The file holds exactly these bytes.
    private func holds(_ file: String, _ data: [UInt8]) -> Bool {
        guard case .read(let read, _) = files.readRegularFile(file, limit: data.count) else { return false }
        return read == data
    }

    /// No batch is sent while a crash could still take the job's files away:
    /// without the job file nothing opens what comes back. `failure` is what
    /// syncing their folder gave.
    private func requireSynced(_ failure: POSIXError?, _ place: SealedPlace, _ sent: String) throws {
        guard let failure else { return }
        throw SealedCreateError(
            "the folder of the job file could not be synced (POSIXError \(failure.code.rawValue)), so its files might "
                + "not outlast a crash. \(sent). The job file and the stored body are kept: once the folder can be "
                + "synced, create(jobFile:) sends the same bytes",
            reason: "folder_not_synced", outcome: .stopped, jobFile: place.given)
    }

    // MARK: - What is sealed, and to whom

    /// Each request as it is sealed. One that is longer than any batch has none.
    private static func items(_ requests: [BatchRequest]) throws -> [[UInt8]?] {
        guard !requests.isEmpty else {
            throw SealedFormatError("invalid_request", "a batch needs at least one request")
        }
        guard requests.count <= SealedLimits.requests else {
            throw SealedFormatError("invalid_request", "more than \(SealedLimits.requests) requests")
        }
        return try requests.enumerated().map { index, request in try request.bytes(at: index) }
    }

    /// The result key that a create seals to: made from a new seed, or the
    /// caller's, whose members are read once.
    private func newResultKey() throws -> (suite: SealedSuite, publicHalf: [UInt8], holder: SealedJobRecord.Holder) {
        guard let resultKey else {
            let seed = try machine.draws.resultSeed()
            return (.x25519, try SealedRecipient.publicHalf(.x25519, seed: seed), .seed(seed))
        }
        let (publicHalf, name) = (Array(resultKey.publicKey), resultKey.name)
        let suite = try SealedSuite.named(resultKey.suite)
        try SealedRecipient.checkPublicHalf(suite, publicHalf)
        guard !name.isEmpty else { throw SealedBatchError.argument("the result key needs a name") }
        return (suite, publicHalf, .external(SealedText(name)))
    }

    /// `GET /sealing-key` and the check of the answer.
    private func checkedKey() async throws -> CheckedSealingKey {
        let received = try await send(SealedRequest(
            path: "/sealing-key", isAnonymous: true, limit: SealedLimits.envelope))
        let got: String
        switch received {
        case .answer(let answer) where answer.status == 200:
            return try await machine.checker.check(answer.body, now: machine.clock(), suites: [.x25519])
        case .answer(let answer):
            got = "status \(answer.status)"
        case .nothing(_, undecoded: true):
            throw SealingKeyError(step: 1, "invalid_envelope", "the answer does not decode")
        case .nothing(let failure, _):
            got = "no answer (\(failure))"
        }
        throw SealingKeyError(
            step: 1, "sealing_key_unavailable",
            "the sealing key could not be fetched: \(got); nothing was sealed")
    }

    /// The key step, then the final decision to seal with its key and the
    /// encapsulation to it, in one piece. When the decision fails, because the
    /// evidence expired or was superseded since it was checked, the key step
    /// runs once more, and only once. Two lists that differ at one time end the
    /// call: a new fetch may see only one side of a disagreement that is known.
    private func decidedKey(
        _ frameFor: (SealedSuite, String) throws -> SealedCreateFrame
    ) async throws -> (key: CheckedSealingKey, frame: SealedCreateFrame, sender: SealedSender) {
        var isAgain = false
        while true {
            let key = try await checkedKey()
            let frame = try frameFor(key.suite, key.keyId)
            do {
                let sender = try machine.checker.decide(key, clock: machine.clock) {
                    try newSender(to: key, info: frame.info)
                }
                return (key, frame, sender)
            } catch let error as SealingKeyError where !isAgain && error.reason != "custody_list_conflict" {
                isAgain = true
            }
        }
    }

    private func newSender(to key: CheckedSealingKey, info: [UInt8]) throws -> SealedSender {
        do {
            return try machine.draws.sender(key.publicKey, info)
        } catch is SealedCryptoFailure {
            throw SealingKeyError(
                step: 6, "public_key_unusable", "the suite cannot seal to the preferred epoch's key")
        }
    }

    // MARK: - The job that a new one replaces

    /// What a new job keeps of the one that it replaces, whose path it records as the caller spelled it.
    private func replacesRecord(_ place: SealedPlace) throws -> SealedJobRecord.Replaces {
        let old = try files.readJobFile(place)
        guard old.state != .accepted else {
            throw SealedJobFileError(
                "the job to replace was accepted already, so that batch exists: `replaces` names only a job whose "
                    + "acceptance is not known. To run its requests again all the same, create a new job without "
                    + "`replaces` (both batches may then be charged)",
                reason: "already_accepted", path: place.given)
        }
        return SealedJobRecord.Replaces(
            batchId: old.batchId, header: old.header, enc: old.enc, epochId: old.epoch.id,
            resultSigningKey: old.epoch.resultSigningKey, jobFile: SealedText(place.given))
    }

    /// The job that `replaces` names, read once more when everything is
    /// prepared and nothing is published or sent: another call can have sent
    /// that job meanwhile. This makes the window smaller. Another process can
    /// still send it between this reading and the send.
    private func requireReplaceable(_ place: SealedPlace, _ before: SealedJobRecord.Replaces) throws {
        let now = try replacesRecord(place)
        guard now.batchId == before.batchId, now.epochId == before.epochId,
              now.resultSigningKey == before.resultSigningKey else {
            throw SealedJobFileError(
                "the job to replace changed while this one was prepared; the new job was never published or sent",
                reason: "job_file_changed", path: place.given)
        }
    }

    // MARK: - The same bytes again

    /// A create whose outcome is not known, sent again from the stored body,
    /// byte for byte. Without that body the batch is read by its id instead.
    func resend(_ place: SealedPlace) async throws -> SealedJobRecord {
        let job = try files.readJobFile(place)
        guard job.state != .accepted else { return job }
        let view = try job.view()
        guard try owner() == view.parsed.owner else {
            throw SealedCreateError(
                "this job was sealed for another API key; the gateway takes it from that key only",
                reason: "owner_mismatch", outcome: .stopped, jobFile: place.given)
        }
        if job.body != nil, let stored = try ownedBody(place.body, job) {
            // The create that wrote the files may have ended before it synced their names.
            try requireSynced(files.syncFolder(of: place.file), place, "This call sent nothing")
            return try await sendCreate(place, job, stored.body, isNew: false)
        }
        if let found = try Self.proof(in: try await read(view), view) {
            return try accept(place, job, receipt: found.receipt)
        }
        throw SealedCreateUncertainError(
            "the stored body is gone, so the create cannot be sent again; a read of the batch by its id found nothing "
                + "that the epoch signed. The batch may exist all the same: refresh the job to see what the gateway "
                + "says of it",
            reason: "body_missing", jobFile: place.given)
    }
}

extension BatchRequest {
    /// The request as a batch holds it, or nil for one that is longer than any batch.
    func bytes(at index: Int) throws -> [UInt8]? {
        switch item {
        case .json(let bytes): return bytes
        case .refused(.tooLong): return nil
        case .refused(.notJSON): throw SealedFormatError("invalid_request", "a request that is not JSON", index: index)
        case .refused(.tooDeep):
            throw SealedFormatError(
                "invalid_request", "a request with more than \(SealedJSON.maxDepth) objects and lists around a value",
                index: index)
        }
    }
}

extension SealedPoolAsSent {
    init(_ pool: BatchPool) throws {
        try self.init(
            maxPrice: pool.maxPrice, finishWithin: pool.finishWithin, onDeadline: pool.onDeadline,
            minPrivacy: pool.minPrivacy)
    }
}
