import Foundation

// What every call does with the two files of a job: the stored body is checked
// before it is used, and an acceptance is written down before the body goes.

extension SealedCall {
    /// The stored body, or nil when there is none. For a body that was sealed
    /// just now its hash is compared, without a second reading of the whole.
    func ownedBody(
        _ file: String, _ job: SealedJobRecord, digest: [UInt8]? = nil
    ) throws -> (body: [UInt8], info: SealedFileInfo)? {
        switch files.readRegularFile(file, limit: SealedLimits.body) {
        case .missing: return nil
        case .tooLarge, .unfit:
            throw SealedJobFileError("the stored body cannot be read", reason: "body_invalid", path: file)
        case .read(let body, let info):
            if let digest {
                guard try SealedCrypto.sha256(body) == digest else {
                    throw SealedJobFileError(
                        "the stored body differs from the bytes just sealed", reason: "body_mismatch", path: file)
                }
            } else {
                try checkStoredBody(body, job, file)
            }
            return (body, info)
        }
    }

    /// The stored body is this job's create: the header that it gives with the
    /// owner is the job's, and so is its encapsulation.
    private func checkStoredBody(_ raw: [UInt8], _ job: SealedJobRecord, _ file: String) throws {
        let header: [UInt8]
        let seal: SealBlock
        do {
            let body = try SealedCreateBody(parsing: raw)
            seal = body.seal
            header = try SealedHeader(
                suite: seal.suite, keyId: seal.keyId, endpoint: body.endpoint, model: body.model,
                count: body.requests.count, owner: try job.view().parsed.owner, sealId: seal.sealId,
                result: (seal.resultSuite, seal.resultPublic), pool: body.pool?.terms).encoded()
        } catch let error as SealedFormatError {
            throw SealedJobFileError(
                "the stored body is not a sealed create (\(error.reason)); it is not sent", reason: "body_invalid",
                path: file)
        }
        guard header == job.header, seal.enc == job.enc else {
            throw SealedJobFileError(
                "the stored body is another batch's create; it is not sent", reason: "body_mismatch", path: file)
        }
    }

    /// Removes the stored body while it is still the file that `original` was, and leaves anything else alone.
    func removeBody(_ file: String, _ job: SealedJobRecord, _ original: SealedFileInfo) throws {
        do {
            guard let held = try ownedBody(file, job), original.isSameFile(as: held.info) else { return }
            try files.removeCheckedFile(file, held.info)
        } catch let error as SealedJobFileError where error.reason != "body_changed" {
            // What is there is not this job's body.
        } catch let error as POSIXError where error.code == .ENOENT {
            // It is gone already.
        }
    }

    /// The job is accepted: the job file says so, and the stored body goes.
    /// What another program saved meanwhile counts too: a receipt that the file
    /// holds already stays.
    func accept(_ place: SealedPlace, _ job: SealedJobRecord, receipt: String?) throws -> SealedJobRecord {
        let original = try? SealedFileInfo(named: place.body)
        let (before, after) = try files.updateJobFile(place, batchId: job.batchId) { current in
            guard current.state != .accepted || (receipt != nil && current.receipt == nil) else { return nil }
            var accepted = current
            accepted.state = .accepted
            accepted.body = nil
            accepted.refusal = nil
            accepted.receipt = receipt ?? current.receipt
            return accepted
        }
        if before.body != nil, let original,
           try files.readJobFile(place, expected: job.batchId).state == .accepted {
            try removeBody(place.body, job, original)
        }
        return after
    }

    /// Opens with the job file's seed, or with the caller's key.
    func opener(_ job: SealedJobRecord) throws -> SealedOpen {
        switch job.holder {
        case .seed(let seed):
            return try SealedRecipient.opens(job.resultSuite, seed: seed)
        case .external(let name):
            guard let resultKey else {
                throw SealedJobFileError(
                    "the job's result key is kept elsewhere (\(name.string)); pass it as resultKey to open its answers",
                    reason: "result_key_missing")
            }
            return try SealedRecipient.opens(resultKey)
        }
    }
}
