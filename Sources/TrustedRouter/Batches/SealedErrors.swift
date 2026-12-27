import Foundation

// Errors of the encrypted batch client.
//
// Every error carries `reason`, a short stable word for the rule or the answer
// that stopped the call, and a message in plain words. Neither ever holds a
// result key's seed, a shared secret, an API key, a request or an opened
// answer. One error holds private text of another kind:
// SealedRequestRejectedError carries the rule and the message that the gateway
// sealed to this client about a request that is not valid, and they can quote
// from that request (its `custom_id`, for one).
//
// These errors are a family of their own, under SealedBatchError. They are not
// TrustedRouterError. A job file or a body that cannot be read is a
// SealedJobFileError. A call can also throw what is not about the batch:
// CancellationError when its task was cancelled, POSIXError for a file that the
// system cannot write or a folder that it cannot find, and what the caller's own
// result key throws.

/// What a read found of the batch that a job made with `replaces` replaces.
public struct ReplacedBatch: Sendable, Equatable {
    /// What was found of the earlier batch.
    public enum Evidence: String, Sendable {
        /// A signed receipt.
        case receipt
        /// A signed final summary.
        case summary
        /// A signed answer.
        case answer
    }

    /// The earlier batch's id.
    public let batchId: String
    /// Its job file, as `replaces` named it.
    public let jobFile: String
    /// Something that its epoch signed was found, so that batch was accepted.
    /// False settles nothing.
    public let accepted: Bool
    /// Its job file is still there. That batch's answers open with the result
    /// key that this file was made with, and with no other.
    public let jobFileFound: Bool
    /// What was found, when something was.
    public let evidence: Evidence?
}

/// Base of the errors about an encrypted batch, its key and its files.
public class SealedBatchError: Error, LocalizedError, CustomStringConvertible, @unchecked Sendable {
    /// Explanation in plain words. It never holds a key or an answer. That of a
    /// ``SealedRequestRejectedError`` can quote the request, so log `reason` alone.
    public internal(set) var message: String
    /// A short stable word for the rule or the answer that stopped the call.
    public let reason: String
    /// For a job made with `replaces`, what the call found of the batch that it replaces.
    public internal(set) var replaced: ReplacedBatch?

    init(message: String, reason: String) {
        self.message = message
        self.reason = reason
    }

    /// Something that the caller gave does not fit the call.
    static func argument(_ message: String) -> SealedBatchError {
        SealedBatchError(message: message, reason: "invalid_argument")
    }

    /// The `message`, which can quote a request that the gateway rejected.
    public var errorDescription: String? { message }
    /// The `message`, which can quote a request that the gateway rejected.
    public var description: String { message }
}

/// Bytes that are not in their form, or a value that a format cannot hold.
public class SealedFormatError: SealedBatchError, @unchecked Sendable {
    /// Which rule was broken, in a few words. It names places, never their content.
    public let detail: String
    /// The position of the request or answer concerned, when there is one.
    public let index: Int?

    init(_ reason: String, _ detail: String = "", index: Int? = nil) {
        self.detail = detail
        self.index = index
        super.init(message: detail.isEmpty ? reason : "\(reason): \(detail)", reason: reason)
    }

    static func invalidValue(_ detail: String) -> SealedFormatError {
        SealedFormatError("invalid_value", detail)
    }
}

/// One of the checks of a finished job refused what came back.
public final class SealedCheckError: SealedFormatError, @unchecked Sendable {
    /// The number of the check: 1 the signed summary, 2 one answer for every
    /// index, 3 each answer's signature, 4 each answer opens under the result key.
    public let check: Int

    init(check: Int, _ reason: String, _ detail: String = "", index: Int? = nil) {
        self.check = check
        super.init(reason, detail, index: index)
    }
}

/// This library or this platform cannot do what a suite needs: the X-Wing
/// suite, which needs ML-KEM-768, or any suite where CryptoKit is missing.
public final class SealedCryptoUnavailableError: SealedBatchError, @unchecked Sendable {
    static func platform() -> SealedCryptoUnavailableError {
        SealedCryptoUnavailableError(
            message: "Encrypted batches need CryptoKit, which this platform does not have. Nothing was read or sent.",
            reason: "crypto_unavailable")
    }

    static func xwing() -> SealedCryptoUnavailableError {
        SealedCryptoUnavailableError(
            message: "the X-Wing suite needs ML-KEM-768, which this version of the library does not carry; the X25519 "
                + "suite works here, and the Python and Go clients open an X-Wing job",
            reason: "xwing_unavailable")
    }
}

/// The sealing key could not be got or checked: nothing was sealed, no batch was
/// sent, and neither file was published. An empty temporary file can stay when it
/// cannot be removed.
public final class SealingKeyError: SealedBatchError, @unchecked Sendable {
    /// The step of the check that refused: 1 the answer that carries the key,
    /// 2 the attestation token, 3 the token's binding to the key document,
    /// 4 the signed custody list, 5 the image on that list, 6 the time left to
    /// seal and a suite this client has.
    public let step: Int

    init(step: Int, _ reason: String, _ text: String) {
        self.step = step
        super.init(message: "sealing key check \(step) refused (\(reason)): \(text)", reason: reason)
    }
}

/// The job file or its body stopped the call: it is missing, its name is taken,
/// another program changed it, it cannot be read, or it does not hold together (a
/// seed that does not give its public key, among others). Keep both files: that
/// one cannot be read may only be the access rights.
public final class SealedJobFileError: SealedBatchError, @unchecked Sendable {
    /// The file concerned, when it is known.
    public let path: String?

    init(_ message: String, reason: String, path: String? = nil) {
        self.path = path
        super.init(message: message, reason: reason)
    }
}

/// What is known after a create that did not end accepted.
public enum SealedCreateOutcome: String, Sendable {
    /// The batch may exist and may be running.
    case uncertain
    /// An instance that holds the key refused the body, under its signature.
    /// The batch may exist all the same.
    case refused
    /// The gateway found a request not valid, under its signature.
    case rejected
    /// The gateway said that a request was not valid, but its answer could not be checked.
    case unchecked
    /// The gateway does not take encrypted batches from this account, as it
    /// said to the first attempt of a new create.
    case notTaken = "not_taken"
    /// A 410 answer; see `reason`.
    case gone
    /// Any other answer after which the SDK does not send again, or something
    /// here that keeps it from sending. The message says whether the same bytes
    /// can go later, once that is put right.
    case stopped
}

/// An encrypted create that did not end accepted. The library leaves the job
/// file where it is.
public class SealedCreateError: SealedBatchError, @unchecked Sendable {
    /// What is known of the batch.
    public let outcome: SealedCreateOutcome
    /// The job file, when one was written.
    public let jobFile: String?
    /// The status of the answer that ended the call, when there was one.
    public let statusCode: Int?
    /// What the gateway's answer was about, when it named the `model`, the
    /// `pool` or one of its terms (`pool.on_deadline`, say).
    public let param: String?

    init(
        _ message: String, reason: String, outcome: SealedCreateOutcome, jobFile: String?,
        statusCode: Int? = nil, param: String? = nil
    ) {
        self.outcome = outcome
        self.jobFile = jobFile
        self.statusCode = statusCode
        self.param = param
        super.init(message: message, reason: reason)
    }
}

/// The outcome of the create is not known: the batch may exist.
public final class SealedCreateUncertainError: SealedCreateError, @unchecked Sendable {
    init(_ message: String, reason: String, jobFile: String?, statusCode: Int? = nil, param: String? = nil) {
        super.init(
            message, reason: reason, outcome: .uncertain, jobFile: jobFile, statusCode: statusCode, param: param)
    }
}

/// A signed refusal verified, and a read by the batch id found nothing that the
/// epoch signed. The batch may exist all the same.
public final class SealedCreateRefusedError: SealedCreateError, @unchecked Sendable {
    /// Why the gateway refused: `seal_window_closed` or `hard_end_beyond_epoch`.
    public let refusalReason: String

    init(_ message: String, refusalReason: String, jobFile: String?, statusCode: Int) {
        self.refusalReason = refusalReason
        super.init(
            message, reason: "sealing_key_expired", outcome: .refused, jobFile: jobFile, statusCode: statusCode)
    }
}

/// The gateway found a request not valid, and said which under the epoch's
/// signature, sealed to the result key. `rule` and `detailMessage` are for
/// people to read. Nothing should be decided by them.
public final class SealedRequestRejectedError: SealedCreateError, @unchecked Sendable {
    /// The request's position, from 0.
    public let index: Int
    /// A short word for the rule that the request broke.
    public let rule: String
    /// The gateway's text about the request. It can quote from the request.
    public let detailMessage: String

    init(_ message: String, index: Int, rule: String, detailMessage: String, jobFile: String?) {
        self.index = index
        self.rule = rule
        self.detailMessage = detailMessage
        super.init(
            message, reason: "sealed_request_rejected", outcome: .rejected, jobFile: jobFile, statusCode: 400)
    }
}

/// The gateway does not take encrypted batches from this account: it answered
/// the `seal` block in the first attempt of a new create as it answers an
/// unknown field. If the body may have been sent before, the same answer settles
/// nothing: that is a ``SealedCreateUncertainError``.
public final class SealedBatchesNotTakenError: SealedCreateError, @unchecked Sendable {
    init(_ message: String, reason: String, jobFile: String?, statusCode: Int? = nil) {
        super.init(message, reason: reason, outcome: .notTaken, jobFile: jobFile, statusCode: statusCode)
    }
}

/// What a read that gave no batch or no results ended with.
public enum SealedReadOutcome: String, Sendable {
    /// The batch was deleted.
    case deleted
    /// The time for reading is over.
    case expired
    /// The gateway lost the key of the batch before it ended.
    case keyLost = "key_lost"
    /// The gateway says that it has no such batch, which nothing signs.
    case notFound = "not_found"
    /// The batch has not finished.
    case notFinished = "not_finished"
    /// The gateway that answered is older than the batch's format.
    case formatOld = "format_old"
    /// The gateway cannot read the batch now.
    case unavailable
    /// The time allowed for the call ended.
    case timeout
    /// Any other answer after which the SDK does not ask again.
    case stopped
}

/// An encrypted batch could not be read, or it has not finished.
///
/// HTTP 410 with `batch_expired` means that the time for reading is over: it
/// ends 28 days after `endedAt`, or 25 for a Pool order. The status `expired`
/// says how a job ended. It does not by itself end the time for reading.
///
/// For HTTP 410 with `sealing_key_lost`, keep the local files private and
/// contact support with the batch id to request a refund.
public final class SealedBatchReadError: SealedBatchError, @unchecked Sendable {
    /// What the read ended with.
    public let outcome: SealedReadOutcome
    /// The status of the answer that ended the call, when there was one.
    public let statusCode: Int?
    /// True on a read's 404 when the job file holds the epoch's signed receipt:
    /// the batch was accepted, and storage may have removed it since.
    public let proofOfAcceptance: Bool

    init(
        _ message: String, reason: String, outcome: SealedReadOutcome, statusCode: Int? = nil,
        proofOfAcceptance: Bool = false
    ) {
        self.outcome = outcome
        self.statusCode = statusCode
        self.proofOfAcceptance = proofOfAcceptance
        super.init(message: message, reason: reason)
    }
}
