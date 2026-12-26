import Foundation

// Evidence from an answer of the gateway: what the epoch of the batch signed.
// It never decides on a retry, on the job's state, or that requests may be
// sealed again. The caller supplies the ids and the key from its own checked
// header and key document; none of them is ever taken from what is checked.

/// What a signature of the epoch has to be about.
struct SealedBinding: Sendable, Equatable {
    var batchId: String
    var headerHash: String
    var epoch: String
    /// The epoch's Ed25519 key, 32 bytes.
    var signingKey: [UInt8]

    func check() throws {
        _ = try SealedForm.batchId(batchId)
        _ = try SealedForm.hex(headerHash, "header hash", digits: 64)
        _ = try SealedForm.hex(epoch, "epoch", digits: 32)
        guard signingKey.count == 32 else {
            throw SealedFormatError.invalidValue("the result-signing key is 32 bytes")
        }
    }

    func signs(_ message: [UInt8], _ signature: [UInt8]) throws -> Bool {
        try SealedCrypto.ed25519(signature, signs: message, key: signingKey)
    }
}

/// One batch as the client holds it.
struct SealedBatchView: Sendable {
    let binding: SealedBinding
    let header: [UInt8]
    let enc: [UInt8]
    let parsed: SealedHeader

    var batchId: String { binding.batchId }
    var headerHash: String { binding.headerHash }
    var count: Int { parsed.count }

    init(header: [UInt8], enc: [UInt8], epoch: String, signingKey: [UInt8]) throws {
        parsed = try SealedHeader(parsing: header)
        binding = SealedBinding(
            batchId: try SealedMessages.batchId(header: header, enc: enc),
            headerHash: SealedBytes.hex(try SealedCrypto.sha256(header)), epoch: epoch, signingKey: signingKey)
        self.header = header
        self.enc = enc
        try binding.check()
    }
}

/// The first step of opening a single-shot message, from its encapsulation. With
/// a result key of the caller's it runs the caller's own code. So what it throws
/// goes out as it is, and it is called outside every `catch` of this library.
typealias SealedOpen = @Sendable (_ enc: [UInt8]) async throws -> SealedOpenMessage

/// The second step: the message under its `info`, with empty additional data.
/// What it throws is this library's: a ``SealedFormatError`` when it does not open.
typealias SealedOpenMessage = @Sendable (_ info: [UInt8], _ ciphertext: [UInt8]) throws -> [UInt8]

/// What a create's answer proves.
enum SealedReply {
    /// The receipt, in base64 as the job file holds it.
    case receipt(String)
    /// One holder of the epoch refused the body. The refusal is in base64 as
    /// the job file holds it. It says nothing about whether the batch exists.
    case refusal(reason: String, encoded: String)
    case detail(SignedDetail)
    /// An error that nothing signs, by its code.
    case unsigned(String)

    /// A validation error's detail whose signature verified. It is shown only
    /// when it opens under the result key as well.
    struct SignedDetail: Sendable {
        let enc: [UInt8]
        fileprivate let info: [UInt8]
        fileprivate let ciphertext: [UInt8]
        fileprivate let count: Int

        /// `open` is what a `SealedOpen` gives for this `enc`.
        func open(_ open: SealedOpenMessage) throws -> SealedAnswers.Detail {
            let plaintext: [UInt8]
            do {
                plaintext = try open(info, ciphertext)
            } catch is SealedFormatError {
                throw SealedFormatError("detail_open", "the detail does not open")
            }
            do {
                return try SealedAnswers.detailPlaintext(plaintext, count: count)
            } catch let error as SealedFormatError {
                throw SealedFormatError("detail_plaintext", error.reason)
            }
        }
    }

    /// The epoch's receipt over the batch id and the header hash.
    static func storedReceipt(_ expected: SealedBinding, _ receipt: String) throws -> String {
        try expected.check()
        let signature = try SealedForm.base64(receipt, "receipt")
        let message = try SealedMessages.receipt(expected.batchId, expected.headerHash)
        guard try expected.signs(message, signature) else {
            throw SealedFormatError("receipt_signature", "the receipt does not verify")
        }
        return receipt
    }

    /// The receipt in a batch object: a create's reply, a read of a running job, a receipt handed on.
    static func batchObject(_ expected: SealedBinding, _ document: SealedValue) throws -> String {
        let seal = try SealedSchema.apiSeal.read(try SealedAnswers.seal(document, batchId: expected.batchId))
        guard try seal.checkedString("header_hash") == expected.headerHash else {
            throw SealedFormatError("receipt_header_hash", "the seal object names another header")
        }
        guard try seal.checkedString("epoch") == expected.epoch else {
            throw SealedFormatError("receipt_epoch", "the seal object names another epoch")
        }
        return try storedReceipt(expected, try seal.checkedString("receipt"))
    }

    /// The reason in a signed refusal, from its bytes in their one spelling.
    static func refusalReason(_ expected: SealedBinding, _ raw: [UInt8]) throws -> String {
        try expected.check()
        let value = try SealedSchema.signedRefusal.read(raw)
        guard try value.checkedString("batch_id") == expected.batchId else {
            throw SealedFormatError("refusal_batch_id", "the refusal names another batch")
        }
        guard try value.checkedString("epoch") == expected.epoch else {
            throw SealedFormatError("refusal_epoch", "the refusal names another epoch")
        }
        let reason = try value.checkedString("reason")
        let message = try SealedMessages.refusal(expected.batchId, expected.headerHash, reason: reason)
        guard try expected.signs(message, try value.checkedBytes("sig")) else {
            throw SealedFormatError("refusal_signature", "the refusal does not verify")
        }
        return reason
    }

    /// The same for a refusal as a job file holds it.
    static func storedRefusal(_ expected: SealedBinding, _ encoded: String) throws -> String {
        try refusalReason(expected, try SealedForm.base64(encoded, "refusal"))
    }

    /// A validation error's detail in its one spelling.
    static func detail(_ view: SealedBatchView, _ raw: [UInt8]) throws -> SignedDetail {
        let value = try SealedSchema.sealedDetail.read(raw)
        let enc = try value.checkedBytes("enc")
        let ciphertext = try value.checkedBytes("ciphertext")
        guard enc.count == view.parsed.resultSuite.encapsulation else {
            throw SealedFormatError("detail_enc_length", "the detail's enc is not the result suite's")
        }
        let message = try SealedMessages.detail(view.batchId, view.headerHash, enc: enc, ciphertext: ciphertext)
        guard try view.binding.signs(message, try value.checkedBytes("sig")) else {
            throw SealedFormatError("detail_signature", "the detail does not verify")
        }
        return SignedDetail(
            enc: enc, info: try SealedMessages.detailInfo(view.batchId, view.headerHash), ciphertext: ciphertext,
            count: view.count)
    }

    /// The reply to a create. It can be a batch object of 64 KiB, or a receipt
    /// that was handed on, which has no `status` and at most 4 KiB.
    private static func batchObject(_ data: [UInt8]) throws -> SealedValue {
        let body = try SealedAnswers.read(data, limit: SealedLimits.createReply, "create reply")
        guard data.count <= SealedLimits.handedOn || body["status"] != nil else {
            throw SealedFormatError("too_large", "a handed-on answer exceeds 4096 bytes")
        }
        return body
    }

    /// What the answer to a create proves.
    static func read(_ view: SealedBatchView, status: Int, _ data: [UInt8]) throws -> SealedReply {
        switch status {
        case 200, 202:
            return .receipt(try batchObject(view.binding, try batchObject(data)))
        case 409:
            let refusal = try SealedAnswers.refusal(data)
            return .refusal(reason: try refusalReason(view.binding, refusal), encoded: SealedBytes.base64(refusal))
        case 400:
            let answer = try SealedAnswers.read(data, limit: SealedLimits.rejectedAnswer, "answer")
            guard let code = SealedAnswers.errorCode(answer), !code.isEmpty else {
                throw SealedFormatError.invalidValue("an error without a code")
            }
            guard code == "sealed_request_rejected" else { return .unsigned(code) }
            return .detail(try detail(view, try SealedAnswers.detail(data)))
        default:
            throw SealedFormatError.invalidValue("not a reply that carries evidence")
        }
    }
}
