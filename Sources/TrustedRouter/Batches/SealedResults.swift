import Foundation

// The checks of a finished job: 1 the signed summary, 2 one answer for every
// index, 3 each answer's signature, 4 each answer opens under the result key.
// They take the header, the encapsulation, the epoch and its result-signing key
// from the job file, and nothing from what is being checked.

enum SealedResults {
    /// Check 1. For a Pool job, `kept` names the run whose answer counts for every index.
    static func checkSummary(
        _ raw: [UInt8], _ view: SealedBatchView
    ) throws -> (summary: SealedBatchSummary, runs: [String]) {
        let value: SealedValue
        do {
            value = try SealedSchema.finalSummary.read(raw)
        } catch let error as SealedFormatError {
            throw SealedCheckError(check: 1, "summary_spelling", error.reason)
        }
        guard try value.checkedString("batch_id") == view.batchId else {
            throw SealedCheckError(check: 1, "summary_batch_id")
        }
        guard try value.checkedString("header_hash") == view.headerHash else {
            throw SealedCheckError(check: 1, "summary_header_hash")
        }
        guard try value.checkedString("epoch") == view.binding.epoch else {
            throw SealedCheckError(check: 1, "summary_epoch")
        }
        guard try value.checkedInteger("count") == Int64(view.count) else {
            throw SealedCheckError(check: 1, "summary_count")
        }
        let message = try SealedMessages.summary(view.batchId, raw)
        guard try view.binding.signs(message, try value.checkedBytes("sig")) else {
            throw SealedCheckError(check: 1, "summary_signature")
        }
        let runs: [String]
        do {
            runs = view.parsed.pool == nil
                ? [String](repeating: "", count: view.count)
                : try SealedForm.keptRuns(value["kept"], count: view.count)
        } catch let error as SealedFormatError {
            throw SealedCheckError(check: 1, "summary_kept", error.detail)
        }
        return (try summary(value, count: view.count), runs)
    }

    private static func summary(_ value: SealedValue, count: Int) throws -> SealedBatchSummary {
        guard let status = SealedBatchSummary.Status(rawValue: try value.checkedString("status")),
              let usage = value["usage"] else { throw SealedCheckError(check: 1, "summary_spelling") }
        return SealedBatchSummary(
            status: status, count: count,
            completed: try value.checkedInteger("completed"), failed: try value.checkedInteger("failed"),
            createdAt: try value.checkedInteger("created_at"),
            finalizedAt: try value.checkedInteger("finalized_at"), endedAt: try value.checkedInteger("ended_at"),
            usage: SealedBatchUsage(
                promptTokens: try usage.checkedInteger("prompt_tokens"),
                completionTokens: try usage.checkedInteger("completion_tokens"),
                costMicrodollars: try usage.checkedInteger("cost_microdollars"),
                isByok: usage["is_byok"]?.bool == true))
    }

    private static func place(_ answer: SealedReturnedAnswer, _ view: SealedBatchView) -> SealedMessages.Place {
        SealedMessages.Place(
            batchId: view.batchId, headerHash: view.headerHash, index: Int(clamping: answer.index),
            count: view.count, run: answer.run)
    }

    /// Check 3 of one answer: its run, then its encapsulation's length, then its signature.
    private static func checkSigned(_ answer: SealedReturnedAnswer, _ view: SealedBatchView, runFits: Bool) throws {
        let index = Int(clamping: answer.index)
        guard runFits else { throw SealedCheckError(check: 3, "answer_run", index: index) }
        guard answer.enc.count == view.parsed.resultSuite.encapsulation else {
            throw SealedCheckError(check: 3, "answer_enc_length", index: index)
        }
        let message = try SealedMessages.answer(place(answer, view), enc: answer.enc, ciphertext: answer.ciphertext)
        guard try view.binding.signs(message, answer.sig) else {
            throw SealedCheckError(check: 3, "answer_signature", index: index)
        }
    }

    /// Checks 1 to 3 over the whole set. Nothing is opened. The answers come back in index order.
    static func check(
        summary raw: [UInt8], answers: [SealedReturnedAnswer], _ view: SealedBatchView
    ) throws -> (summary: SealedBatchSummary, answers: [SealedReturnedAnswer]) {
        let checked = try checkSummary(raw, view)
        let sorted = answers.sorted { $0.index < $1.index }
        guard sorted.count == view.count,
              zip(sorted, 0..<Int64(view.count)).allSatisfy({ $0.index == $1 }) else {
            throw SealedCheckError(check: 2, "answer_set", "not exactly one answer for every index")
        }
        for answer in answers {
            try Task.checkCancellation()
            try checkSigned(answer, view, runFits: answer.run == checked.runs[Int(answer.index)])
        }
        return (checked.summary, sorted)
    }

    /// Check 4. What a result key of the caller's throws comes before it.
    static func open(
        _ answer: SealedReturnedAnswer, _ view: SealedBatchView, _ open: SealedOpen
    ) async throws -> [UInt8] {
        let message = try await open(answer.enc)
        do {
            return try message(try SealedMessages.answerInfo(place(answer, view)), answer.ciphertext)
        } catch is SealedFormatError {
            throw SealedCheckError(check: 4, "answer_open", index: Int(clamping: answer.index))
        }
    }

    /// One answer on its own, as evidence that the batch was accepted. Without
    /// a summary a Pool job's own run is the one that its signature must bind.
    static func checkSingle(_ answer: SealedReturnedAnswer, _ view: SealedBatchView) throws {
        guard answer.index < Int64(view.count) else {
            throw SealedCheckError(check: 2, "answer_index", index: Int(clamping: answer.index))
        }
        try checkSigned(answer, view, runFits: answer.run.isEmpty != SealedForm.isPoolBatch(view.batchId))
    }
}
