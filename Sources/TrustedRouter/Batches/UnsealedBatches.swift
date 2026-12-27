import Foundation

// Batches that the library does not encrypt. They go and come like the client's
// other calls, and need no platform cryptography and no file.

extension Batches {
    /// Makes a batch that is not encrypted on this device. No job file is written.
    ///
    /// The create goes through the client's ordinary connection. The library adds
    /// no idempotency key, and sends it once. A successful answer without a text
    /// gives an empty dictionary, without an `id`. Any other one that is no JSON
    /// object, or that has more than 256 objects and lists in one another, ends
    /// the call with a `DecodingError`. After either, and after no answer, the
    /// batch may have been made all the same, so do not simply send it again.
    ///
    /// With a `pool` it is an order in the Pool, whose terms go as you give them.
    /// The gateway takes no create over 10 MiB, so one request that is longer
    /// alone is refused before anything is sent.
    ///
    /// - Parameters:
    ///   - endpoint: `/v1/chat/completions`, `/v1/responses`, `/v1/messages` or
    ///     `/v1/embeddings`. The last one takes no `pool`.
    ///   - model: The model of every request, or the grade of a Pool order.
    ///   - requests: The requests, which go in the clear inside the connection.
    ///   - pool: The terms of a Pool order.
    /// - Returns: The batch as the gateway describes it. Its `id` reads it later.
    public func createUnsealed(
        endpoint: String, model: String, requests: [BatchRequest], pool: BatchPool? = nil
    ) async throws -> [String: JSONValue] {
        let items = try requests.enumerated().map { index, request -> [UInt8] in
            guard let item = try request.bytes(at: index) else {
                throw SealedFormatError(
                    "create_too_large", "one request alone exceeds the create's 10 MiB", index: index)
            }
            return item
        }
        var body = BatchJSON()
        body.add("{\"endpoint\":")
        body.write(endpoint)
        body.add(",\"model\":")
        body.write(model)
        if let pool {
            for (place, term) in pool.given.enumerated() {
                body.add(place == 0 ? ",\"pool\":{" : ",")
                body.write(term.name)
                body.add(":")
                body.write(term.value)
            }
            body.add("}")
        }
        body.add(",\"requests\":")
        body.write(list: items)
        body.add("}")
        return try await unsealed("POST", "", Data(body.out))
    }

    /// Reads a batch that was made with `createUnsealed`, by its id. Once it has
    /// ended, its results are in it. A successful answer without a text gives an
    /// empty dictionary. Any other one that is no JSON object, or that has more
    /// than 256 objects and lists in one another, ends the call with a
    /// `DecodingError`.
    ///
    /// A create that ended without an `id` left nothing to read, and may have made
    /// the batch all the same: do not simply send it again.
    public func retrieveUnsealed(_ id: String) async throws -> [String: JSONValue] {
        // Nothing but an id goes into the path.
        guard (try? SealedForm.batchId(id)) != nil else { throw SealedBatchError.argument("not a batch id") }
        return try await unsealed("GET", "/" + id, nil)
    }

    /// These routes are at the root of the client's own host. An absolute
    /// address is never moved to another region, and has no telemetry.
    private func unsealed(_ method: String, _ rest: String, _ body: Data?) async throws -> [String: JSONValue] {
        let raw: Data = try await client.request(
            method: method, path: client.apiHostRoot + SealedCall.batchesPath + rest, body: body)
        // The text as `fetch` reads it: one byte order mark in front is dropped, and a byte that is no
        // UTF-8 becomes U+FFFD. An answer without a text is an empty object.
        let given = raw.starts(with: [0xEF, 0xBB, 0xBF]) ? raw.dropFirst(3) : raw
        let text = SealedBytes.utf8(given.isEmpty ? "{}" : SealedBytes.string(given))
        // Not with JSONDecoder: it calls itself for each object and list in another one, and some
        // hundred of them take more stack than a task has, which ends the process. The number of
        // values has no limit here, as in the client's other calls.
        guard let read = SealedJSON.read(text, maxValues: .max), case .object(let batch) = read.value.publicValue
        else {
            throw DecodingError.dataCorrupted(DecodingError.Context(
                codingPath: [], debugDescription: "the answer is not a JSON object, or has more than 256 levels"))
        }
        return batch
    }
}

extension BatchPool {
    /// The terms that are there, by the names that they have in a create.
    fileprivate var given: [(name: String, value: String)] {
        [("max_price", maxPrice), ("finish_within", finishWithin), ("on_deadline", onDeadline),
         ("min_privacy", minPrivacy)].compactMap { name, value in value.map { (name, $0) } }
    }
}
