import Foundation
import XCTest
@testable import TrustedRouter

// The shared vectors of encrypted batches, copied from the gateway's repository
// (sealed-batches.source.json names the commit and each file's SHA-256). They
// are read with Foundation's parser, not with the reader that they test.

/// A value of a fixture. A test asks it for what it has to be.
struct Vector {
    let raw: Any
    let path: String

    subscript(_ name: String) -> Vector {
        guard let value = (raw as? [String: Any])?[name] else { fatalError("no \(name) in \(path)") }
        return Vector(raw: value, path: "\(path).\(name)")
    }

    func has(_ name: String) -> Bool { (raw as? [String: Any])?[name] != nil }
    var isNull: Bool { raw is NSNull }
    var text: String {
        guard let value = raw as? String else { fatalError("no text at \(path)") }
        return value
    }
    var number: Int {
        guard let value = raw as? Int else { fatalError("no number at \(path)") }
        return value
    }
    var flag: Bool {
        guard let value = raw as? Bool else { fatalError("no flag at \(path)") }
        return value
    }
    var names: [String] { ((raw as? [String: Any]) ?? [:]).keys.sorted() }
    /// The entries of a list, or the members of an object by their names.
    var entries: [Vector] {
        if let list = raw as? [Any] {
            return list.enumerated().map { Vector(raw: $1, path: "\(path)[\($0)]") }
        }
        return names.map { self[$0] }
    }
    var utf8: [UInt8] { Array(text.utf8) }
    var base64: [UInt8] { Array(Data(base64Encoded: text)!) }
    var hex: [UInt8] { unhex(text) }
}

func unhex(_ text: String) -> [UInt8] {
    let digits = Array(text)
    return stride(from: 0, to: digits.count, by: 2).map { UInt8(String(digits[$0...$0 + 1]), radix: 16)! }
}

func hexText(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

enum SealedVectors {
    static let x25519 = "x25519-hkdf-sha256-aes-256-gcm"
    static let xwing = "xwing-hkdf-sha256-aes-256-gcm"
    static let folder = Bundle.module.resourceURL!.appendingPathComponent("sealed-batches")

    static func bytes(_ name: String) -> [UInt8] {
        Array(try! Data(contentsOf: folder.appendingPathComponent(name)))
    }

    static func file(_ name: String) -> Vector {
        Vector(raw: try! JSONSerialization.jsonObject(with: Data(bytes(name))), path: name)
    }

    /// Every file of the copy, by its path in the folder.
    static func files() -> [String] {
        let all = FileManager.default.enumerator(atPath: folder.path)!.compactMap { $0 as? String }
        return all.filter { name in
            var isFolder: ObjCBool = false
            _ = FileManager.default.fileExists(atPath: folder.appendingPathComponent(name).path, isDirectory: &isFolder)
            return !isFolder.boolValue
        }.sorted()
    }

    static let epochs = file("epochs.json")["epochs"]
    static let epochId = epochs["epoch"]["record"]["epoch_id"].text

    static func signingKey(_ epoch: String = "epoch") -> [UInt8] {
        epochs[epoch]["result_signing"]["public_b64"].base64
    }

    #if canImport(CryptoKit)
    /// The batch of a case, as a client that holds its header and enc sees it.
    static func view(_ batch: Vector, signer: String = "epoch") throws -> SealedBatchView {
        try SealedBatchView(
            header: batch["header_b64"].base64, enc: batch["enc_b64"].base64, epoch: epochId,
            signingKey: signingKey(signer))
    }

    /// Opens with an X25519 private half as the vectors give it, not from its seed.
    static func opens(with privateHalf: [UInt8]) -> SealedOpen {
        { enc, info, ciphertext in
            do {
                let shared = try SealedHPKE.decapsulate(enc, privateHalf: privateHalf)
                return try SealedHPKE.open(shared: shared, info: info, aad: [], ciphertext)
            } catch {
                throw SealedFormatError("hpke_open")
            }
        }
    }

    /// What the gateway makes of a create: each request opened, or nil for one
    /// that does not open. Request i is the i-th message of one HPKE context.
    static func open(create raw: [UInt8], owner: String, privateHalf: [UInt8]) throws -> [[UInt8]?] {
        let body = try SealedCreateBody(parsing: raw)
        let seal = body.seal
        let header = SealedHeader(
            suite: seal.suite, keyId: seal.keyId, endpoint: body.endpoint, model: body.model, count: Int(seal.count),
            owner: owner, sealId: seal.sealId, result: (seal.resultSuite, seal.resultPublic), pool: body.pool?.terms)
        let shared = try SealedHPKE.decapsulate(seal.enc, privateHalf: privateHalf)
        let schedule = try SealedHPKE.schedule(shared: shared, info: try header.encoded())
        return try body.requests.enumerated().map { index, sealed in
            let nonce = try SealedHPKE.nonce(schedule.baseNonce, UInt64(index))
            return try? SealedCrypto.open(sealed, key: schedule.key, nonce: nonce, aad: SealedMessages.item(index))
        }
    }
    #endif

    // MARK: - Sets of cases

    /// Every set of cases in a file by its dotted path: a list of objects, or an object of objects.
    static func sets(_ value: Vector, _ path: String = "") -> [String: Vector] {
        let isObject = { (entry: Any) in entry is [String: Any] }
        if let list = value.raw as? [Any] { return !list.isEmpty && list.allSatisfy(isObject) ? [path: value] : [:] }
        guard let object = value.raw as? [String: Any] else { return [:] }
        if !path.isEmpty, !object.isEmpty, object.values.allSatisfy(isObject) { return [path: value] }
        return object.keys.sorted().reduce(into: [:]) { found, name in
            found.merge(sets(value[name], path.isEmpty ? name : "\(path).\(name)")) { _, last in last }
        }
    }

    /// A case by its name, its variant, its object or its mode.
    static func name(_ entry: Vector) -> String {
        ["name", "variant", "object", "mode"].first { entry.has($0) }.map { entry[$0].text } ?? entry.path
    }
}

/// Runs every case of every set of one file. A set without a runner fails, and
/// so does a runner without a set, so nothing of a file can be left out.
func runVectors(
    _ file: String, sets runners: [String: (Vector) async throws -> Void], notRun: [String: String] = [:],
    line: UInt = #line
) async throws {
    let sets = SealedVectors.sets(SealedVectors.file(file))
    XCTAssertEqual(Set(sets.keys), Set(runners.keys).union(notRun.keys), "the sets of \(file)", line: line)
    for (path, run) in runners.sorted(by: { $0.key < $1.key }) {
        let cases = sets[path]?.entries ?? []
        XCTAssertFalse(cases.isEmpty, "\(file) \(path)", line: line)
        for entry in cases {
            do {
                try await run(entry)
            } catch {
                XCTFail("\(file) \(path) \(SealedVectors.name(entry)): \(error)", line: line)
            }
        }
    }
}

/// Runs what has to be refused, and gives the refusal.
@discardableResult
func refused<T>(
    _ reason: String? = nil, _ name: String = "", line: UInt = #line, file: StaticString = #filePath,
    _ run: () throws -> T
) -> SealedBatchError? {
    do {
        _ = try run()
        XCTFail("not refused: \(name) \(reason ?? "")", file: file, line: line)
    } catch let error as SealedBatchError {
        if let reason { XCTAssertEqual(error.reason, reason, "\(name): \(error)", file: file, line: line) }
        return error
    } catch {
        XCTFail("refused by \(error): \(name)", file: file, line: line)
    }
    return nil
}

@discardableResult
func refused<T>(
    _ reason: String? = nil, _ name: String = "", line: UInt = #line, file: StaticString = #filePath,
    _ run: () async throws -> T
) async -> SealedBatchError? {
    do {
        _ = try await run()
        XCTFail("not refused: \(name) \(reason ?? "")", file: file, line: line)
    } catch let error as SealedBatchError {
        if let reason { XCTAssertEqual(error.reason, reason, "\(name): \(error)", file: file, line: line) }
        return error
    } catch {
        XCTFail("refused by \(error): \(name)", file: file, line: line)
    }
    return nil
}
