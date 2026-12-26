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
    /// Where the runner of a case writes down which of the cases inside of it had their turn.
    var ledger: VectorLedger?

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

/// The cases inside of one case that were run, by the dotted path of their set there.
final class VectorLedger {
    fileprivate(set) var taken: [String: [String]] = [:]
}

extension Vector {
    /// The cases of a set that stands inside of this case. Each is written down when its turn comes.
    func inside(_ path: String) -> some Sequence<Vector> {
        let cases = path.components(separatedBy: ".").reduce(self) { $0[$1] }.entries
        return zip(SealedVectors.ids(cases), cases).lazy.map { id, entry in
            ledger?.taken[path, default: []].append(id)
            return entry
        }
    }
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
        { enc in
            { info, ciphertext in
                do {
                    let shared = try SealedHPKE.decapsulate(enc, privateHalf: privateHalf)
                    return try SealedHPKE.open(shared: shared, info: info, aad: [], ciphertext)
                } catch {
                    throw SealedFormatError("hpke_open")
                }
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

    /// Every case of a file by the dotted path of its set, which is a list of objects or an object of objects. For a
    /// set inside of a case the path goes on after the case's id. This walks through what Foundation's parser gave,
    /// and shares nothing with what hands the cases to their runner.
    static func inventory(_ file: String) throws -> [String: [String]] {
        var found: [String: [String]] = [:]
        var rest: [(place: String, value: Any)] = [
            ("", try JSONSerialization.jsonObject(with: Data(contentsOf: folder.appendingPathComponent(file))))
        ]
        while let (place, value) = rest.popLast() {
            for (path, cases) in sets(in: value) {
                found[place + path] = cases.map(\.id)
                for (id, entry) in cases { rest.append(("\(place)\(path) \(id) ", entry)) }
            }
        }
        return found
    }

    /// The sets of a value that are in no other one, by their dotted paths.
    private static func sets(in whole: Any) -> [String: [(id: String, value: Any)]] {
        var found: [String: [(id: String, value: Any)]] = [:]
        var rest: [(path: [String], value: Any)] = [([], whole)]
        while let (path, value) = rest.popLast() {
            var held: [(name: String, value: Any)] = []
            if let list = value as? [Any] {
                for place in 0..<list.count { held.append(("\(path.last ?? "")[\(place)]", list[place])) }
            } else if let object = value as? [String: Any] {
                for (name, member) in object.sorted(by: { $0.key < $1.key }) { held.append((name, member)) }
            }
            var cases: [(id: String, value: Any)] = []
            for (place, (name, value)) in held.enumerated() {
                guard let entry = value as? [String: Any] else { break }
                let given = entry["name"] ?? entry["variant"] ?? entry["object"]
                cases.append(("\(place) \(given as? String ?? name)", value))
            }
            if !path.isEmpty, !held.isEmpty, cases.count == held.count {
                found[path.joined(separator: ".")] = cases
            } else if value is [String: Any] {
                for (name, member) in held { rest.append((path + [name], member)) }
            }
        }
        return found
    }

    /// Each case by its place, and its name, its variant, its object or its own member's name.
    static func ids(_ cases: [Vector]) -> [String] {
        cases.enumerated().map { place, entry in
            let name = ["name", "variant", "object"].first { entry.has($0) }.map { entry[$0].text }
            return "\(place) \(name ?? entry.path.components(separatedBy: ".").last ?? "")"
        }
    }

    /// The cases at a dotted path of a file.
    static func cases(_ file: String, _ path: String) -> [Vector] {
        path.components(separatedBy: ".").reduce(self.file(file)) { $0[$1] }.entries
    }

    /// Why a case is not run, or not to its end.
    static let noXWing = "X-Wing needs ML-KEM-768, which this library does not carry"
    static let gatewaysOwn = "only the gateway reads or writes it"
}

/// Runs one case, and says why it left something out. Nil says that it left nothing out.
typealias VectorRunner = (Vector) async throws -> String?

/// A runner that leaves nothing out.
func runsWhole(_ run: @escaping (Vector) async throws -> Void) -> VectorRunner {
    { entry in
        try await run(entry)
        return nil
    }
}

/// Runs every case of every set of one file. Each case is written down where it
/// is run, those inside of another case too, and what was written down is
/// compared with what another walk through the file finds. So no set and no case
/// can be passed over. `leftOut` names, with the reason, each case of which
/// something is left out, and `inside` the sets that are left out whole there.
func runVectors(
    _ file: String, sets runners: [String: VectorRunner], leftOut: [String: [String: String]] = [:],
    inside: [String] = [], line: UInt = #line
) async throws {
    var taken: [String: [String]] = [:]
    var parted: [String: [String: String]] = [:]
    for (path, run) in runners.sorted(by: { $0.key < $1.key }) {
        let cases = SealedVectors.cases(file, path)
        for (id, given) in zip(SealedVectors.ids(cases), cases) {
            var entry = given
            let ledger = VectorLedger()
            entry.ledger = ledger
            do {
                taken[path, default: []].append(id)
                if let reason = try await run(entry) { parted[path, default: [:]][id] = reason }
            } catch {
                XCTFail("\(file) \(path) \(id): \(error)", line: line)
            }
            for (set, ids) in ledger.taken { taken["\(path) \(id) \(set)"] = ids }
        }
    }
    var held = try SealedVectors.inventory(file)
    for (path, cases) in leftOut {
        for id in cases.keys { for set in inside { held["\(path) \(id) \(set)"] = nil } }
    }
    for set in Set(taken.keys).union(held.keys).sorted() {
        XCTAssertEqual(taken[set] ?? [], held[set] ?? [], "the cases of \(file) \(set)", line: line)
    }
    XCTAssertEqual(parted, leftOut, "what is left out of \(file)", line: line)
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
