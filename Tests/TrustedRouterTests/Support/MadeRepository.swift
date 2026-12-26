#if canImport(CryptoKit)
import Foundation
@testable import TrustedRouter

/// A repository of The Update Framework, made and signed here. Version 1 of its
/// root metadata ships with the client. The host has version 2, a timestamp, a
/// snapshot, the targets and one trust root. A test changes one of them.
struct MadeRepository {
    typealias Edit = (inout MadeJSON) -> Void

    /// The keys by their ids: three sign the root and the targets, and the online one the rest.
    var signers = ["first": CurveSigner(), "second": CurveSigner(), "third": CurveSigner(), "online": CurveSigner()]
    static let offline = ["first", "second", "third"]
    let now = unitNow
    let trustRoot: [UInt8]
    /// What the host has, by the path under its root.
    var files: [String: [UInt8]] = [:]

    init(trustRoot: [UInt8]) {
        self.trustRoot = trustRoot
        files["2.root.json"] = root(2)
        files["timestamp.json"] = signed("timestamp", 5, by: ["online"]) {
            $0["meta"] = ["snapshot.json": ["version": 7]]
        }
        files["7.snapshot.json"] = snapshot()
        files["9.targets.json"] = targets()
        files["targets/\(hexText(sha(trustRoot))).trusted_root.json"] = trustRoot
    }

    /// A file with its signatures. `edit` changes what is signed, and `after` the whole afterwards.
    func signed(
        _ kind: String, _ version: Int64, by names: [String], after: Edit = { _ in }, _ edit: Edit = { _ in }
    ) -> [UInt8] {
        // Not in the order of the canonical form, and with a member that no client knows.
        var value: MadeJSON = [
            "version": .number(version), "spec_version": "1.0", "_type": .text(kind), "x-unit": ["b": 1, "a": "\"\\/"],
            "expires": .text(Self.time(now + 86_400))
        ]
        edit(&value)
        var covered: [UInt8] = []
        _ = SealedJSON.read(value.utf8)?.value.canonical(to: &covered)
        var file: MadeJSON = [
            "signatures": .list(names.map {
                ["keyid": .text($0), "sig": .text(hexText(signers[$0]!.sign(covered)))]
            }),
            "signed": value
        ]
        after(&file)
        return file.utf8
    }

    func root(
        _ version: Int64, by names: [String] = ["first", "second"], after: Edit = { _ in }, _ edit: Edit = { _ in }
    ) -> [UInt8] {
        signed("root", version, by: names, after: after) { value in
            value["consistent_snapshot"] = true
            value["keys"] = .object([])
            for (name, signer) in signers.sorted(by: { $0.key < $1.key }) { value["keys"]![name] = Self.key(signer) }
            let offline: MadeJSON = ["keyids": .list(Self.offline.map { .text($0) }), "threshold": 2]
            let online: MadeJSON = ["keyids": ["online"], "threshold": 1]
            value["roles"] = ["root": offline, "targets": offline, "snapshot": online, "timestamp": online]
            edit(&value)
        }
    }

    func snapshot(_ version: Int64 = 7, by names: [String] = ["online"], _ edit: Edit = { _ in }) -> [UInt8] {
        signed("snapshot", version, by: names) {
            $0["meta"] = ["targets.json": ["version": 9], "other.json": ["version": 1]]
            edit(&$0)
        }
    }

    func targets(_ version: Int64 = 9, by names: [String] = ["second", "third"], _ edit: Edit = { _ in }) -> [UInt8] {
        signed("targets", version, by: names) {
            $0["targets"] = ["trusted_root.json": Self.named(trustRoot)]
            edit(&$0)
        }
    }

    static func named(_ raw: [UInt8]) -> MadeJSON {
        ["length": .number(Int64(raw.count)), "hashes": ["sha256": .text(hexText(sha(raw)))]]
    }

    static func key(_ signer: CurveSigner) -> MadeJSON {
        [
            "keytype": "ecdsa", "scheme": "ecdsa-sha2-nistp256",
            "keyval": ["public": .text(MadeDER.pem(signer.info, "PUBLIC KEY"))]
        ]
    }

    static func time(_ seconds: Int64) -> String {
        ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: TimeInterval(seconds)))
    }
}
#endif
