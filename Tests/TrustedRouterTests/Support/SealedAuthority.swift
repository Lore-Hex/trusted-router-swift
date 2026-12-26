#if canImport(CryptoKit)
import CryptoKit
import Foundation
@testable import TrustedRouter

// A Sigstore of its own: a root and an intermediate authority, a certificate log
// and a transparency log, all made in the test. It signs lists as the real one
// does, and a test can change any one part before it is signed.

/// What is different about one bundle.
struct BundleEdits {
    /// The log time.
    var at = unitNow
    /// The time that the certificate and its timestamp are of, if it is another.
    var signedAt: Int64?
    /// The key that signs the list, and who signs for it.
    var signer = CurveSigner()
    var certificate: (inout CertificateParts) -> Void = { _ in }
    /// The certificate log's signed timestamp, before it is signed.
    var timestamp: (inout TimestampParts) -> Void = { _ in }
    /// The whole timestamp extension's content, after everything was signed.
    var timestamps: (inout [UInt8]) -> Void = { _ in }
    /// The last change of the finished certificate's bytes.
    var encoded: (inout [UInt8]) -> Void = { _ in }
    /// What the signer signs, if it is not the list.
    var covered: [UInt8]?
    /// How it signs, if it is not its own way.
    var sign: ((CurveSigner, [UInt8]) -> [UInt8])?
    /// The log entry's body, before the log signs anything.
    var body: (inout MadeJSON) -> Void = { _ in }
    var bodyBytes: (inout [UInt8]) -> Void = { _ in }
    /// What the log's promise covers.
    var promise: (inout MadeJSON) -> Void = { _ in }
    /// The head of the tree, before the log signs it, and the finished note.
    var head: (inout String) -> Void = { _ in }
    var note: (inout String) -> Void = { _ in }
    /// The finished bundle, and its one log entry.
    var bundle: (inout MadeJSON) -> Void = { _ in }
    var entry: (inout MadeJSON) -> Void = { _ in }
}

struct TimestampParts {
    var version: UInt8 = 0
    var log: CurveSigner
    var logId: [UInt8]
    var milliseconds: UInt64
    var issuerInfo: [UInt8]
    var before: [UInt8]
    var extensions: [UInt8] = []
    var algorithms: [UInt8] = [4, 3]
    /// What the log signs beside what it should.
    var more: [UInt8] = []
    var signature: (inout [UInt8]) -> Void = { _ in }
}

func bigEndian(_ value: Int, _ count: Int) -> [UInt8] {
    (0..<count).reversed().map { UInt8(truncatingIfNeeded: value >> (8 * $0)) }
}

struct SealedAuthority {
    let root: CurveSigner
    let middle: CurveSigner
    let certificateLog = CurveSigner()
    let log = CurveSigner()
    /// The intermediate's certificate and the root's, in that order.
    let chain: [[UInt8]]
    private let names = ["Unit intermediate", "Unit root"]
    /// The other entries of the log's tree, and the place of a list's own entry in it.
    private let others = (0..<6).map { sha([0] + Array("entry \($0)".utf8)) }
    static let place = 4

    init(
        kind: CurveSigner.Kind = .p384, middle editMiddle: (inout CertificateParts) -> Void = { _ in },
        root editRoot: (inout CertificateParts) -> Void = { _ in }, signsMiddle: CurveSigner? = nil
    ) {
        (root, middle) = (CurveSigner(kind), CurveSigner(kind))
        func parts(_ name: String, _ key: CurveSigner, below: UInt8) -> CertificateParts {
            CertificateParts(
                issuer: MadeDER.name("Unit root"), notBefore: MadeDER.time(946_684_800),
                notAfter: MadeDER.time(4_070_908_800), subject: MadeDER.name(name), info: key.info, extensions: [
                    .init(name: CertificateParts.keyUsage, isCritical: true, value: [3, 2, 1, 6]),
                    .init(name: CertificateParts.basicConstraints, isCritical: true,
                          value: MadeDER.sequence(MadeDER.yes, [2, 1, below])),
                    .init(name: "2.5.29.14", isCritical: false, value: MadeDER.octets(sha(key.info)))
                ])
        }
        var (first, second) = (parts(names[0], middle, below: 0), parts(names[1], root, below: 1))
        first[CertificateParts.extendedKeyUsage] = MadeDER.sequence(MadeDER.oid("1.3.6.1.5.5.7.3.3"))
        editMiddle(&first)
        editRoot(&second)
        chain = [first.signed(by: signsMiddle ?? root), second.signed(by: root)]
    }

    /// Sigstore's trusted_root.json, naming this authority.
    func trustedRoot(_ edit: (inout MadeJSON) -> Void = { _ in }) -> [UInt8] {
        func log(_ key: CurveSigner) -> MadeJSON {
            [
                "baseUrl": "https://unit.test", "hashAlgorithm": "SHA2_256",
                "publicKey": [
                    "rawBytes": .text(base64(key.info)), "keyDetails": "PKIX_ECDSA_P256_SHA_256",
                    "validFor": ["start": "2000-01-01T00:00:00Z"]
                ],
                "logId": ["keyId": .text(base64(sha(key.info)))]
            ]
        }
        var value: MadeJSON = [
            "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1", "tlogs": [log(self.log)],
            "certificateAuthorities": [[
                "subject": ["organization": "Unit", "commonName": "Unit"], "uri": "https://unit.test",
                "certChain": ["certificates": .list(chain.map { ["rawBytes": .text(base64($0))] })],
                "validFor": ["start": "2000-01-01T00:00:00.000Z", "end": "2100-01-01T00:00:00Z"]
            ]],
            "ctlogs": [log(certificateLog)], "timestampAuthorities": []
        ]
        edit(&value)
        return value.utf8
    }

    func parsedRoot(_ edit: (inout MadeJSON) -> Void = { _ in }) throws -> SealedTrustRoot {
        try SealedTrustRoot(parsing: trustedRoot(edit))
    }

    // MARK: - One signed list

    /// The signer's certificate, with the certificate log's timestamp in it.
    private func certificate(_ edits: BundleEdits) -> [UInt8] {
        let at = edits.signedAt ?? edits.at
        var parts = CertificateParts(
            issuer: MadeDER.name(names[0]), notBefore: MadeDER.time(at - 60), notAfter: MadeDER.time(at + 540),
            subject: MadeDER.name(""), info: edits.signer.info, extensions: [
                .init(name: CertificateParts.keyUsage, isCritical: true, value: [3, 2, 7, 0x80]),
                .init(name: CertificateParts.extendedKeyUsage, isCritical: false,
                      value: MadeDER.sequence(MadeDER.oid("1.3.6.1.5.5.7.3.3"))),
                .init(name: CertificateParts.alternativeName, isCritical: true,
                      value: MadeDER.sequence(MadeDER.der(0x86, Array(CustodySigner.identity.utf8)))),
                .init(name: CertificateParts.issuerText, isCritical: false, value: Array(CustodySigner.issuer.utf8)),
                .init(name: CertificateParts.issuerString, isCritical: false,
                      value: MadeDER.der(0x0C, Array(CustodySigner.issuer.utf8)))
            ])
        edits.certificate(&parts)
        // The log signs the certificate as it is before its timestamp is added.
        var stamp = TimestampParts(
            log: certificateLog, logId: sha(certificateLog.info), milliseconds: UInt64(at) * 1000 + 7,
            issuerInfo: middle.info, before: parts.signedPart(middle))
        edits.timestamp(&stamp)
        let time = bigEndian(Int(truncatingIfNeeded: stamp.milliseconds), 8)
        let extensions = bigEndian(stamp.extensions.count, 2) + stamp.extensions
        var covered: [UInt8] = [stamp.version, 0]
        covered += time + [0, 1] + sha(stamp.issuerInfo)
        covered += bigEndian(stamp.before.count, 3) + stamp.before + extensions + stamp.more
        var signature = stamp.log.sign(covered)
        stamp.signature(&signature)
        // In steps: Swift 6.0 gives up on the type of one long sum.
        var item: [UInt8] = [stamp.version]
        item += stamp.logId + time + extensions
        item += stamp.algorithms + bigEndian(signature.count, 2) + signature
        let list = bigEndian(item.count, 2) + item
        var content = bigEndian(list.count, 2) + list
        edits.timestamps(&content)
        if !content.isEmpty { parts[CertificateParts.timestamps] = MadeDER.octets(content) }
        var encoded = parts.signed(by: middle)
        edits.encoded(&encoded)
        return encoded
    }

    func pair(_ raw: [UInt8], _ edit: (inout BundleEdits) -> Void = { _ in }) -> CustodyPair {
        CustodyPair(raw: raw, bundle: bundle(raw, edit).utf8)
    }

    func bundle(_ raw: [UInt8], _ edit: (inout BundleEdits) -> Void = { _ in }) -> MadeJSON {
        var edits = BundleEdits()
        edit(&edits)
        let certificate = certificate(edits)
        let covered = edits.covered ?? raw
        let signature = base64(edits.sign?(edits.signer, covered) ?? edits.signer.sign(covered))
        // Members in the order that the log signs them in.
        var about: MadeJSON = [
            "apiVersion": "0.0.1", "kind": "hashedrekord", "spec": [
                "data": ["hash": ["algorithm": "sha256", "value": .text(hexText(sha(raw)))]],
                "signature": [
                    "content": .text(signature),
                    "publicKey": ["content": .text(base64(Array(MadeDER.pem(certificate).utf8)))]
                ]
            ]
        ]
        edits.body(&about)
        var body = about.utf8
        edits.bodyBytes(&body)
        let (hashes, top) = Self.proof(others[..<Self.place] + [sha([0] + body)] + others[Self.place...], Self.place)
        var head = "unit.test - 1\n\(others.count + 1)\n\(base64(top))\n"
        edits.head(&head)
        let logId = sha(log.info)
        var note = "\(head)\n\u{2014} unit.test \(base64(logId.prefix(4) + log.sign(Array(head.utf8))))\n"
        edits.note(&note)
        var promise: MadeJSON = [
            "body": .text(base64(body)), "integratedTime": .number(edits.at), "logID": .text(hexText(logId)),
            "logIndex": 1_000_004
        ]
        edits.promise(&promise)
        var entry: MadeJSON = [
            "logIndex": "1000004", "logId": ["keyId": .text(base64(logId))],
            "kindVersion": ["kind": "hashedrekord", "version": "0.0.1"], "integratedTime": .text("\(edits.at)"),
            "inclusionPromise": ["signedEntryTimestamp": .text(base64(log.sign(promise.utf8)))],
            "inclusionProof": [
                "logIndex": .text("\(Self.place)"), "rootHash": .text(base64(top)),
                "treeSize": .text("\(others.count + 1)"), "hashes": .list(hashes.map { .text(base64($0)) }),
                "checkpoint": ["envelope": .text(note)]
            ],
            "canonicalizedBody": .text(base64(body))
        ]
        edits.entry(&entry)
        var bundle: MadeJSON = [
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": [
                "certificate": ["rawBytes": .text(base64(certificate))], "tlogEntries": .list([entry])
            ],
            "messageSignature": [
                "messageDigest": ["algorithm": "SHA2_256", "digest": .text(base64(sha(raw)))],
                "signature": .text(signature)
            ]
        ]
        edits.bundle(&bundle)
        return bundle
    }

    /// The hashes beside the way from one leaf to the top, and the top: RFC 9162's
    /// definitions as they are written, tree by tree.
    static func proof(_ leaves: ArraySlice<[UInt8]>, _ place: Int) -> ([[UInt8]], [UInt8]) {
        proof(Array(leaves), place)
    }

    static func proof(_ leaves: [[UInt8]], _ place: Int) -> ([[UInt8]], [UInt8]) {
        guard leaves.count > 1 else { return ([], leaves[0]) }
        var split = 1
        while split * 2 < leaves.count { split *= 2 }
        let (left, right) = (Array(leaves[..<split]), Array(leaves[split...]))
        if place < split {
            let (hashes, top) = proof(left, place)
            let other = proof(right, 0).1
            return (hashes + [other], sha([1] + top + other))
        }
        let (hashes, top) = proof(right, place - split)
        let other = proof(left, 0).1
        return (hashes + [other], sha([1] + other + top))
    }
}
#endif
