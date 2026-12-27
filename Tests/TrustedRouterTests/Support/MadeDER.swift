#if canImport(CryptoKit)
import CryptoKit
import Foundation

// DER and certificates that a test builds, with its own writer, so that it can
// spell one thing in another way and leave the rest as it is.

enum MadeDER {
    static func der(_ tag: UInt8, _ parts: [UInt8]...) -> [UInt8] {
        let body = parts.flatMap { $0 }
        let size = body.count
        let length: [Int] = size < 128 ? [size] : size < 256 ? [0x81, size]
            : size < 65_536 ? [0x82, size >> 8, size & 255] : [0x83, size >> 16, size >> 8 & 255, size & 255]
        return [tag] + length.map { UInt8($0) } + body
    }
    static func sequence(_ parts: [UInt8]...) -> [UInt8] { der(0x30, parts.flatMap { $0 }) }
    static func octets(_ parts: [UInt8]...) -> [UInt8] { der(0x04, parts.flatMap { $0 }) }
    static let yes: [UInt8] = [1, 1, 0xFF]

    static func oid(_ text: String) -> [UInt8] {
        let arcs = text.split(separator: ".").map { Int($0)! }
        let rest = arcs.dropFirst(2).flatMap { arc -> [UInt8] in
            var digits = [UInt8(arc & 127)]
            var left = arc >> 7
            while left > 0 {
                digits.insert(UInt8(left & 127) | 128, at: 0)
                left >>= 7
            }
            return digits
        }
        return der(6, [UInt8(arcs[0] * 40 + arcs[1])] + rest)
    }

    /// Two digits for a year before 2050, four for a later one.
    static func time(_ seconds: Int64) -> [UInt8] {
        let format = DateFormatter()
        format.locale = Locale(identifier: "en_US_POSIX")
        format.timeZone = TimeZone(identifier: "UTC")
        format.dateFormat = "yyyyMMddHHmmss'Z'"
        let text = format.string(from: Date(timeIntervalSince1970: TimeInterval(seconds)))
        return text < "2050" ? der(0x17, Array(text.dropFirst(2).utf8)) : der(0x18, Array(text.utf8))
    }

    static func name(_ text: String) -> [UInt8] {
        text.isEmpty ? sequence() : sequence(der(0x31, sequence(oid("2.5.4.3"), der(0x0C, Array(text.utf8)))))
    }

    static func pem(_ content: [UInt8], _ label: String = "CERTIFICATE") -> String {
        let text = base64(content)
        let lines = stride(from: 0, to: text.count, by: 64).map { text.dropFirst($0).prefix(64) }
        return "-----BEGIN \(label)-----\n\(lines.joined(separator: "\n"))\n-----END \(label)-----\n"
    }
}

/// A key pair on one of the two curves, which signs with one of the two hashes.
struct CurveSigner: Sendable {
    enum Kind { case p256, p384 }

    private let small: P256.Signing.PrivateKey?
    private let large: P384.Signing.PrivateKey?
    let kind: Kind
    /// With SHA-384 on the larger curve, as Sigstore's authorities do.
    var algorithm: String { kind == .p256 ? "1.2.840.10045.4.3.2" : "1.2.840.10045.4.3.3" }

    init(_ kind: Kind = .p256) {
        self.kind = kind
        small = kind == .p256 ? P256.Signing.PrivateKey() : nil
        large = kind == .p384 ? P384.Signing.PrivateKey() : nil
    }

    /// The SubjectPublicKeyInfo.
    var info: [UInt8] {
        small.map { Array($0.publicKey.derRepresentation) } ?? Array(large!.publicKey.derRepresentation)
    }

    /// The public point and the private number of a key on the smaller curve.
    var privateHalf: Data { small!.x963Representation }

    func sign(_ message: [UInt8]) -> [UInt8] {
        small.map { Array(try! $0.signature(for: message).derRepresentation) }
            ?? Array(try! large!.signature(for: message).derRepresentation)
    }

    /// With SHA-256 on the larger curve, as nobody here signs.
    func signWithTheOtherHash(_ message: [UInt8]) -> [UInt8] {
        Array(try! large!.signature(for: SHA256.hash(data: message)).derRepresentation)
    }
}

/// The parts of a certificate. A test changes one before it is signed.
struct CertificateParts {
    struct Extension {
        var name: String
        var isCritical: Bool
        var value: [UInt8]
        /// The BOOLEAN as it is spelled, in place of what `isCritical` says.
        var flag: [UInt8]?

        var encoded: [UInt8] {
            MadeDER.sequence(MadeDER.oid(name), flag ?? (isCritical ? MadeDER.yes : []), MadeDER.octets(value))
        }
    }

    static let basicConstraints = "2.5.29.19"
    static let keyUsage = "2.5.29.15"
    static let extendedKeyUsage = "2.5.29.37"
    static let alternativeName = "2.5.29.17"
    static let issuerText = "1.3.6.1.4.1.57264.1.1"
    static let issuerString = "1.3.6.1.4.1.57264.1.8"
    static let timestamps = "1.3.6.1.4.1.11129.2.4.2"

    var version: [UInt8] = [0xA0, 3, 2, 1, 2]
    var serial: [UInt8] = [2, 9, 1] + (0..<8).map { _ in UInt8.random(in: 0...255) }
    var issuer: [UInt8]
    var notBefore: [UInt8]
    var notAfter: [UInt8]
    var subject: [UInt8]
    var info: [UInt8]
    var extensions: [Extension]
    /// After the extensions.
    var more: [UInt8] = []
    /// The algorithm inside the signed part, if it is another than the signer's own.
    var innerAlgorithm: [UInt8]?
    var outerAlgorithm: [UInt8]?

    subscript(_ name: String) -> [UInt8]? {
        get { extensions.first { $0.name == name }?.value }
        set {
            if let place = extensions.firstIndex(where: { $0.name == name }) {
                if let newValue { extensions[place].value = newValue } else { extensions.remove(at: place) }
            } else if let newValue {
                extensions.append(Extension(name: name, isCritical: false, value: newValue))
            }
        }
    }

    mutating func setCritical(_ name: String, _ isCritical: Bool) {
        extensions[extensions.firstIndex { $0.name == name }!].isCritical = isCritical
    }

    /// The part that is signed.
    func signedPart(_ signer: CurveSigner) -> [UInt8] {
        MadeDER.sequence(
            version, serial, innerAlgorithm ?? MadeDER.sequence(MadeDER.oid(signer.algorithm)), issuer,
            MadeDER.sequence(notBefore, notAfter), subject, info,
            MadeDER.der(0xA3, MadeDER.sequence(extensions.flatMap(\.encoded))), more)
    }

    func signed(by signer: CurveSigner) -> [UInt8] {
        let part = signedPart(signer)
        return MadeDER.sequence(
            part, outerAlgorithm ?? MadeDER.sequence(MadeDER.oid(signer.algorithm)),
            MadeDER.der(3, [0] + signer.sign(part)))
    }
}
#endif
