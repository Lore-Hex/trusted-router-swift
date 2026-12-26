import Foundation

// Certificates in the form that Sigstore's authorities give them: X.509 version
// 3 in strict DER, with keys on the curves P-256 and P-384.

enum SealedHash: Sendable {
    case sha256
    case sha384
}

/// A public key on one of the two curves, as the uncompressed point.
struct SealedCurveKey: Sendable, Equatable {
    enum Curve: Sendable {
        case p256
        case p384
    }

    let curve: Curve
    let point: [UInt8]

    private static let ecPublicKey: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]
    private static let prime256v1: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
    private static let secp384r1: [UInt8] = [0x2B, 0x81, 0x04, 0x00, 0x22]

    /// Reads a SubjectPublicKeyInfo.
    init(_ info: SealedDER.Element) throws {
        var fields = info.inside
        var algorithm = try fields.next(SealedDER.Tag.sequence).inside
        guard try algorithm.next(SealedDER.Tag.objectIdentifier).content.elementsEqual(Self.ecPublicKey) else {
            throw SealedProofFailure.unknownKey
        }
        let named = try algorithm.next(SealedDER.Tag.objectIdentifier).content
        try algorithm.end()
        let point = Array(try fields.next(SealedDER.Tag.bitString).wholeBytes())
        try fields.end()
        if named.elementsEqual(Self.prime256v1), point.count == 65 {
            curve = .p256
        } else if named.elementsEqual(Self.secp384r1), point.count == 97 {
            curve = .p384
        } else {
            throw SealedProofFailure.unknownKey
        }
        guard point.first == 4 else { throw SealedProofFailure.unknownKey }
        self.point = point
    }

    /// Whether this key signed the message. The signature is ECDSA's in strict DER.
    func signed(_ message: [UInt8], _ signature: ArraySlice<UInt8>, _ hash: SealedHash) throws -> Bool {
        guard Self.isSignature(signature) else { return false }
        return try SealedCrypto.ecdsa(Array(signature), signs: message, key: self, hash: hash)
    }

    /// Two numbers in strict DER. The spelling is judged here too, so that it
    /// does not depend on the platform's own reader.
    static func isSignature(_ bytes: ArraySlice<UInt8>) -> Bool {
        guard var numbers = try? SealedDER.only(bytes, SealedDER.Tag.sequence).inside,
              (try? numbers.next(SealedDER.Tag.integer).unsigned()) != nil,
              (try? numbers.next(SealedDER.Tag.integer).unsigned()) != nil else { return false }
        return numbers.isAtEnd
    }
}

extension SealedProofFailure {
    static let unknownKey = SealedProofFailure("a key or a signature is of a kind that is not taken")
    static let certificate = SealedProofFailure("a certificate is not in its form")
    static let unknownExtension = SealedProofFailure("a certificate has a critical extension that is not known")
}

struct SealedCertificate: Sendable {
    struct Extension: Sendable {
        let name: [UInt8]
        let isCritical: Bool
        let value: ArraySlice<UInt8>
        let whole: ArraySlice<UInt8>
    }

    enum Name {
        static let keyUsage: [UInt8] = [0x55, 0x1D, 0x0F]
        static let alternativeName: [UInt8] = [0x55, 0x1D, 0x11]
        static let basicConstraints: [UInt8] = [0x55, 0x1D, 0x13]
        static let extendedKeyUsage: [UInt8] = [0x55, 0x1D, 0x25]
        /// 1.3.6.1.4.1.11129.2.4.2: the certificate logs' signed timestamps.
        static let timestamps: [UInt8] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x04, 0x02]
        /// 1.3.6.1.4.1.57264.1.1 and .8: who vouched for the signer. The first is
        /// the bare text, the second the same as a DER string.
        static let issuerText: [UInt8] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xBF, 0x30, 0x01, 0x01]
        static let issuerString: [UInt8] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xBF, 0x30, 0x01, 0x08]
        /// The extensions whose rules are applied here. Any other critical one is refused.
        static let known = [keyUsage, alternativeName, basicConstraints, extendedKeyUsage]
    }

    /// The certificate as it was given.
    let encoded: [UInt8]
    let issuer: ArraySlice<UInt8>
    let subject: ArraySlice<UInt8>
    let notBefore: Int64
    let notAfter: Int64
    /// The SubjectPublicKeyInfo, whose hash names an issuer to a certificate log.
    let keyInfo: ArraySlice<UInt8>
    let key: SealedCurveKey
    let extensions: [Extension]
    /// The part that the issuer signed, and in it everything before the extensions.
    private let signed: ArraySlice<UInt8>
    private let beforeExtensions: ArraySlice<UInt8>
    private let signature: ArraySlice<UInt8>
    private let hash: SealedHash

    private static let ecdsaWithSHA256: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]
    private static let ecdsaWithSHA384: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03]

    init(parsing der: [UInt8]) throws {
        encoded = der
        var outer = try SealedDER.only(der[...], SealedDER.Tag.sequence).inside
        let inner = try outer.next(SealedDER.Tag.sequence)
        let algorithm = try outer.next(SealedDER.Tag.sequence)
        signature = try outer.next(SealedDER.Tag.bitString).wholeBytes()
        try outer.end()
        signed = inner.whole
        hash = try Self.hash(algorithm)

        var fields = inner.inside
        // [0] EXPLICIT version, v3.
        guard try fields.next(0xA0).content.elementsEqual([2, 1, 2]) else { throw SealedProofFailure.certificate }
        _ = try fields.next(SealedDER.Tag.integer).unsigned()
        // The algorithm stands twice, and only one of the two is signed.
        guard try fields.next(SealedDER.Tag.sequence).whole == algorithm.whole else {
            throw SealedProofFailure.certificate
        }
        issuer = try fields.next(SealedDER.Tag.sequence).whole
        var validity = try fields.next(SealedDER.Tag.sequence).inside
        notBefore = try validity.next().time()
        notAfter = try validity.next().time()
        try validity.end()
        subject = try fields.next(SealedDER.Tag.sequence).whole
        let info = try fields.next(SealedDER.Tag.sequence)
        keyInfo = info.whole
        key = try SealedCurveKey(info)
        // [3] EXPLICIT extensions, the last field.
        let last = try fields.next(0xA3)
        try fields.end()
        beforeExtensions = inner.content.prefix(inner.content.count - last.whole.count)
        extensions = try Self.extensions(try SealedDER.only(last.content, SealedDER.Tag.sequence))
    }

    private static func hash(_ algorithm: SealedDER.Element) throws -> SealedHash {
        // ECDSA's names have no parameters beside them.
        let name = try SealedDER.only(algorithm.content, SealedDER.Tag.objectIdentifier).content
        if name.elementsEqual(ecdsaWithSHA256) { return .sha256 }
        if name.elementsEqual(ecdsaWithSHA384) { return .sha384 }
        throw SealedProofFailure.unknownKey
    }

    private static func extensions(_ listed: SealedDER.Element) throws -> [Extension] {
        var rest = listed.inside
        var names = Set<[UInt8]>()
        var found: [Extension] = []
        while !rest.isAtEnd {
            let one = try rest.next(SealedDER.Tag.sequence)
            var fields = one.inside
            let name = Array(try fields.next(SealedDER.Tag.objectIdentifier).content)
            let critical = try fields.next(ifTag: SealedDER.Tag.boolean)
            try critical?.requireTrue()
            let value = try fields.next(SealedDER.Tag.octetString).content
            try fields.end()
            guard names.insert(name).inserted else { throw SealedProofFailure.certificate }
            found.append(Extension(name: name, isCritical: critical != nil, value: value, whole: one.whole))
        }
        return found
    }

    subscript(_ name: [UInt8]) -> Extension? {
        extensions.first { $0.name == name }
    }

    /// The part that the issuer signed, as it is without one extension: what a
    /// certificate log saw before its timestamp was added.
    func signedPart(without name: [UInt8]) -> [UInt8] {
        let others = extensions.filter { $0.name != name }.flatMap(\.whole)
        let listed = SealedDER.encode(0xA3, SealedDER.encode(SealedDER.Tag.sequence, others))
        return SealedDER.encode(SealedDER.Tag.sequence, Array(beforeExtensions) + listed)
    }

    func isSigned(by issuer: SealedCertificate) throws -> Bool {
        try self.issuer == issuer.subject && issuer.key.signed(Array(signed), signature, hash)
    }

    func isValid(at time: Int64) -> Bool {
        notBefore <= time && time <= notAfter
    }

    // MARK: - What a certificate may be used for

    func requireKnownExtensions() throws {
        guard extensions.allSatisfy({ !$0.isCritical || Name.known.contains($0.name) }) else {
            throw SealedProofFailure.unknownExtension
        }
    }

    /// Whether it is an authority's, and how many authorities may stand below it.
    private func constraints() throws -> (isAuthority: Bool, below: Int?) {
        guard let given = self[Name.basicConstraints] else { return (false, nil) }
        var fields = try SealedDER.only(given.value, SealedDER.Tag.sequence).inside
        let flag = try fields.next(ifTag: SealedDER.Tag.boolean)
        try flag?.requireTrue()
        let limit = try fields.next(ifTag: SealedDER.Tag.integer)?.unsigned()
        try fields.end()
        guard let limit else { return (flag != nil, nil) }
        // A limit stands beside an authority only, and none is longer than two bytes.
        guard flag != nil, limit.count <= 2 else { throw SealedProofFailure.certificate }
        return (true, limit.reduce(0) { $0 << 8 | Int($1) })
    }

    private func usages() throws -> UInt8 {
        guard let given = self[Name.keyUsage] else { return 0 }
        return try SealedDER.only(given.value, SealedDER.Tag.bitString).namedBits().first ?? 0
    }

    /// It has no list of purposes, or signing code is on it.
    private func signsCode(unlessListed absent: Bool) throws -> Bool {
        guard let given = self[Name.extendedKeyUsage] else { return absent }
        var purposes = try SealedDER.only(given.value, SealedDER.Tag.sequence).inside
        var found = false
        while !purposes.isAtEnd {
            let purpose = try purposes.next(SealedDER.Tag.objectIdentifier).content
            found = purpose.elementsEqual([0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03]) || found
        }
        return found
    }

    /// The signer's own certificate: it signs data, namely code, and is no authority.
    func requireSigner() throws {
        guard try !constraints().isAuthority, try usages() & 0x80 != 0, try signsCode(unlessListed: false) else {
            throw SealedProofFailure("the signer's certificate is not one for signing code")
        }
    }

    /// An authority that may sign certificates for code signing, with `below` authorities under it.
    func requireAuthority(below: Int) throws {
        let (isAuthority, limit) = try constraints()
        guard isAuthority, self[Name.basicConstraints]?.isCritical == true, try usages() & 0x04 != 0,
              try signsCode(unlessListed: true), limit.map({ below <= $0 }) ?? true else {
            throw SealedProofFailure("a certificate of the chain may not sign the one below it")
        }
    }

    // MARK: - Who it names

    /// Its one alternative name, if that is a URI.
    func onlyURI() throws -> ArraySlice<UInt8>? {
        guard let given = self[Name.alternativeName] else { return nil }
        var names = try SealedDER.only(given.value, SealedDER.Tag.sequence).inside
        let name = try names.next()
        // [6] is uniformResourceIdentifier.
        return names.isAtEnd && name.tag == 0x86 ? name.content : nil
    }

    /// Every text in which it says who vouched for its signer.
    func issuers() throws -> [ArraySlice<UInt8>] {
        var given: [ArraySlice<UInt8>] = []
        if let text = self[Name.issuerText] { given.append(text.value) }
        if let string = self[Name.issuerString] {
            given.append(try SealedDER.only(string.value, SealedDER.Tag.utf8String).content)
        }
        return given
    }
}
