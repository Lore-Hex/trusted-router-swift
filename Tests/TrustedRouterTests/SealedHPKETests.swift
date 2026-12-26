#if canImport(CryptoKit)
import CryptoKit
import XCTest
@testable import TrustedRouter

// HPKE base mode as this library carries it, held to RFC 9180's vector and to
// the shared vectors of the create.

/// SHAKE128, which CryptoKit does not have. The accumulated values need it.
private struct Shake128 {
    private var lanes = [UInt64](repeating: 0, count: 25)
    private var place = 0
    private var isSqueezing = false
    private static let rate = 168

    private static let rounds: [UInt64] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
        0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
        0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
        0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
    ]

    private mutating func permute() {
        let turn = { (value: UInt64, by: Int) -> UInt64 in
            by == 0 ? value : (value << UInt64(by)) | (value >> UInt64(64 - by))
        }
        for round in Self.rounds {
            var columns = [UInt64](repeating: 0, count: 5)
            for place in 0..<25 { columns[place % 5] ^= lanes[place] }
            for place in 0..<25 {
                let next: UInt64 = turn(columns[(place + 1) % 5], 1)
                lanes[place] ^= columns[(place + 4) % 5] ^ next
            }
            var (across, down) = (1, 0)
            var held = lanes[1]
            for step in 1...24 {
                (across, down) = (down, (2 * across + 3 * down) % 5)
                let next = lanes[across + 5 * down]
                lanes[across + 5 * down] = turn(held, step * (step + 1) / 2 % 64)
                held = next
            }
            for row in stride(from: 0, to: 25, by: 5) {
                let old = Array(lanes[row..<(row + 5)])
                for place in 0..<5 {
                    let other: UInt64 = ~old[(place + 1) % 5] & old[(place + 2) % 5]
                    lanes[row + place] = old[place] ^ other
                }
            }
            lanes[0] ^= round
        }
    }

    mutating func absorb(_ bytes: [UInt8]) {
        for byte in bytes {
            let shift = UInt64(place % 8 * 8)
            lanes[place / 8] ^= UInt64(byte) << shift
            place += 1
            if place == Self.rate { permute(); place = 0 }
        }
    }

    mutating func squeeze(_ count: Int) -> [UInt8] {
        if !isSqueezing {
            lanes[place / 8] ^= 0x1F << UInt64(place % 8 * 8)
            lanes[Self.rate / 8 - 1] ^= 1 << 63
            permute()
            (place, isSqueezing) = (0, true)
        }
        return (0..<count).map { _ in
            if place == Self.rate { permute(); place = 0 }
            defer { place += 1 }
            return UInt8(truncatingIfNeeded: lanes[place / 8] >> UInt64(place % 8 * 8))
        }
    }
}

final class SealedHPKETests: XCTestCase {
    private func accumulated(_ count: Int, _ run: (() -> [UInt8], Int) throws -> [UInt8]) rethrows -> String {
        var source = Shake128()
        var sink = Shake128()
        let next = { () -> [UInt8] in source.squeeze(Int(source.squeeze(1)[0])) }
        for index in 0..<count { sink.absorb(try run(next, index)) }
        return hexText(sink.squeeze(16))
    }

    func testShake128() {
        var empty = Shake128()
        XCTAssertEqual(hexText(empty.squeeze(32)), "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
        var long = Shake128()
        long.absorb([UInt8](repeating: 0xA3, count: 200))
        XCTAssertEqual(hexText(long.squeeze(16)), "131ab8d2b594946b9c81333f9bb6e0ce")
    }

    /// RFC 9180's exporter, which nothing but the accumulated values needs.
    private func exported(_ exporter: [UInt8], _ context: [UInt8], _ count: Int) throws -> [UInt8] {
        guard count > 0 else { return [] }
        let suite: [UInt8] = Array("HPKE".utf8) + [0x00, 0x20, 0x00, 0x01, 0x00, 0x02]
        let length = [UInt8(count >> 8), UInt8(count & 0xFF)]
        return try SealedCrypto.expand(
            exporter, info: length + Array("HPKE-v1".utf8) + suite + Array("sec".utf8) + context, count: count)
    }

    func testTheVectorOfRFC9180WithItsThousandMessagesAndExports() throws {
        let vectors = SealedVectors.file("primitives/hpke-rfc9180.json")["vectors"].entries
        XCTAssertEqual(vectors.count, 1)
        let vector = try XCTUnwrap(vectors.first)
        XCTAssertEqual(["mode", "kem_id", "kdf_id", "aead_id"].map { vector[$0].number }, [0, 32, 1, 2])
        let recipient = try SealedHPKE.privateHalf(seed: vector["ikmR"].hex)
        XCTAssertEqual(recipient, vector["skRm"].hex)
        let publicHalf = try SealedCrypto.x25519Public(recipient)
        XCTAssertEqual(publicHalf, vector["pkRm"].hex)
        let info = vector["info"].hex
        var sender = try SealedSender(recipient: publicHalf, info: info, ephemeralSeedForTests: vector["ikmE"].hex)
        XCTAssertEqual(sender.enc, vector["enc"].hex)
        let shared = try SealedHPKE.decapsulate(sender.enc, privateHalf: recipient)
        let exporter = try SealedHPKE.schedule(shared: shared, info: info).exporter
        XCTAssertEqual(
            try accumulated(1000) { next, _ in
                let aad = next()
                return try sender.seal(next(), aad: aad)
            },
            vector["encryptions_accumulated"].text)
        XCTAssertEqual(
            try accumulated(1000) { next, index in try exported(exporter, next(), index) },
            vector["exports_accumulated"].text)
    }

    func testEveryScheduleValueAndMessageOfTheSharedCreates() throws {
        let cases = SealedVectors.file("sealing.json")["cases"].entries
            .filter { $0["recipient"]["suite"].text == SealedVectors.x25519 }
        XCTAssertEqual(cases.map { $0["name"].text }, ["managed-x25519", "pool-x25519", "pool-x25519-kept-order"])
        for entry in cases {
            let seed = entry["sender_randomness"]["ikm_e_hex"].hex
            XCTAssertEqual(
                try SealedHPKE.privateHalf(seed: seed), entry["sender_randomness"]["ephemeral_private_hex"].hex)
            let recipient = entry["recipient"]["private_hex"].hex
            let info = entry["info_hex"].hex
            var sender = try SealedSender(
                recipient: entry["recipient"]["public_b64"].base64, info: info, ephemeralSeedForTests: seed)
            XCTAssertEqual(sender.enc, entry["enc_b64"].base64)
            let shared = try SealedHPKE.decapsulate(sender.enc, privateHalf: recipient)
            let schedule = try SealedHPKE.schedule(shared: shared, info: info)
            let expected = entry["key_schedule"]
            XCTAssertEqual(shared, expected["shared_secret_hex"].hex)
            XCTAssertEqual(schedule.key, expected["key_hex"].hex)
            XCTAssertEqual(schedule.baseNonce, expected["base_nonce_hex"].hex)
            XCTAssertEqual(schedule.exporter, expected["exporter_secret_hex"].hex)
            for (index, request) in entry["requests"].entries.enumerated() {
                XCTAssertEqual(request["index"].number, index)
                XCTAssertEqual(try SealedHPKE.nonce(schedule.baseNonce, UInt64(index)), request["nonce_hex"].hex)
                let sealed = try sender.seal(request["plaintext"].utf8, aad: request["aad_hex"].hex)
                XCTAssertEqual(sealed, request["ciphertext_b64"].base64)
                guard index == 0 else { continue }
                let opened = try SealedHPKE.open(shared: shared, info: info, aad: request["aad_hex"].hex, sealed)
                XCTAssertEqual(opened, request["plaintext"].utf8)
            }
        }
    }

    private func pair() throws -> (privateHalf: [UInt8], publicHalf: [UInt8]) {
        let privateHalf = try SealedHPKE.privateHalf(seed: try SealedCrypto.random(32))
        return (privateHalf, try SealedCrypto.x25519Public(privateHalf))
    }

    private func assertFails<T>(_ run: @autoclosure () throws -> T, _ name: String = "", line: UInt = #line) {
        XCTAssertThrowsError(try run(), name, line: line) { error in
            XCTAssertTrue(error is SealedCryptoFailure, "\(error)", line: line)
        }
    }

    func testEveryContextIsFreshAndWhatWasSealedOpensOnlyAsItWasSealed() throws {
        let (key, publicHalf) = try pair()
        let info = [UInt8](repeating: 3, count: 70_000)
        let body = Array("example".utf8)
        var one = try SealedSender(recipient: publicHalf, info: info)
        var two = try SealedSender(recipient: publicHalf, info: info)
        XCTAssertNotEqual(one.enc, two.enc)
        let first = try one.seal(body, aad: [4])
        let opened = { (enc: [UInt8], key: [UInt8], info: [UInt8], aad: [UInt8], sealed: [UInt8]) in
            try SealedHPKE.open(
                shared: try SealedHPKE.decapsulate(enc, privateHalf: key), info: info, aad: aad, sealed)
        }
        XCTAssertEqual(try opened(one.enc, key, info, [4], first), body)
        XCTAssertEqual(try opened(two.enc, key, info, [], try two.seal([], aad: [])), [])
        var altered = first
        altered[0] ^= 1
        var tag = first
        tag[tag.count - 1] ^= 1
        for (name, sealed) in [("a changed byte", altered), ("a changed tag", tag), ("nothing", []),
                               ("15 bytes", Array(first.prefix(15))), ("16 bytes", Array(first.prefix(16))),
                               ("the second message", try one.seal(body, aad: [4]))] {
            assertFails(try opened(one.enc, key, info, [4], sealed), name)
        }
        assertFails(try opened(two.enc, key, info, [4], first))
        assertFails(try opened(one.enc, try pair().privateHalf, info, [4], first))
        assertFails(try opened(one.enc, key, Array(info.dropFirst()), [4], first))
        assertFails(try opened(one.enc, key, info, [], first))
    }

    /// A message that failed ends its context: going on would use the number again or leave one out.
    func testASenderIsClosedByAMessageThatFailed() throws {
        let recipient = try pair().publicHalf
        var sender = try SealedSender(recipient: recipient, info: [])
        sender.nextNumberForTests = .max
        assertFails(try sender.seal([1], aad: []))
        sender.nextNumberForTests = 0
        assertFails(try sender.seal([1], aad: []))
    }

    func testInputsOfAnotherLengthAndTheEndOfTheNumbersAreRefused() throws {
        let (key, publicHalf) = try pair()
        for length in [0, 31, 33] {
            let wrong = [UInt8](repeating: 9, count: length)
            assertFails(try SealedCrypto.x25519Public(wrong))
            assertFails(try SealedHPKE.privateHalf(seed: wrong))
            assertFails(try SealedSender(recipient: wrong, info: []))
            assertFails(try SealedSender(recipient: publicHalf, info: [], ephemeralSeedForTests: wrong))
            assertFails(try SealedHPKE.decapsulate(wrong, privateHalf: key))
            assertFails(try SealedHPKE.checkPublicHalf(wrong))
            assertFails(try SealedHPKE.schedule(shared: wrong, info: []))
            assertFails(try SealedCrypto.x25519(key, wrong))
            assertFails(try SealedCrypto.x25519(wrong, publicHalf))
        }
        assertFails(try SealedHPKE.nonce([UInt8](repeating: 0, count: 11), 0))
        assertFails(try SealedHPKE.nonce([UInt8](repeating: 0, count: 12), .max))
        XCTAssertEqual(
            hexText(try SealedHPKE.nonce([UInt8](repeating: 0, count: 12), .max - 1)), "00000000" + "fffffffffffffffe")
        XCTAssertEqual(
            hexText(try SealedHPKE.nonce([UInt8](repeating: 0xFF, count: 12), 1)), String(repeating: "f", count: 23) + "e")
    }

    func testAPublicHalfOfSmallOrderIsRefusedBothWays() throws {
        let key = try pair().privateHalf
        var one = [UInt8](repeating: 0, count: 32)
        one[0] = 1
        for low in [[UInt8](repeating: 0, count: 32), one] {
            assertFails(try SealedSender(recipient: low, info: []))
            assertFails(try SealedHPKE.decapsulate(low, privateHalf: key))
            assertFails(try SealedHPKE.checkPublicHalf(low))
            refused("public_key_unusable") { try SealedRecipient.checkPublicHalf(.x25519, low) }
        }
        // CryptoKit refuses such a point by itself. This check does not rest on that.
        assertFails(try SealedCrypto.nonzero([UInt8](repeating: 0, count: 32)))
        XCTAssertEqual(try SealedCrypto.nonzero(one), one)
        XCTAssertNoThrow(try SealedRecipient.checkPublicHalf(.x25519, try pair().publicHalf))
    }

    func testTheOtherSuiteIsRefusedByName() {
        refused("xwing_unavailable") {
            try SealedRecipient.checkPublicHalf(.xwing, [UInt8](repeating: 1, count: 1216))
        }
        refused("xwing_unavailable") { try SealedRecipient.publicHalf(.xwing, seed: [UInt8](repeating: 1, count: 32)) }
        refused("xwing_unavailable") { try SealedRecipient.opens(.xwing, seed: [UInt8](repeating: 1, count: 32)) }
    }

    // MARK: - A key that is kept elsewhere

    private struct Elsewhere: ExternalResultKey {
        var suite = SealedVectors.x25519
        var publicKey = Data()
        var name = "unit"
        let shared: @Sendable (Data) async throws -> Data
        func decapsulate(_ enc: Data) async throws -> Data { try await shared(enc) }
    }

    func testAKeyKeptElsewhereOpensWithItsSharedSecret() async throws {
        let (key, publicHalf) = try pair()
        var sender = try SealedSender(recipient: publicHalf, info: [7])
        let sealed = try sender.seal([1, 2, 3], aad: [])
        let open = try SealedRecipient.opens(Elsewhere { enc in
            Data(try SealedHPKE.decapsulate(Array(enc), privateHalf: key))
        })
        let opened = try await open(sender.enc, [7], sealed)
        XCTAssertEqual(opened, [1, 2, 3])
        await refused("hpke_open") { try await open(sender.enc, [8], sealed) }
        for length in [0, 31, 33] {
            let wrong = try SealedRecipient.opens(Elsewhere { _ in Data(count: length) })
            await refused("invalid_shared_secret") { try await wrong(sender.enc, [7], sealed) }
        }
    }

    func testWhatAKeyKeptElsewhereThrowsGoesOnAsItIs() async throws {
        struct Locked: Error {}
        let open = try SealedRecipient.opens(Elsewhere { _ in throw Locked() })
        do {
            _ = try await open([], [], [])
            XCTFail("opened")
        } catch is Locked {}
        refused("xwing_unavailable") { try SealedRecipient.opens(Elsewhere(suite: SealedVectors.xwing) { $0 }) }
        refused("unknown_suite") { try SealedRecipient.opens(Elsewhere(suite: "other") { $0 }) }
    }

    /// A key store can wait for a person. A cancelled call does not wait for it.
    func testACancelledCallDoesNotWaitForAKeyKeptElsewhere() async throws {
        let asked = expectation(description: "asked")
        let open = try SealedRecipient.opens(Elsewhere { _ in
            asked.fulfill()
            return await withCheckedContinuation { waiting in
                DispatchQueue.global().asyncAfter(deadline: .now() + 20) { waiting.resume(returning: Data(count: 32)) }
            }
        })
        let call = Task { try await open([], [], []) }
        await fulfillment(of: [asked], timeout: 10)
        let start = Date()
        call.cancel()
        do {
            _ = try await call.value
            XCTFail("opened")
        } catch is CancellationError {}
        XCTAssertLessThan(Date().timeIntervalSince(start), 10)
    }

    /// A context, a schedule and an answer print nothing of what they hold.
    func testNothingThatHoldsAKeyPrintsIt() throws {
        let sender = try SealedSender(recipient: try pair().publicHalf, info: [], ephemeralSeedForTests: Array(0..<32))
        let schedule = try SealedHPKE.schedule(shared: Array(0..<32), info: [])
        for value in [sender, schedule] as [Any] {
            var dumped = ""
            dump(value, to: &dumped)
            for text in ["\(value)", String(reflecting: value), dumped] {
                XCTAssertFalse(text.contains("key"), text)
                XCTAssertFalse(text.contains("["), text)
            }
        }
    }
}
#endif
