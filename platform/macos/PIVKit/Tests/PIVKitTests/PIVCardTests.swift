@testable import PIVKit
import XCTest

/// The PIV command layer against MockPIVCard, which behaves like SafeCAC's
/// card application.
final class PIVCardTests: XCTestCase {
    private let extendedReader = LinkLimits.choose(cardSupportsExtended: true, protocolIsT1: true, readerMaxInput: 65544, readerMaxOutput: 65544)

    private func connect(_ mock: MockPIVCard, limits: LinkLimits = .short) throws -> PIVCard {
        let card = PIVCard(channel: APDUChannel(transport: mock, limits: limits))
        try card.select()
        return card
    }

    private func template(_ inputTag: UInt32, _ input: [UInt8]) -> [UInt8] {
        TLV.encode(tag: 0x7C, value: TLV.encode(tag: 0x82, value: []) + TLV.encode(tag: inputTag, value: input))
    }

    func testSelectReadsTheApplicationTemplate() throws {
        let mock = MockPIVCard()
        let properties = try PIVCard(channel: APDUChannel(transport: mock)).select()
        XCTAssertEqual(properties.label, "PQ-PIV")
        XCTAssertEqual(properties.algorithms, mock.algorithms)
        XCTAssertEqual(mock.received.first, hex("00 A4 04 00 09") + PIV.applicationID + hex("00"))
    }

    func testMissingObjectsAreNil() throws {
        let card = try connect(MockPIVCard())
        XCTAssertNil(try card.getData(PIVSlot.authentication.certificateTag))
        XCTAssertNil(try card.readCertificate(.pqAuthentication))
    }

    func testReadsALargeCertificateWithShortAPDUs() throws {
        let mock = MockPIVCard()
        let certificate = sampleCertificate(lines: 180)
        let content = CertificateContainer.build(certificate: certificate)
        mock.objects[PIVSlot.pqAuthentication.certificateTag] = content
        let card = try connect(mock)
        let stored = try XCTUnwrap(try card.readCertificate(.pqAuthentication))
        XCTAssertEqual(stored.der, certificate)
        XCTAssertFalse(stored.wasCompressed)
        // GET DATA 5FC1A5 as a short case 4 APDU, then GET RESPONSE for each
        // further 256 bytes of the reply.
        XCTAssertTrue(mock.received.contains(hex("00 CB 3F FF 05 5C 03 5F C1 A5 00")))
        let replySize = TLV.encode(tag: 0x53, value: content).count
        let getResponses = mock.received.filter { $0.count == 5 && $0[1] == 0xC0 }
        XCTAssertEqual(getResponses.count, (replySize - 1) / 256)
        XCTAssertFalse(mock.received.contains(where: isExtended))
    }

    func testReadsALargeCertificateInOneExtendedAPDU() throws {
        let mock = MockPIVCard()
        let certificate = sampleCertificate(lines: 180)
        mock.objects[PIVSlot.pqAuthentication.certificateTag] = CertificateContainer.build(certificate: certificate)
        let card = try connect(mock, limits: extendedReader)
        let before = mock.received.count
        XCTAssertEqual(try card.readCertificate(.pqAuthentication)?.der, certificate)
        XCTAssertEqual(Array(mock.received[before..<mock.received.count]), [hex("00 CB 3F FF 00 00 05 5C 03 5F C1 A5 00 00")])
    }

    func testACardThatRefusesExtendedLengthStillWorksWithShortAPDUs() throws {
        let mock = MockPIVCard()
        mock.acceptsExtended = false
        XCTAssertThrowsError(try connect(mock, limits: extendedReader)) {
            XCTAssertEqual($0 as? PIVError, .status(0x6700))
        }
        XCTAssertNoThrow(try connect(mock, limits: .short))
    }

    func testReadsACompressedCertificate() throws {
        let mock = MockPIVCard()
        mock.objects[PIVSlot.authentication.certificateTag] = CertificateContainer.build(certificate: Vectors.gzipDynamic, certInfo: 0x01)
        let stored = try XCTUnwrap(try connect(mock).readCertificate(.authentication))
        XCTAssertEqual(stored.der, sampleCertificate())
        XCTAssertTrue(stored.wasCompressed)
    }

    func testPINTriesAndBlocking() throws {
        let mock = MockPIVCard()
        let card = try connect(mock)
        XCTAssertEqual(try card.pinTriesLeft(), 3)
        XCTAssertThrowsError(try card.verify(pin: "654321")) {
            XCTAssertEqual($0 as? PIVError, .wrongPIN(retriesLeft: 2))
        }
        try card.verify(pin: "123456")
        XCTAssertNil(try card.pinTriesLeft())
        XCTAssertEqual(mock.received.last, hex("00 20 00 80"))
        XCTAssertTrue(mock.received.contains(hex("00 20 00 80 08 31 32 33 34 35 36 FF FF")))

        XCTAssertThrowsError(try card.verify(pin: "000000"))
        XCTAssertThrowsError(try card.verify(pin: "000000")) {
            XCTAssertEqual($0 as? PIVError, .wrongPIN(retriesLeft: 1))
        }
        XCTAssertThrowsError(try card.verify(pin: "000000")) {
            XCTAssertEqual($0 as? PIVError, .pinBlocked)
        }
        XCTAssertEqual(try card.pinTriesLeft(), 0)
        XCTAssertThrowsError(try card.verify(pin: "123456")) {
            XCTAssertEqual($0 as? PIVError, .pinBlocked)
        }
    }

    func testAMalformedPINNeverReachesTheCard() throws {
        let mock = MockPIVCard()
        let card = try connect(mock)
        let before = mock.received.count
        XCTAssertThrowsError(try card.verify(pin: "12345")) {
            XCTAssertEqual($0 as? PIVError, .invalidPINFormat)
        }
        XCTAssertEqual(mock.received.count, before)
        XCTAssertEqual(mock.retries, 3)
    }

    func testECDSANeedsThePINAndSendsAFittedDigest() throws {
        let mock = MockPIVCard()
        let signature = try XCTUnwrap(ECDSA.derSignature(rawRS: [UInt8](repeating: 0x11, count: 48) + [UInt8](repeating: 0x22, count: 48)))
        mock.authenticateResult = signature
        let card = try connect(mock)
        // A SHA-256 digest for a P-384 key is left-padded to 48 bytes.
        let digest = [UInt8](repeating: 0xAB, count: 32)
        XCTAssertThrowsError(try card.signDigest(slot: .authentication, algorithm: .eccP384, digest: digest)) {
            XCTAssertEqual($0 as? PIVError, .securityStatusNotSatisfied)
        }
        try card.verify(pin: "123456")
        XCTAssertEqual(try card.signDigest(slot: .authentication, algorithm: .eccP384, digest: digest), signature)
        let call = try XCTUnwrap(mock.authenticateCalls.last)
        XCTAssertEqual(call.algorithm, 0x14)
        XCTAssertEqual(call.key, 0x9A)
        XCTAssertEqual(call.data, template(0x81, [UInt8](repeating: 0, count: 16) + digest))
    }

    func testARawECDSASignatureBecomesDER() throws {
        let mock = MockPIVCard()
        let r = [UInt8](repeating: 0x81, count: 32)
        let s = hex("00 00") + [UInt8](repeating: 0x7F, count: 30)
        mock.authenticateResult = r + s
        let card = try connect(mock)
        try card.verify(pin: "123456")
        let signature = try card.signDigest(slot: .authentication, algorithm: .eccP256, digest: [UInt8](repeating: 0x01, count: 64))
        XCTAssertEqual(signature, hex("30 43 02 21 00") + r + hex("02 1E") + [UInt8](repeating: 0x7F, count: 30))
        // A SHA-512 digest for a P-256 key keeps its leftmost 32 bytes.
        XCTAssertEqual(mock.authenticateCalls.last?.data, template(0x81, [UInt8](repeating: 0x01, count: 32)))
    }

    func testTheDigitalSignatureKeyNeedsThePINEveryTime() throws {
        let mock = MockPIVCard()
        mock.authenticateResult = try XCTUnwrap(ECDSA.derSignature(rawRS: [UInt8](repeating: 0x01, count: 64)))
        let card = try connect(mock)
        try card.verify(pin: "123456")
        XCTAssertNoThrow(try card.signDigest(slot: .signature, algorithm: .eccP256, digest: [UInt8](repeating: 0x02, count: 32)))
        XCTAssertThrowsError(try card.signDigest(slot: .signature, algorithm: .eccP256, digest: [UInt8](repeating: 0x02, count: 32))) {
            XCTAssertEqual($0 as? PIVError, .securityStatusNotSatisfied)
        }
    }

    func testCardAuthenticationWorksWithoutThePIN() throws {
        let mock = MockPIVCard()
        mock.authenticateResult = try XCTUnwrap(ECDSA.derSignature(rawRS: [UInt8](repeating: 0x01, count: 64)))
        let card = try connect(mock)
        XCTAssertNoThrow(try card.signDigest(slot: .cardAuthentication, algorithm: .eccP256, digest: [UInt8](repeating: 0x02, count: 32)))
    }

    func testRSA2048ChainsInShortAPDUsAndPadsTheResult() throws {
        let mock = MockPIVCard()
        // The card dropped the result's leading zero byte.
        mock.authenticateResult = [UInt8](repeating: 0x5A, count: 255)
        let card = try connect(mock)
        try card.verify(pin: "123456")
        let before = mock.received.count
        let block = [UInt8](repeating: 0x42, count: 256)
        let result = try card.rsaPrivate(slot: .keyManagement, algorithm: .rsa2048, block: block)
        XCTAssertEqual(result, [0x00] + [UInt8](repeating: 0x5A, count: 255))
        XCTAssertEqual(mock.authenticateCalls.last?.data, template(0x81, block))
        // 7C 82 01 06 { 82 00, 81 82 01 00 <256 bytes> } is 266 bytes: a
        // chained block of 255, the last 11 with Le, then GET RESPONSE for
        // the 6 bytes left of a 262-byte reply.
        let sent = Array(mock.received[before..<mock.received.count])
        XCTAssertEqual(sent.count, 3)
        XCTAssertEqual(Array(sent[0].prefix(5)), hex("10 87 07 9D FF"))
        XCTAssertEqual(sent[0].count, 5 + 255)
        XCTAssertEqual(Array(sent[1].prefix(5)), hex("00 87 07 9D 0B"))
        XCTAssertEqual(sent[1].count, 5 + 11 + 1)
        XCTAssertEqual(sent[2], hex("00 C0 00 00 06"))
    }

    func testRSAInputMustFitTheModulus() throws {
        let card = try connect(MockPIVCard())
        XCTAssertThrowsError(try card.rsaPrivate(slot: .keyManagement, algorithm: .rsa2048, block: [UInt8](repeating: 1, count: 257)))
        XCTAssertThrowsError(try card.rsaPrivate(slot: .keyManagement, algorithm: .eccP256, block: [UInt8](repeating: 1, count: 32)))
    }

    func testECDHSendsThePeerPointInTag85() throws {
        let mock = MockPIVCard()
        mock.authenticateResult = [UInt8](repeating: 0x33, count: 48)
        let card = try connect(mock)
        try card.verify(pin: "123456")
        let peer = [0x04] + [UInt8](repeating: 0x10, count: 96)
        XCTAssertEqual(try card.ecdh(slot: .keyManagement, algorithm: .eccP384, peerPoint: peer), mock.authenticateResult)
        XCTAssertEqual(mock.authenticateCalls.last?.algorithm, 0x14)
        XCTAssertEqual(mock.authenticateCalls.last?.key, 0x9D)
        XCTAssertEqual(mock.authenticateCalls.last?.data, template(0x85, peer))
        // A point for another curve, and a key that is not for key management.
        XCTAssertThrowsError(try card.ecdh(slot: .keyManagement, algorithm: .eccP384, peerPoint: [0x04] + [UInt8](repeating: 0x10, count: 64)))
        XCTAssertThrowsError(try card.ecdh(slot: .authentication, algorithm: .eccP384, peerPoint: peer))
    }

    func testMLDSASignatureComesBackWholeThroughGetResponse() throws {
        let mock = MockPIVCard()
        let signature = (0..<4627).map { UInt8($0 & 0xFF) }
        mock.authenticateResult = signature
        let card = try connect(mock)
        try card.verify(pin: "123456")
        let message = Array("TLS 1.3, client CertificateVerify".utf8)
        XCTAssertEqual(try card.signMLDSA(slot: .pqAuthentication, message: message), signature)
        let call = try XCTUnwrap(mock.authenticateCalls.last)
        XCTAssertEqual(call.algorithm, 0xD5)
        XCTAssertEqual(call.key, 0xBA)
        XCTAssertEqual(call.data, template(0x81, message))
        XCTAssertThrowsError(try card.signMLDSA(slot: .authentication, message: message))
        XCTAssertThrowsError(try card.signMLDSA(slot: .pqKeyManagement, message: message))
    }

    func testMLKEMDecapsulationChainsTheCiphertext() throws {
        let mock = MockPIVCard()
        mock.authenticateResult = [UInt8](repeating: 0x99, count: 32)
        let card = try connect(mock)
        try card.verify(pin: "123456")
        let before = mock.received.count
        let ciphertext = [UInt8](repeating: 0xC7, count: 1568)
        XCTAssertEqual(try card.decapsulate(slot: .pqKeyManagement, ciphertext: ciphertext), mock.authenticateResult)
        XCTAssertEqual(mock.authenticateCalls.last?.algorithm, 0xE5)
        XCTAssertEqual(mock.authenticateCalls.last?.key, 0xBD)
        XCTAssertEqual(mock.authenticateCalls.last?.data, template(0x85, ciphertext))
        // 1,578 bytes of command data: six chained blocks of 255, then 48.
        let sent = Array(mock.received[before..<mock.received.count])
        XCTAssertEqual(sent.map { $0[0] }, [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x00])
        XCTAssertEqual(sent.last?[4], 48)
    }

    func testMLKEMInOneExtendedAPDU() throws {
        let mock = MockPIVCard()
        mock.authenticateResult = [UInt8](repeating: 0x99, count: 32)
        let card = try connect(mock, limits: extendedReader)
        try card.verify(pin: "123456")
        let before = mock.received.count
        XCTAssertEqual(try card.decapsulate(slot: .pqKeyManagement, ciphertext: [UInt8](repeating: 0xC7, count: 1568)), mock.authenticateResult)
        let sent = Array(mock.received[before..<mock.received.count])
        XCTAssertEqual(sent.count, 1)
        XCTAssertTrue(isExtended(sent[0]))
    }
}
