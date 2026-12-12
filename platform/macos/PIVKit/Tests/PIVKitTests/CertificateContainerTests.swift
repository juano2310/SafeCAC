@testable import PIVKit
import XCTest

final class CertificateContainerTests: XCTestCase {
    private func reply(_ content: [UInt8]) -> [UInt8] {
        TLV.encode(tag: 0x53, value: content)
    }

    func testPlainCertificate() throws {
        let sample = sampleCertificate()
        let stored = try XCTUnwrap(try CertificateContainer.parse(reply(CertificateContainer.build(certificate: sample))))
        XCTAssertEqual(stored, StoredCertificate(der: sample, wasCompressed: false, storedSize: sample.count))
    }

    func testCompressedCertificate() throws {
        let content = CertificateContainer.build(certificate: Vectors.gzipDynamic, certInfo: 0x01)
        let stored = try XCTUnwrap(try CertificateContainer.parse(reply(content)))
        XCTAssertEqual(stored.der, sampleCertificate())
        XCTAssertTrue(stored.wasCompressed)
        XCTAssertEqual(stored.storedSize, Vectors.gzipDynamic.count)
    }

    func testZlibCompressedCertificate() throws {
        let content = CertificateContainer.build(certificate: Vectors.zlibDefault, certInfo: 0x01)
        XCTAssertEqual(try CertificateContainer.parse(reply(content))?.der, sampleCertificate())
    }

    func testGzipDataIsInflatedEvenWhenCertInfoSaysPlain() throws {
        let content = CertificateContainer.build(certificate: Vectors.gzipFixed, certInfo: 0x00)
        let stored = try XCTUnwrap(try CertificateContainer.parse(reply(content)))
        XCTAssertEqual(stored.der, sampleCertificate())
        XCTAssertTrue(stored.wasCompressed)
    }

    func testMissingCertInfoMeansPlain() throws {
        let sample = sampleCertificate()
        let stored = try CertificateContainer.parse(reply(TLV.encode(tag: 0x70, value: sample)))
        XCTAssertEqual(stored?.der, sample)
    }

    func testContainerWithoutThe53Wrapper() throws {
        let sample = sampleCertificate()
        XCTAssertEqual(try CertificateContainer.parse(CertificateContainer.build(certificate: sample))?.der, sample)
    }

    func testPaddingAfterTheLastElement() throws {
        let sample = sampleCertificate()
        let content = CertificateContainer.build(certificate: sample) + [0x00, 0xFF, 0xFF]
        XCTAssertEqual(try CertificateContainer.parse(reply(content))?.der, sample)
    }

    func testEmptyContainersHoldNoCertificate() throws {
        XCTAssertNil(try CertificateContainer.parse(hex("53 00")))
        XCTAssertNil(try CertificateContainer.parse(reply(hex("71 01 00 FE 00"))))
        XCTAssertNil(try CertificateContainer.parse(reply(hex("70 00 71 01 00 FE 00"))))
    }

    func testCorruptCompressedDataIsAnError() {
        var corrupt = Vectors.gzipDynamic
        corrupt[20] ^= 0xFF
        let content = CertificateContainer.build(certificate: corrupt, certInfo: 0x01)
        XCTAssertThrowsError(try CertificateContainer.parse(reply(content))) {
            XCTAssertEqual($0 as? PIVError, .compressedDataInvalid)
        }
    }

    func testAnotherObjectIsAnError() {
        XCTAssertThrowsError(try CertificateContainer.parse(hex("7E 03 4F 01 00"))) {
            XCTAssertEqual($0 as? PIVError, .malformedResponse)
        }
        XCTAssertThrowsError(try CertificateContainer.parse([]))
    }

    func testBuildMatchesTheSafeCACHostTools() {
        // crates/pqpiv-host/src/client.rs put_certificate: 70 cert, 71 00, FE 00.
        XCTAssertEqual(CertificateContainer.build(certificate: hex("30 00")), hex("70 02 30 00 71 01 00 FE 00"))
    }
}
