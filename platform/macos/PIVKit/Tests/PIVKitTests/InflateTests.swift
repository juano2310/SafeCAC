@testable import PIVKit
import XCTest

final class InflateTests: XCTestCase {
    private let limit = CertificateContainer.maxCertificateSize

    func testChecksumsMatchTheirReferenceValues() {
        XCTAssertEqual(Decompressor.crc32(Array("123456789".utf8)), 0xCBF4_3926)
        XCTAssertEqual(Decompressor.adler32(Array("Wikipedia".utf8)), 0x11E6_0398)
        XCTAssertEqual(Decompressor.crc32(sampleCertificate()), Vectors.sampleCRC32)
    }

    func testDynamicHuffmanBlocks() throws {
        XCTAssertEqual(try Decompressor.gunzip(Vectors.gzipDynamic, maxOutput: limit), sampleCertificate())
    }

    func testFixedHuffmanBlocks() throws {
        XCTAssertEqual(try Decompressor.gunzip(Vectors.gzipFixed, maxOutput: limit), sampleCertificate())
    }

    func testStoredBlocks() throws {
        let sample = sampleCertificate()
        let one = Vectors.storedGzip(sample, crc: Vectors.sampleCRC32)
        XCTAssertEqual(try Decompressor.gunzip(one, maxOutput: limit), sample)
        let two = Vectors.storedGzip(sample, crc: Vectors.sampleCRC32, split: 1000)
        XCTAssertEqual(try Decompressor.gunzip(two, maxOutput: limit), sample)
    }

    func testEveryOptionalGzipHeaderField() throws {
        XCTAssertEqual(try Decompressor.gunzip(Vectors.gzipAllFlags, maxOutput: limit), sampleCertificate())
    }

    func testZlibFraming() throws {
        XCTAssertEqual(try Decompressor.zlibInflate(Vectors.zlibDefault, maxOutput: limit), sampleCertificate())
    }

    func testCertificateDecompressionPicksTheFraming() throws {
        XCTAssertEqual(try Decompressor.decompressCertificate(Vectors.gzipDynamic, maxOutput: limit), sampleCertificate())
        XCTAssertEqual(try Decompressor.decompressCertificate(Vectors.zlibDefault, maxOutput: limit), sampleCertificate())
        XCTAssertThrowsError(try Decompressor.decompressCertificate(sampleCertificate(), maxOutput: limit))
    }

    func testTrailingBytesAfterTheMemberAreIgnored() throws {
        XCTAssertEqual(try Decompressor.gunzip(Vectors.gzipDynamic + [0x00, 0x00], maxOutput: limit), sampleCertificate())
    }

    func testAWrongChecksumOrLengthIsRejected() {
        var badCRC = Vectors.gzipDynamic
        badCRC[badCRC.count - 8] ^= 0x01
        XCTAssertThrowsError(try Decompressor.gunzip(badCRC, maxOutput: limit)) {
            XCTAssertEqual($0 as? PIVError, .compressedDataInvalid)
        }
        var badSize = Vectors.gzipDynamic
        badSize[badSize.count - 4] ^= 0x01
        XCTAssertThrowsError(try Decompressor.gunzip(badSize, maxOutput: limit))
        var badAdler = Vectors.zlibDefault
        badAdler[badAdler.count - 1] ^= 0x01
        XCTAssertThrowsError(try Decompressor.zlibInflate(badAdler, maxOutput: limit))
    }

    func testTruncatedStreamsAreRejected() {
        for cut in [1, 9, 20, 100] {
            let truncated = Array(Vectors.gzipDynamic.prefix(Vectors.gzipDynamic.count - cut))
            XCTAssertThrowsError(try Decompressor.gunzip(truncated, maxOutput: limit), "cut \(cut)")
        }
    }

    func testBadHeadersAreRejected() {
        var badMagic = Vectors.gzipDynamic
        badMagic[1] = 0x8C
        XCTAssertThrowsError(try Decompressor.gunzip(badMagic, maxOutput: limit))
        var reservedFlag = Vectors.gzipDynamic
        reservedFlag[3] = 0x20
        XCTAssertThrowsError(try Decompressor.gunzip(reservedFlag, maxOutput: limit))
        var presetDictionary = Vectors.zlibDefault
        presetDictionary[1] = 0xBB // FDICT set; 78 BB is still a multiple of 31
        XCTAssertThrowsError(try Decompressor.zlibInflate(presetDictionary, maxOutput: limit))
    }

    func testOutputBeyondTheLimitIsRefused() {
        XCTAssertThrowsError(try Decompressor.gunzip(Vectors.gzipDynamic, maxOutput: 1000)) {
            XCTAssertEqual($0 as? PIVError, .decompressedTooLarge)
        }
        let stored = Vectors.storedGzip(sampleCertificate(), crc: Vectors.sampleCRC32)
        XCTAssertThrowsError(try Decompressor.gunzip(stored, maxOutput: 1000)) {
            XCTAssertEqual($0 as? PIVError, .decompressedTooLarge)
        }
    }
}
