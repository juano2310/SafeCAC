@testable import PIVKit
import XCTest

final class SlotTests: XCTestCase {
    func testSlotsMatchSafeCACsCardApplication() {
        // crates/pqpiv-core/src/consts.rs: Slot::id and Slot::certificate_object.
        let expected: [(UInt8, UInt32)] = [
            (0x9A, 0x5FC105), (0x9C, 0x5FC10A), (0x9D, 0x5FC10B), (0x9E, 0x5FC101),
            (0xBA, 0x5FC1A5), (0xBC, 0x5FC1AA), (0xBD, 0x5FC1AB), (0xBE, 0x5FC1A1),
        ]
        XCTAssertEqual(PIVSlot.all.count, expected.count)
        for (slot, pair) in zip(PIVSlot.all, expected) {
            XCTAssertEqual(slot.keyReference, pair.0)
            XCTAssertEqual(slot.certificateTag, pair.1)
            XCTAssertEqual(PIVSlot.withKeyReference(pair.0), slot)
            XCTAssertEqual(PIVSlot.withCertificateTag(pair.1), slot)
        }
        XCTAssertEqual(PIVSlot.classical.map { $0.keyReference }, [0x9A, 0x9C, 0x9D, 0x9E])
        XCTAssertEqual(PIVSlot.postQuantum.map { $0.keyReference }, [0xBA, 0xBC, 0xBD, 0xBE])
        XCTAssertTrue(PIVSlot.postQuantum.allSatisfy { $0.isPostQuantum })
        XCTAssertFalse(PIVSlot.classical.contains { $0.isPostQuantum })
    }

    func testUnknownReferencesAreNotSlots() {
        XCTAssertNil(PIVSlot.withKeyReference(0x9B)) // the card management key
        XCTAssertNil(PIVSlot.withKeyReference(0x80)) // the PIN
        XCTAssertNil(PIVSlot.withCertificateTag(PIV.chuidTag))
    }

    func testRolesPINPoliciesAndCounterparts() {
        XCTAssertEqual(PIVSlot.authentication.pinPolicy, .once)
        XCTAssertEqual(PIVSlot.signature.pinPolicy, .always)
        XCTAssertEqual(PIVSlot.keyManagement.pinPolicy, .once)
        XCTAssertEqual(PIVSlot.cardAuthentication.pinPolicy, .never)
        XCTAssertEqual(PIVSlot.pqSignature.pinPolicy, .always)
        XCTAssertEqual(PIVSlot.pqCardAuthentication.pinPolicy, .never)
        for slot in PIVSlot.all {
            XCTAssertEqual(slot.counterpart.role, slot.role)
            XCTAssertNotEqual(slot.counterpart.isPostQuantum, slot.isPostQuantum)
            XCTAssertEqual(slot.counterpart.counterpart, slot)
        }
        XCTAssertEqual(PIVSlot.authentication.counterpart, .pqAuthentication)
        XCTAssertEqual(PIVSlot.pqKeyManagement.counterpart, .keyManagement)
    }

    func testEachStackKeepsToItsOwnAlgorithms() {
        for slot in PIVSlot.classical {
            XCTAssertTrue(slot.allows(.rsa2048))
            XCTAssertTrue(slot.allows(.rsa3072))
            XCTAssertTrue(slot.allows(.eccP256))
            XCTAssertTrue(slot.allows(.eccP384))
            XCTAssertFalse(slot.allows(.mlDsa87))
            XCTAssertFalse(slot.allows(.mlKem1024))
        }
        XCTAssertTrue(PIVSlot.pqAuthentication.allows(.mlDsa87))
        XCTAssertFalse(PIVSlot.pqAuthentication.allows(.mlKem1024))
        XCTAssertTrue(PIVSlot.pqSignature.allows(.mlDsa87))
        XCTAssertTrue(PIVSlot.pqKeyManagement.allows(.mlKem1024))
        XCTAssertFalse(PIVSlot.pqKeyManagement.allows(.mlDsa87))
        XCTAssertTrue(PIVSlot.pqCardAuthentication.allows(.mlDsa87))
        XCTAssertTrue(PIVSlot.pqCardAuthentication.allows(.mlKem1024))
        XCTAssertFalse(PIVSlot.pqCardAuthentication.allows(.eccP256))
    }

    func testOnlyPIVAuthenticationSignsInToTheMac() {
        XCTAssertEqual(PIVSlot.all.filter { $0.isSuitableForLogin }, [.authentication])
    }

    func testDisplayNames() {
        XCTAssertEqual(PIVSlot.authentication.displayName, "PIV Authentication (9A)")
        XCTAssertEqual(PIVSlot.cardAuthentication.displayName, "Card Authentication (9E)")
        XCTAssertEqual(PIVSlot.pqKeyManagement.displayName, "Post-quantum Key Management (BD)")
    }

    func testAlgorithmIdentifiers() {
        // SP 800-78 values, YubiKey's RSA 4096 and SafeCAC's provisional pair.
        XCTAssertEqual(PIVAlgorithm.rsa1024.rawValue, 0x06)
        XCTAssertEqual(PIVAlgorithm.rsa2048.rawValue, 0x07)
        XCTAssertEqual(PIVAlgorithm.rsa3072.rawValue, 0x05)
        XCTAssertEqual(PIVAlgorithm.rsa4096.rawValue, 0x16)
        XCTAssertEqual(PIVAlgorithm.eccP256.rawValue, 0x11)
        XCTAssertEqual(PIVAlgorithm.eccP384.rawValue, 0x14)
        XCTAssertEqual(PIVAlgorithm.mlDsa87.rawValue, 0xD5)
        XCTAssertEqual(PIVAlgorithm.mlKem1024.rawValue, 0xE5)
        XCTAssertEqual(PIVAlgorithm.rsa3072.size, 384)
        XCTAssertEqual(PIVAlgorithm.eccP384.size, 48)
        XCTAssertTrue(PIVAlgorithm.mlDsa87.isPostQuantum)
        XCTAssertFalse(PIVAlgorithm.mlDsa87.isRSA || PIVAlgorithm.mlDsa87.isECC)
    }

    func testClassicalAlgorithmFromKeyTypeAndSize() {
        XCTAssertEqual(PIVAlgorithm.classical(family: .rsa, bits: 2048), .rsa2048)
        XCTAssertEqual(PIVAlgorithm.classical(family: .rsa, bits: 3072), .rsa3072)
        XCTAssertEqual(PIVAlgorithm.classical(family: .ec, bits: 256), .eccP256)
        XCTAssertEqual(PIVAlgorithm.classical(family: .ec, bits: 384), .eccP384)
        XCTAssertNil(PIVAlgorithm.classical(family: .ec, bits: 521))
        XCTAssertNil(PIVAlgorithm.classical(family: .rsa, bits: 1536))
    }
}
