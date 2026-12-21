import XCTest
@testable import LibGeoSwift

final class LibGeoSwiftTests: XCTestCase {
    private func makeSeed(_ tag: UInt8) -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        for i in 0..<32 {
            bytes[i] = UInt8((Int(tag) * 37 + i * 13 + 7) & 0xFF)
        }
        return Data(bytes)
    }

    func testMetadataAndSha256() throws {
        XCTAssertEqual(LibGeo.apiVersion, 1)
        XCTAssertEqual(LibGeo.versionString, "0.2.0")
        try LibGeo.initialize()
        XCTAssertGreaterThan(LibGeo.maxSignatureSize, 100)
        XCTAssertEqual(LibGeo.maxRawTxSize, 100_000)
        XCTAssertEqual(LibGeo.publicKeySize, 897)

        let digest = try LibGeo.sha256(Data("abc".utf8))
        let hex = digest.map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }

    func testKeysAddressesAndMultisig() throws {
        var rng1 = try LibGeo.generatePrivateKey()
        let rng2 = try LibGeo.generatePrivateKey()
        XCTAssertEqual(rng1.count, 32)
        XCTAssertNotEqual(rng1, rng2)
        LibGeo.secureZero(&rng1)
        XCTAssertTrue(rng1.allSatisfy { $0 == 0 })

        let sk0 = makeSeed(1)
        let sk1 = makeSeed(2)
        let pk0 = try LibGeo.derivePublicKey(privateKey32: sk0)
        XCTAssertEqual(pk0.count, 897)
        let addr0 = try LibGeo.deriveAddress(privateKey32: sk0)
        XCTAssertEqual(addr0, try LibGeo.address(fromPublicKey: pk0))
        XCTAssertTrue(try LibGeo.verifyAddress(addr0))
        XCTAssertFalse(try LibGeo.verifyAddress("GEO_INVALID"))

        let addr1 = try LibGeo.deriveAddress(privateKey32: sk1)
        let ms = try LibGeo.multisigCreate(m: 2, n: 2, participants: [addr0, addr1])
        XCTAssertTrue(ms.hasPrefix("GEOM"))
        XCTAssertTrue(try LibGeo.multisigVerify(ms))
    }

    func testTransactionRoundTripAndFees() throws {
        XCTAssertEqual(try LibGeo.estimateMinFee(forSerializedSize: 0), 500)
        XCTAssertEqual(try LibGeo.estimateMinFee(forSerializedSize: 1000), 2000)

        let sk0 = makeSeed(1)
        let sk1 = makeSeed(2)
        let pk0 = try LibGeo.derivePublicKey(privateKey32: sk0)
        let addr0 = try LibGeo.deriveAddress(privateKey32: sk0)
        let addr1 = try LibGeo.deriveAddress(privateKey32: sk1)

        let tx = try GeoTransaction()
        try tx.setHeader(version: 2, type: 0, timestamp: 1_700_000_000, lockTime: 42)
        try tx.addInput(prevTxHash32: makeSeed(10), vout: 0, sequence: 0xFFFF_FFFF)
        try tx.addInput(prevTxHash32: makeSeed(11), vout: 1, sequence: 0xFFFF_FFFE)
        try tx.addOutput(value: 100_000_000, address: addr1)

        XCTAssertEqual(try tx.inputCount(), 2)
        XCTAssertEqual(try tx.outputCount(), 1)
        XCTAssertGreaterThanOrEqual(try tx.estimateMinFee(), 500)
        XCTAssertEqual(try tx.getHeader(), TxHeader(version: 2, type: 0, timestamp: 1_700_000_000, lockTime: 42))
        XCTAssertEqual(try tx.getOutput(at: 0), TxOutput(value: 100_000_000, address: addr1))

        let signingHash = try tx.signingHash()
        let rawUnsigned = try tx.serialize()
        XCTAssertEqual(rawUnsigned.count, try tx.serializedSize())
        XCTAssertEqual(signingHash, try LibGeo.txSigningHashFromRaw(rawUnsigned))

        let sig0 = try LibGeo.txSignInput(txHash32: signingHash, inputIndex: 0, privateKey32: sk0)
        XCTAssertTrue(try LibGeo.txVerifyInputSignature(txHash32: signingHash, inputIndex: 0, signature: sig0))
        XCTAssertEqual(try LibGeo.txRecoverInputSignerAddress(txHash32: signingHash, inputIndex: 0, signature: sig0), addr0)
        try tx.setInputSignature(inputIndex: 0, signature: sig0)
        XCTAssertEqual(try tx.signingHash(), signingHash)

        try tx.signInputInplace(inputIndex: 1, privateKey32: sk1)
        XCTAssertTrue(try tx.verifyInput(inputIndex: 0))
        XCTAssertTrue(try tx.verifyInput(inputIndex: 1))
        XCTAssertTrue(try tx.verify())
        XCTAssertEqual(try tx.getInputSignature(at: 0), sig0)
        XCTAssertEqual(try tx.getInputPublicKey(at: 0), pk0)
        XCTAssertEqual(try tx.getInputSignatureHash(at: 0).count, 32)

        let rawSigned = try tx.serialize()
        let txHash = try tx.hash()
        XCTAssertEqual(txHash, try LibGeo.txHashFromRaw(rawSigned))
        XCTAssertEqual(signingHash, try LibGeo.txSigningHashFromRaw(rawSigned))

        let rt = try GeoTransaction.deserialize(rawSigned)
        XCTAssertTrue(try rt.verify())
        XCTAssertEqual(try rt.hash(), txHash)
    }
}
