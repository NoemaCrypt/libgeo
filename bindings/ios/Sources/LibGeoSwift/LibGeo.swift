import Foundation
import CLibGeo

public enum GeoError: Error, Equatable {
    case failed(code: Int32, message: String)
    case invalidInput(String)
}

public struct TxHeader: Equatable {
    public let version: UInt32
    public let type: UInt8
    public let timestamp: UInt64
    public let lockTime: UInt32

    public init(version: UInt32, type: UInt8, timestamp: UInt64, lockTime: UInt32) {
        self.version = version
        self.type = type
        self.timestamp = timestamp
        self.lockTime = lockTime
    }
}

public struct TxInput: Equatable {
    public let prevTxHash32: Data
    public let vout: UInt32
    public let sequence: UInt32

    public init(prevTxHash32: Data, vout: UInt32, sequence: UInt32) {
        self.prevTxHash32 = prevTxHash32
        self.vout = vout
        self.sequence = sequence
    }
}

public struct TxOutput: Equatable {
    public let value: Int64
    public let address: String

    public init(value: Int64, address: String) {
        self.value = value
        self.address = address
    }
}

private func checkStatus(_ code: geo_status_t) throws {
    guard code == GEO_OK else {
        throw GeoError.failed(code: Int32(code.rawValue), message: LibGeo.lastError())
    }
}

// withCString and strdup expose only the prefix before an embedded zero to C.
private func checkCString(_ value: String) throws {
    guard !value.utf8.contains(0) else {
        throw GeoError.invalidInput("String contains an embedded NUL character")
    }
}

public enum LibGeo {
    public static var apiVersion: UInt32 {
        geo_api_version()
    }

    public static var versionString: String {
        guard let ptr = geo_version_string() else {
            return ""
        }
        return String(cString: ptr)
    }

    public static func initialize() throws {
        try checkStatus(geo_init())
    }

    public static func statusMessage(_ code: Int32) -> String {
        guard let ptr = geo_strerror(geo_status_t(rawValue: UInt32(bitPattern: code))) else {
            return ""
        }
        return String(cString: ptr)
    }

    public static func clearLastError() {
        geo_clear_last_error()
    }

    public static var maxSignatureSize: Int {
        geo_max_signature_size()
    }

    public static var maxRawTxSize: Int {
        geo_max_raw_tx_size()
    }

    public static var publicKeySize: Int {
        geo_public_key_size()
    }

    public static func secureZero(_ data: inout Data) {
        data.withUnsafeMutableBytes { ptr in
            if let base = ptr.baseAddress, ptr.count > 0 {
                geo_secure_zero(base, ptr.count)
            }
        }
    }

    public static func sha256(_ data: Data) throws -> Data {
        var out = [UInt8](repeating: 0, count: Int(LIBGEO_HASH32_LEN))
        let code = data.withUnsafeBytes { ptr in
            geo_sha256(
                ptr.bindMemory(to: UInt8.self).baseAddress,
                data.count,
                &out
            )
        }
        try checkStatus(code)
        return Data(out)
    }

    public static func generatePrivateKey() throws -> Data {
        var out = [UInt8](repeating: 0, count: Int(LIBGEO_PRIVATE_KEY_LEN))
        let code = geo_generate_private_key(&out)
        try checkStatus(code)
        defer {
            geo_secure_zero(&out, out.count)
        }
        return Data(out)
    }

    public static func derivePublicKey(privateKey32: Data) throws -> Data {
        guard privateKey32.count == Int(LIBGEO_PRIVATE_KEY_LEN) else {
            throw GeoError.invalidInput("privateKey32 must be 32 bytes")
        }

        var out = [UInt8](repeating: 0, count: publicKeySize)
        var written: Int = 0
        let code = privateKey32.withUnsafeBytes { kptr in
            geo_derive_public_key_from_private_key(
                kptr.bindMemory(to: UInt8.self).baseAddress,
                privateKey32.count,
                &out,
                out.count,
                &written
            )
        }
        try checkStatus(code)
        return Data(out.prefix(written))
    }

    public static func address(fromPublicKey publicKey: Data) throws -> String {
        guard publicKey.count == publicKeySize else {
            throw GeoError.invalidInput("publicKey must be \(publicKeySize) bytes")
        }

        var out = [CChar](repeating: 0, count: Int(LIBGEO_ADDRESS_MAX_LEN))
        let code = publicKey.withUnsafeBytes { ptr in
            geo_address_from_public_key(
                ptr.bindMemory(to: UInt8.self).baseAddress,
                publicKey.count,
                &out,
                out.count
            )
        }
        try checkStatus(code)
        return String(cString: out)
    }

    public static func verifyAddress(_ address: String) throws -> Bool {
        guard !address.utf8.contains(0) else { return false }
        var valid: Int32 = 0
        let code = address.withCString { cstr in
            geo_verify_address(cstr, &valid)
        }
        try checkStatus(code)
        return valid != 0
    }

    public static func deriveAddress(privateKey32: Data) throws -> String {
        guard privateKey32.count == Int(LIBGEO_PRIVATE_KEY_LEN) else {
            throw GeoError.invalidInput("privateKey32 must be 32 bytes")
        }

        var out = [CChar](repeating: 0, count: Int(LIBGEO_ADDRESS_MAX_LEN))
        let code = privateKey32.withUnsafeBytes { ptr in
            geo_derive_address_from_private_key(
                ptr.bindMemory(to: UInt8.self).baseAddress,
                privateKey32.count,
                &out,
                out.count
            )
        }
        try checkStatus(code)
        return String(cString: out)
    }

    public static func signDigest32Recoverable(digest32: Data, privateKey32: Data) throws -> Data {
        guard digest32.count == Int(LIBGEO_HASH32_LEN) else {
            throw GeoError.invalidInput("digest32 must be 32 bytes")
        }
        guard privateKey32.count == Int(LIBGEO_PRIVATE_KEY_LEN) else {
            throw GeoError.invalidInput("privateKey32 must be 32 bytes")
        }

        var sig = [UInt8](repeating: 0, count: maxSignatureSize)
        var written: Int = 0

        let code = digest32.withUnsafeBytes { dptr in
            privateKey32.withUnsafeBytes { kptr in
                geo_sign_digest32_recoverable(
                    dptr.bindMemory(to: UInt8.self).baseAddress,
                    kptr.bindMemory(to: UInt8.self).baseAddress,
                    privateKey32.count,
                    &sig,
                    sig.count,
                    &written
                )
            }
        }
        try checkStatus(code)
        return Data(sig.prefix(written))
    }

    public static func verifySignedMessage(digest32: Data, signature: Data) throws -> Bool {
        guard digest32.count == Int(LIBGEO_HASH32_LEN) else {
            throw GeoError.invalidInput("digest32 must be 32 bytes")
        }

        var valid: Int32 = 0
        let code = digest32.withUnsafeBytes { dptr in
            signature.withUnsafeBytes { sptr in
                geo_verify_signed_message(
                    dptr.bindMemory(to: UInt8.self).baseAddress,
                    sptr.bindMemory(to: UInt8.self).baseAddress,
                    signature.count,
                    &valid
                )
            }
        }
        try checkStatus(code)
        return valid != 0
    }

    public static func recoverSignerAddress(digest32: Data, signature: Data) throws -> String {
        guard digest32.count == Int(LIBGEO_HASH32_LEN) else {
            throw GeoError.invalidInput("digest32 must be 32 bytes")
        }

        var out = [CChar](repeating: 0, count: Int(LIBGEO_ADDRESS_MAX_LEN))
        let code = digest32.withUnsafeBytes { dptr in
            signature.withUnsafeBytes { sptr in
                geo_recover_signer_address(
                    dptr.bindMemory(to: UInt8.self).baseAddress,
                    sptr.bindMemory(to: UInt8.self).baseAddress,
                    signature.count,
                    &out,
                    out.count
                )
            }
        }
        try checkStatus(code)
        return String(cString: out)
    }

    public static func multisigCreate(m: UInt8, n: UInt8, participants: [String]) throws -> String {
        guard participants.count == Int(n) else {
            throw GeoError.invalidInput("participants.count must equal n")
        }
        try participants.forEach(checkCString)

        var out = [CChar](repeating: 0, count: Int(LIBGEO_ADDRESS_MAX_LEN))
        let cStrings = participants.map { strdup($0) }
        defer {
            for ptr in cStrings where ptr != nil {
                free(ptr)
            }
        }
        guard cStrings.allSatisfy({ $0 != nil }) else {
            throw GeoError.failed(code: Int32(GEO_ERR_INTERNAL.rawValue), message: "out of memory")
        }

        var ptrs = cStrings.map { UnsafePointer<CChar>($0) }
        let code = ptrs.withUnsafeMutableBufferPointer { buf in
            geo_multisig_create(
                m,
                n,
                buf.baseAddress,
                &out,
                out.count
            )
        }
        try checkStatus(code)
        return String(cString: out)
    }

    public static func multisigVerify(_ multisigAddress: String) throws -> Bool {
        guard !multisigAddress.utf8.contains(0) else { return false }
        var valid: Int32 = 0
        let code = multisigAddress.withCString { cstr in
            geo_multisig_verify(cstr, &valid)
        }
        try checkStatus(code)
        return valid != 0
    }

    public static func estimateMinFee(forSerializedSize size: Int) throws -> Int64 {
        guard size >= 0 else {
            throw GeoError.invalidInput("size must be non-negative")
        }
        var fee: Int64 = 0
        try checkStatus(geo_estimate_min_fee_for_size(size, &fee))
        return fee
    }

    public static func txHashFromRaw(_ rawTx: Data) throws -> Data {
        var out = [UInt8](repeating: 0, count: Int(LIBGEO_HASH32_LEN))
        let code = rawTx.withUnsafeBytes { ptr in
            geo_tx_hash_from_raw(
                ptr.bindMemory(to: UInt8.self).baseAddress,
                rawTx.count,
                &out
            )
        }
        try checkStatus(code)
        return Data(out)
    }

    public static func txSigningHashFromRaw(_ rawTx: Data) throws -> Data {
        var out = [UInt8](repeating: 0, count: Int(LIBGEO_HASH32_LEN))
        let code = rawTx.withUnsafeBytes { ptr in
            geo_tx_signing_hash_from_raw(
                ptr.bindMemory(to: UInt8.self).baseAddress,
                rawTx.count,
                &out
            )
        }
        try checkStatus(code)
        return Data(out)
    }

    public static func txSignInput(txHash32: Data, inputIndex: UInt64, privateKey32: Data) throws -> Data {
        guard txHash32.count == Int(LIBGEO_HASH32_LEN) else {
            throw GeoError.invalidInput("txHash32 must be 32 bytes")
        }
        guard privateKey32.count == Int(LIBGEO_PRIVATE_KEY_LEN) else {
            throw GeoError.invalidInput("privateKey32 must be 32 bytes")
        }

        var sig = [UInt8](repeating: 0, count: maxSignatureSize)
        var written: Int = 0

        let code = txHash32.withUnsafeBytes { hptr in
            privateKey32.withUnsafeBytes { kptr in
                geo_tx_sign_input(
                    hptr.bindMemory(to: UInt8.self).baseAddress,
                    inputIndex,
                    kptr.bindMemory(to: UInt8.self).baseAddress,
                    privateKey32.count,
                    &sig,
                    sig.count,
                    &written
                )
            }
        }
        try checkStatus(code)
        return Data(sig.prefix(written))
    }

    public static func txVerifyInputSignature(txHash32: Data, inputIndex: UInt64, signature: Data) throws -> Bool {
        guard txHash32.count == Int(LIBGEO_HASH32_LEN) else {
            throw GeoError.invalidInput("txHash32 must be 32 bytes")
        }
        var valid: Int32 = 0
        let code = txHash32.withUnsafeBytes { hptr in
            signature.withUnsafeBytes { sptr in
                geo_tx_verify_input_signature(
                    hptr.bindMemory(to: UInt8.self).baseAddress,
                    inputIndex,
                    sptr.bindMemory(to: UInt8.self).baseAddress,
                    signature.count,
                    &valid
                )
            }
        }
        try checkStatus(code)
        return valid != 0
    }

    public static func txRecoverInputSignerAddress(txHash32: Data, inputIndex: UInt64, signature: Data) throws -> String {
        guard txHash32.count == Int(LIBGEO_HASH32_LEN) else {
            throw GeoError.invalidInput("txHash32 must be 32 bytes")
        }
        var out = [CChar](repeating: 0, count: Int(LIBGEO_ADDRESS_MAX_LEN))
        let code = txHash32.withUnsafeBytes { hptr in
            signature.withUnsafeBytes { sptr in
                geo_tx_recover_input_signer_address(
                    hptr.bindMemory(to: UInt8.self).baseAddress,
                    inputIndex,
                    sptr.bindMemory(to: UInt8.self).baseAddress,
                    signature.count,
                    &out,
                    out.count
                )
            }
        }
        try checkStatus(code)
        return String(cString: out)
    }

    public static func lastError() -> String {
        guard let ptr = geo_last_error() else {
            return ""
        }
        return String(cString: ptr)
    }

    public static func signMessage(_ message: Data, privateKey32: Data) throws -> Data {
        guard message.count <= Int(LIBGEO_MAX_SIGNED_MESSAGE_LEN) else {
            throw GeoError.invalidInput("message exceeds LIBGEO_MAX_SIGNED_MESSAGE_LEN")
        }
        guard privateKey32.count == Int(LIBGEO_PRIVATE_KEY_LEN) else {
            throw GeoError.invalidInput("privateKey32 must be 32 bytes")
        }
        var sig = [UInt8](repeating: 0, count: maxSignatureSize)
        var written: Int = 0
        let code = message.withUnsafeBytes { mptr in
            privateKey32.withUnsafeBytes { kptr in
                geo_sign_message(
                    mptr.bindMemory(to: UInt8.self).baseAddress,
                    message.count,
                    kptr.bindMemory(to: UInt8.self).baseAddress,
                    privateKey32.count,
                    &sig,
                    sig.count,
                    &written
                )
            }
        }
        try checkStatus(code)
        return Data(sig.prefix(written))
    }

    public static func verifyMessage(_ message: Data, signature: Data) throws -> Bool {
        var valid: Int32 = 0
        let code = message.withUnsafeBytes { mptr in
            signature.withUnsafeBytes { sptr in
                geo_verify_message(
                    mptr.bindMemory(to: UInt8.self).baseAddress,
                    message.count,
                    sptr.bindMemory(to: UInt8.self).baseAddress,
                    signature.count,
                    &valid
                )
            }
        }
        try checkStatus(code)
        return valid != 0
    }

    public static func recoverMessageSigner(_ message: Data, signature: Data) throws -> String {
        var out = [CChar](repeating: 0, count: Int(LIBGEO_ADDRESS_MAX_LEN))
        let code = message.withUnsafeBytes { mptr in
            signature.withUnsafeBytes { sptr in
                geo_recover_message_signer(
                    mptr.bindMemory(to: UInt8.self).baseAddress,
                    message.count,
                    sptr.bindMemory(to: UInt8.self).baseAddress,
                    signature.count,
                    &out,
                    out.count
                )
            }
        }
        try checkStatus(code)
        return String(cString: out)
    }

    public static func signNftPayload(_ payload: Data, privateKey32: Data) throws -> Data {
        guard privateKey32.count == Int(LIBGEO_PRIVATE_KEY_LEN) else {
            throw GeoError.invalidInput("privateKey32 must be 32 bytes")
        }
        var sig = [UInt8](repeating: 0, count: maxSignatureSize)
        var written: Int = 0
        let code = payload.withUnsafeBytes { pptr in
            privateKey32.withUnsafeBytes { kptr in
                geo_sign_nft_payload(
                    pptr.bindMemory(to: UInt8.self).baseAddress,
                    payload.count,
                    kptr.bindMemory(to: UInt8.self).baseAddress,
                    privateKey32.count,
                    &sig,
                    sig.count,
                    &written
                )
            }
        }
        try checkStatus(code)
        return Data(sig.prefix(written))
    }

    public static func verifyNftPayloadSignature(_ payload: Data, signature: Data) throws -> Bool {
        var valid: Int32 = 0
        let code = payload.withUnsafeBytes { pptr in
            signature.withUnsafeBytes { sptr in
                geo_verify_nft_payload_signature(
                    pptr.bindMemory(to: UInt8.self).baseAddress,
                    payload.count,
                    sptr.bindMemory(to: UInt8.self).baseAddress,
                    signature.count,
                    &valid
                )
            }
        }
        try checkStatus(code)
        return valid != 0
    }

    public static func recoverNftPayloadSigner(_ payload: Data, signature: Data) throws -> String {
        var out = [CChar](repeating: 0, count: Int(LIBGEO_ADDRESS_MAX_LEN))
        let code = payload.withUnsafeBytes { pptr in
            signature.withUnsafeBytes { sptr in
                geo_recover_nft_payload_signer(
                    pptr.bindMemory(to: UInt8.self).baseAddress,
                    payload.count,
                    sptr.bindMemory(to: UInt8.self).baseAddress,
                    signature.count,
                    &out,
                    out.count
                )
            }
        }
        try checkStatus(code)
        return String(cString: out)
    }

    public static func geometryAnalyzeJSON(_ geometryJSON: String) throws -> GeometryAnalysis {
        try checkCString(geometryJSON)
        var valid: Int32 = 0
        var area: Double = 0
        var perimeter: Double = 0
        var err = [CChar](repeating: 0, count: 1024)
        let code = geometryJSON.withCString { cstr in
            geo_geometry_analyze_json(cstr, &valid, &area, &perimeter, &err, err.count)
        }
        try checkStatus(code)
        return GeometryAnalysis(
            isValid: valid != 0,
            areaSqM: area,
            perimeterM: perimeter,
            errorJSON: String(cString: err)
        )
    }

    public static func geometryConvertJSON(
        _ inputJSON: String,
        toGeoJSON: Bool,
        toleranceM: Double = 1.0
    ) throws -> String {
        try checkCString(inputJSON)
        var needed: Int = 0
        let probe = inputJSON.withCString { cstr in
            geo_geometry_convert_json(cstr, toGeoJSON ? 1 : 0, toleranceM, nil, 0, &needed)
        }
        if probe != GEO_ERR_BUFFER_TOO_SMALL {
            try checkStatus(probe)
        }
        guard needed > 0 else {
            return ""
        }
        var out = [CChar](repeating: 0, count: needed)
        var written: Int = 0
        let code = inputJSON.withCString { cstr in
            geo_geometry_convert_json(cstr, toGeoJSON ? 1 : 0, toleranceM, &out, out.count, &written)
        }
        try checkStatus(code)
        return String(cString: out)
    }
}

public struct GeometryAnalysis: Equatable {
    public let isValid: Bool
    public let areaSqM: Double
    public let perimeterM: Double
    public let errorJSON: String
}

/// Reusable streaming SHA-256 context (e.g. for hashing large photo files).
public final class GeoSha256 {
    private var handle: OpaquePointer?

    public init() throws {
        var ptr: OpaquePointer?
        try checkStatus(geo_sha256_new(&ptr))
        guard let valid = ptr else {
            throw GeoError.failed(code: Int32(GEO_ERR_INTERNAL.rawValue), message: LibGeo.lastError())
        }
        self.handle = valid
    }

    deinit {
        if let ptr = handle {
            geo_sha256_free(ptr)
            handle = nil
        }
    }

    public func update(_ data: Data) throws {
        guard let ctx = handle else {
            throw GeoError.invalidInput("GeoSha256 is closed")
        }
        let code = data.withUnsafeBytes { ptr in
            geo_sha256_update(ctx, ptr.bindMemory(to: UInt8.self).baseAddress, data.count)
        }
        try checkStatus(code)
    }

    public func finalize() throws -> Data {
        guard let ctx = handle else {
            throw GeoError.invalidInput("GeoSha256 is closed")
        }
        var out = [UInt8](repeating: 0, count: Int(LIBGEO_HASH32_LEN))
        try checkStatus(geo_sha256_final(ctx, &out))
        return Data(out)
    }

    public func close() {
        if let ptr = handle {
            handle = nil
            geo_sha256_free(ptr)
        }
    }
}

/// Safe RAII wrapper around an opaque native `geo_tx_t*` handle.
public final class GeoTransaction {
    private var handle: OpaquePointer?

    public init() throws {
        var ptr: OpaquePointer?
        try checkStatus(geo_tx_new(&ptr))
        guard let valid = ptr else {
            throw GeoError.failed(code: Int32(GEO_ERR_INTERNAL.rawValue), message: LibGeo.lastError())
        }
        self.handle = valid
    }

    private init(rawHandle: OpaquePointer) {
        self.handle = rawHandle
    }

    public static func deserialize(_ rawTx: Data) throws -> GeoTransaction {
        var ptr: OpaquePointer?
        let code = rawTx.withUnsafeBytes { bptr in
            geo_tx_deserialize(
                bptr.bindMemory(to: UInt8.self).baseAddress,
                rawTx.count,
                &ptr
            )
        }
        try checkStatus(code)
        guard let valid = ptr else {
            throw GeoError.failed(code: Int32(GEO_ERR_INTERNAL.rawValue), message: LibGeo.lastError())
        }
        return GeoTransaction(rawHandle: valid)
    }

    deinit {
        if let ptr = handle {
            geo_tx_free(ptr)
            handle = nil
        }
    }

    private func requireHandle() throws -> OpaquePointer {
        guard let ptr = handle else {
            throw GeoError.invalidInput("GeoTransaction is closed")
        }
        return ptr
    }

    public func close() {
        if let ptr = handle {
            handle = nil
            geo_tx_free(ptr)
        }
    }

    public func setHeader(version: UInt32, type: UInt8, timestamp: UInt64, lockTime: UInt32) throws {
        let tx = try requireHandle()
        try checkStatus(geo_tx_set_header(tx, version, type, timestamp, lockTime))
    }

    public func getHeader() throws -> TxHeader {
        let tx = try requireHandle()
        var version: UInt32 = 0
        var type: UInt8 = 0
        var timestamp: UInt64 = 0
        var lockTime: UInt32 = 0
        try checkStatus(geo_tx_get_header(tx, &version, &type, &timestamp, &lockTime))
        return TxHeader(version: version, type: type, timestamp: timestamp, lockTime: lockTime)
    }

    public func addInput(prevTxHash32: Data, vout: UInt32, sequence: UInt32) throws {
        guard prevTxHash32.count == Int(LIBGEO_HASH32_LEN) else {
            throw GeoError.invalidInput("prevTxHash32 must be 32 bytes")
        }
        let tx = try requireHandle()
        let code = prevTxHash32.withUnsafeBytes { ptr in
            geo_tx_add_input(tx, ptr.bindMemory(to: UInt8.self).baseAddress, vout, sequence)
        }
        try checkStatus(code)
    }

    public func inputCount() throws -> Int {
        let tx = try requireHandle()
        var count: Int = 0
        try checkStatus(geo_tx_input_count(tx, &count))
        return count
    }

    public func getInput(at index: Int) throws -> TxInput {
        guard index >= 0 else {
            throw GeoError.invalidInput("index must be non-negative")
        }
        let tx = try requireHandle()
        var prevHash = [UInt8](repeating: 0, count: Int(LIBGEO_HASH32_LEN))
        var vout: UInt32 = 0
        var sequence: UInt32 = 0
        try checkStatus(geo_tx_get_input(tx, index, &prevHash, &vout, &sequence))
        return TxInput(prevTxHash32: Data(prevHash), vout: vout, sequence: sequence)
    }

    public func getInputSignature(at index: Int) throws -> Data {
        guard index >= 0 else {
            throw GeoError.invalidInput("index must be non-negative")
        }
        let tx = try requireHandle()
        var needed: Int = 0
        let probe = geo_tx_get_input_signature(tx, index, nil, 0, &needed)
        if probe == GEO_OK && needed == 0 {
            return Data()
        }
        if probe != GEO_ERR_BUFFER_TOO_SMALL {
            try checkStatus(probe)
        }
        var out = [UInt8](repeating: 0, count: needed)
        var written: Int = 0
        try checkStatus(geo_tx_get_input_signature(tx, index, &out, out.count, &written))
        return Data(out.prefix(written))
    }

    public func getInputPublicKey(at index: Int) throws -> Data {
        guard index >= 0 else {
            throw GeoError.invalidInput("index must be non-negative")
        }
        let tx = try requireHandle()
        var needed: Int = 0
        let probe = geo_tx_get_input_pubkey(tx, index, nil, 0, &needed)
        if probe == GEO_OK && needed == 0 {
            return Data()
        }
        if probe != GEO_ERR_BUFFER_TOO_SMALL {
            try checkStatus(probe)
        }
        var out = [UInt8](repeating: 0, count: needed)
        var written: Int = 0
        try checkStatus(geo_tx_get_input_pubkey(tx, index, &out, out.count, &written))
        return Data(out.prefix(written))
    }

    public func getInputSignatureHash(at index: Int) throws -> Data {
        guard index >= 0 else {
            throw GeoError.invalidInput("index must be non-negative")
        }
        let tx = try requireHandle()
        var out = [UInt8](repeating: 0, count: Int(LIBGEO_HASH32_LEN))
        try checkStatus(geo_tx_get_input_signature_hash(tx, index, &out))
        return Data(out)
    }

    public func addOutput(value: Int64, address: String) throws {
        try checkCString(address)
        let tx = try requireHandle()
        let code = address.withCString { cstr in
            geo_tx_add_output(tx, value, cstr)
        }
        try checkStatus(code)
    }

    public func outputCount() throws -> Int {
        let tx = try requireHandle()
        var count: Int = 0
        try checkStatus(geo_tx_output_count(tx, &count))
        return count
    }

    public func getOutput(at index: Int) throws -> TxOutput {
        guard index >= 0 else {
            throw GeoError.invalidInput("index must be non-negative")
        }
        let tx = try requireHandle()
        var value: Int64 = 0
        var addr = [CChar](repeating: 0, count: Int(LIBGEO_ADDRESS_MAX_LEN))
        try checkStatus(geo_tx_get_output(tx, index, &value, &addr, addr.count))
        return TxOutput(value: value, address: String(cString: addr))
    }

    public func setInputSignature(inputIndex: UInt64, signature: Data) throws {
        let tx = try requireHandle()
        let code = signature.withUnsafeBytes { ptr in
            geo_tx_set_input_signature(tx, inputIndex, ptr.bindMemory(to: UInt8.self).baseAddress, signature.count)
        }
        try checkStatus(code)
    }

    public func signInputInplace(inputIndex: UInt64, privateKey32: Data) throws {
        guard privateKey32.count == Int(LIBGEO_PRIVATE_KEY_LEN) else {
            throw GeoError.invalidInput("privateKey32 must be 32 bytes")
        }
        let tx = try requireHandle()
        let code = privateKey32.withUnsafeBytes { ptr in
            geo_tx_sign_input_inplace(tx, inputIndex, ptr.bindMemory(to: UInt8.self).baseAddress, privateKey32.count)
        }
        try checkStatus(code)
    }

    public func serializedSize() throws -> Int {
        let tx = try requireHandle()
        var size: Int = 0
        try checkStatus(geo_tx_serialized_size(tx, &size))
        return size
    }

    public func serialize() throws -> Data {
        let tx = try requireHandle()
        let size = try serializedSize()
        var out = [UInt8](repeating: 0, count: size)
        var written: Int = 0
        try checkStatus(geo_tx_serialize(tx, &out, out.count, &written))
        return Data(out.prefix(written))
    }

    public func estimateMinFee() throws -> Int64 {
        let tx = try requireHandle()
        var fee: Int64 = 0
        try checkStatus(geo_tx_estimate_min_fee(tx, &fee))
        return fee
    }

    public func hash() throws -> Data {
        let tx = try requireHandle()
        var out = [UInt8](repeating: 0, count: Int(LIBGEO_HASH32_LEN))
        try checkStatus(geo_tx_hash(tx, &out))
        return Data(out)
    }

    public func signingHash() throws -> Data {
        let tx = try requireHandle()
        var out = [UInt8](repeating: 0, count: Int(LIBGEO_HASH32_LEN))
        try checkStatus(geo_tx_signing_hash(tx, &out))
        return Data(out)
    }

    public func verify() throws -> Bool {
        let tx = try requireHandle()
        var valid: Int32 = 0
        try checkStatus(geo_tx_verify(tx, &valid))
        return valid != 0
    }

    public func verifyInput(inputIndex: UInt64) throws -> Bool {
        let tx = try requireHandle()
        var valid: Int32 = 0
        try checkStatus(geo_tx_verify_input(tx, inputIndex, &valid))
        return valid != 0
    }

    public static func nftTransfer(
        nftId32: Data,
        from: String,
        to: String,
        feeAngles: Int64,
        timestamp: UInt64
    ) throws -> GeoTransaction {
        try checkCString(from)
        try checkCString(to)
        guard nftId32.count == Int(LIBGEO_HASH32_LEN) else {
            throw GeoError.invalidInput("nftId32 must be 32 bytes")
        }
        var ptr: OpaquePointer?
        let code = nftId32.withUnsafeBytes { idPtr in
            from.withCString { fromC in
                to.withCString { toC in
                    geo_nft_tx_new_transfer(
                        idPtr.bindMemory(to: UInt8.self).baseAddress,
                        fromC,
                        toC,
                        feeAngles,
                        timestamp,
                        &ptr
                    )
                }
            }
        }
        try checkStatus(code)
        guard let valid = ptr else {
            throw GeoError.failed(code: Int32(GEO_ERR_INTERNAL.rawValue), message: LibGeo.lastError())
        }
        return GeoTransaction(rawHandle: valid)
    }

    public static func nftBurn(
        nftId32: Data,
        owner: String,
        feeAngles: Int64,
        timestamp: UInt64
    ) throws -> GeoTransaction {
        try checkCString(owner)
        guard nftId32.count == Int(LIBGEO_HASH32_LEN) else {
            throw GeoError.invalidInput("nftId32 must be 32 bytes")
        }
        var ptr: OpaquePointer?
        let code = nftId32.withUnsafeBytes { idPtr in
            owner.withCString { ownerC in
                geo_nft_tx_new_burn(
                    idPtr.bindMemory(to: UInt8.self).baseAddress,
                    ownerC,
                    feeAngles,
                    timestamp,
                    &ptr
                )
            }
        }
        try checkStatus(code)
        guard let valid = ptr else {
            throw GeoError.failed(code: Int32(GEO_ERR_INTERNAL.rawValue), message: LibGeo.lastError())
        }
        return GeoTransaction(rawHandle: valid)
    }

    public func nftPayloadToSign() throws -> Data {
        let tx = try requireHandle()
        var needed: Int = 0
        let probe = geo_nft_tx_get_payload_to_sign(tx, nil, 0, &needed)
        if probe == GEO_OK && needed == 0 {
            return Data()
        }
        if probe != GEO_ERR_BUFFER_TOO_SMALL {
            try checkStatus(probe)
        }
        var out = [UInt8](repeating: 0, count: needed)
        var written: Int = 0
        try checkStatus(geo_nft_tx_get_payload_to_sign(tx, &out, out.count, &written))
        return Data(out.prefix(written))
    }

    public func setNftSignature(_ signature: Data) throws {
        let tx = try requireHandle()
        let code = signature.withUnsafeBytes { sptr in
            geo_nft_tx_set_signature(tx, sptr.bindMemory(to: UInt8.self).baseAddress, signature.count)
        }
        try checkStatus(code)
    }

    public func signNftInplace(privateKey32: Data) throws {
        guard privateKey32.count == Int(LIBGEO_PRIVATE_KEY_LEN) else {
            throw GeoError.invalidInput("privateKey32 must be 32 bytes")
        }
        let tx = try requireHandle()
        let code = privateKey32.withUnsafeBytes { kptr in
            geo_nft_tx_sign_inplace(tx, kptr.bindMemory(to: UInt8.self).baseAddress, privateKey32.count)
        }
        try checkStatus(code)
    }

    public func verifyNftSignature() throws -> Bool {
        let tx = try requireHandle()
        var valid: Int32 = 0
        try checkStatus(geo_nft_tx_verify_signature(tx, &valid))
        return valid != 0
    }

    public func inspectNftJSON() throws -> String {
        let tx = try requireHandle()
        var needed: Int = 0
        let probe = geo_nft_tx_inspect_json(tx, nil, 0, &needed)
        if probe != GEO_ERR_BUFFER_TOO_SMALL {
            try checkStatus(probe)
        }
        guard needed > 0 else {
            return ""
        }
        var out = [CChar](repeating: 0, count: needed)
        var written: Int = 0
        try checkStatus(geo_nft_tx_inspect_json(tx, &out, out.count, &written))
        return String(cString: out)
    }
}
