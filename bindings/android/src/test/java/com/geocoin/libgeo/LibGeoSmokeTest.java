package com.geocoin.libgeo;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Standalone JVM/Android JNI smoke test covering the full LIBGEO_1.1 API.
 * Run with: java -Djava.library.path=<dir-with-libgeo-and-libgeo_jni> com.geocoin.libgeo.LibGeoSmokeTest
 */
public final class LibGeoSmokeTest {
    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("FAIL: " + msg + " (lastError=\"" + LibGeo.lastError() + "\")");
        }
    }

    private static byte[] seed(int tag) {
        byte[] out = new byte[32];
        for (int i = 0; i < 32; ++i) {
            out[i] = (byte) ((tag * 37 + i * 13 + 7) & 0xFF);
        }
        return out;
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        // 1. Metadata, init, limits, clearLastError
        check(LibGeo.apiVersion() == 1, "apiVersion == 1");
        String ver = LibGeo.versionString();
        check(ver != null && ver.equals("0.3.1"), "versionString == 0.3.1, got " + ver);
        check(LibGeo.init(), "init() succeeded");
        check(LibGeo.maxSignatureSize() > 100 && LibGeo.maxSignatureSize() <= 4096, "maxSignatureSize bounds");
        check(LibGeo.maxRawTxSize() == 100000, "maxRawTxSize == 100000");
        check(LibGeo.publicKeySize() == 897, "publicKeySize == 897");

        // 2. SHA-256 known vector ("abc")
        byte[] abcHash = LibGeo.sha256("abc".getBytes(StandardCharsets.UTF_8));
        check(abcHash != null && abcHash.length == 32, "sha256 length == 32");
        check(
            toHex(abcHash).equals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            "sha256('abc') vector"
        );

        // 3. CSPRNG keygen, deterministic pubkey & address derivation, secureZero
        byte[] rngKey1 = LibGeo.generatePrivateKey();
        byte[] rngKey2 = LibGeo.generatePrivateKey();
        check(rngKey1 != null && rngKey1.length == 32, "generatePrivateKey length");
        check(rngKey2 != null && rngKey2.length == 32, "generatePrivateKey #2 length");
        check(!Arrays.equals(rngKey1, rngKey2), "two random keys differ");

        byte[] sk0 = seed(1);
        byte[] sk1 = seed(2);
        byte[] pk0 = LibGeo.derivePublicKeyFromPrivateKey(sk0);
        check(pk0 != null && pk0.length == 897, "derivePublicKey length == 897");
        String addr0FromPk = LibGeo.addressFromPublicKey(pk0);
        String addr0 = LibGeo.deriveAddressFromPrivateKey(sk0);
        String addr1 = LibGeo.deriveAddressFromPrivateKey(sk1);
        check(addr0 != null && addr0.equals(addr0FromPk), "addressFromPublicKey matches deriveAddress");
        check(LibGeo.verifyAddress(addr0), "verifyAddress(addr0)");
        check(LibGeo.verifyAddress(addr1), "verifyAddress(addr1)");
        check(!LibGeo.verifyAddress("GEO_INVALID"), "reject invalid address");
        check(!LibGeo.verifyAddress(addr0 + "\0suffix"), "reject embedded NUL in address");

        LibGeo.secureZero(rngKey1);
        for (byte b : rngKey1) {
            check(b == 0, "secureZero cleared key buffer");
        }

        // 4. Recoverable digest signing & recovery
        byte[] msg32 = LibGeo.sha256("libgeo-jni-smoke".getBytes(StandardCharsets.UTF_8));
        byte[] msgSig = LibGeo.signDigest32Recoverable(msg32, sk0);
        check(msgSig != null && msgSig.length > 0, "signDigest32Recoverable");
        check(LibGeo.verifySignedMessage(msg32, msgSig), "verifySignedMessage");
        check(addr0.equals(LibGeo.recoverSignerAddress(msg32, msgSig)), "recoverSignerAddress matches addr0");

        // 5. Multisig create & verify
        String ms = LibGeo.multisigCreate(2, 2, new String[] { addr0, addr1 });
        check(ms != null && ms.startsWith("GEOM"), "multisigCreate starts with GEOM");
        check(LibGeo.multisigVerify(ms), "multisigVerify valid");
        check(!LibGeo.multisigVerify("GEOM_BAD"), "multisigVerify rejects invalid");

        // 6. Fee estimation
        long minFeeZero = LibGeo.estimateMinFeeForSize(0);
        long minFee1000 = LibGeo.estimateMinFeeForSize(1000);
        check(minFeeZero == 500L, "estimateMinFeeForSize(0) == 500, got " + minFeeZero);
        check(minFee1000 == 2000L, "estimateMinFeeForSize(1000) == 2000, got " + minFee1000);
        check(LibGeo.estimateMinFeeForSize(-1) == -1L, "estimateMinFeeForSize(-1) fails");
        check(!LibGeo.lastError().isEmpty(), "lastError set on failure");
        LibGeo.clearLastError();
        check(LibGeo.lastError().isEmpty(), "clearLastError empties buffer");

        // 7. GeoTransaction full build, sign, serialize, deserialize, getters, verify
        byte[] prev0 = seed(10);
        byte[] prev1 = seed(11);
        byte[] rawSigned;
        byte[] initialSigningHash;
        byte[] finalTxHash;
        try (GeoTransaction tx = GeoTransaction.create()) {
            tx.setHeader(2, 0 /* STANDARD */, 1700000000L, 42);
            tx.addInput(prev0, 0, 0xFFFFFFFF);
            tx.addInput(prev1, 1, 0xFFFFFFFE);
            tx.addOutput(100_000_000L, addr1);

            check(tx.inputCount() == 2, "inputCount == 2");
            check(tx.outputCount() == 1, "outputCount == 1");
            check(tx.estimateMinFee() >= 500L, "estimateMinFee >= 500");

            GeoTransaction.Header h = tx.getHeader();
            check(h.version == 2 && h.type == 0 && h.timestamp == 1700000000L && h.lockTime == 42, "getHeader matches");

            GeoTransaction.Input in0 = tx.getInput(0);
            check(Arrays.equals(in0.prevTxHash32, prev0) && in0.vout == 0 && in0.sequence == 0xFFFFFFFF, "getInput(0)");
            GeoTransaction.Output out0 = tx.getOutput(0);
            check(out0.value == 100_000_000L && addr1.equals(out0.address), "getOutput(0)");

            initialSigningHash = tx.signingHash();
            check(initialSigningHash.length == 32, "initialSigningHash len == 32");
            byte[] rawUnsigned = tx.serialize();
            check(rawUnsigned.length == tx.serializedSize(), "serializedSize matches unsigned serialize()");
            check(Arrays.equals(initialSigningHash, LibGeo.txSigningHashFromRaw(rawUnsigned)), "txSigningHashFromRaw unsigned");

            // External signing for input 0
            byte[] sig0 = LibGeo.txSignInput(initialSigningHash, 0L, sk0);
            check(sig0 != null && sig0.length > 8, "txSignInput(0)");
            check(LibGeo.txVerifyInputSignature(initialSigningHash, 0L, sig0), "txVerifyInputSignature(0)");
            check(addr0.equals(LibGeo.txRecoverInputSignerAddress(initialSigningHash, 0L, sig0)), "txRecoverInputSignerAddress(0)");
            tx.setInputSignature(0L, sig0);
            check(Arrays.equals(initialSigningHash, tx.signingHash()), "signingHash stable after input 0 sig");

            // In-place signing for input 1
            tx.signInputInplace(1L, sk1);
            check(tx.verifyInput(0L), "verifyInput(0)");
            check(tx.verifyInput(1L), "verifyInput(1)");
            check(tx.verify(), "verify() whole tx");

            byte[] gotSig0 = tx.getInputSignature(0);
            check(Arrays.equals(gotSig0, sig0), "getInputSignature(0) roundtrip");
            byte[] gotPk0 = tx.getInputPubkey(0);
            check(Arrays.equals(gotPk0, pk0), "getInputPubkey(0) matches pk0");
            byte[] gotSigHash0 = tx.getInputSignatureHash(0);
            check(gotSigHash0.length == 32, "getInputSignatureHash(0) len == 32");

            rawSigned = tx.serialize();
            check(rawSigned.length == tx.serializedSize(), "serializedSize matches signed serialize()");
            finalTxHash = tx.hash();
            check(Arrays.equals(finalTxHash, LibGeo.txHashFromRaw(rawSigned)), "txHashFromRaw matches tx.hash()");
            check(Arrays.equals(initialSigningHash, LibGeo.txSigningHashFromRaw(rawSigned)), "txSigningHashFromRaw stable after signing");

            // Double close safety inside try-with-resources
            tx.close();
            boolean threwClosed = false;
            try {
                tx.hash();
            } catch (IllegalStateException expected) {
                threwClosed = true;
            }
            check(threwClosed, "use after close throws IllegalStateException");
        }

        // 8. Round-trip deserialize
        try (GeoTransaction rt = GeoTransaction.deserialize(rawSigned)) {
            check(rt.verify(), "round-trip verify()");
            check(Arrays.equals(rt.hash(), finalTxHash), "round-trip hash matches");
        }

        // 9. ANGLE_COMMITMENT raw signature roundtrip
        byte[] rawAngleSig = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        try (GeoTransaction angle = GeoTransaction.create()) {
            angle.setHeader(2, 1 /* ANGLE_COMMITMENT */, 1700000001L, 0);
            angle.addInput(prev0, 0, 0xFFFFFFFF);
            angle.setInputSignature(0L, rawAngleSig);
            check(Arrays.equals(angle.getInputSignature(0), rawAngleSig), "ANGLE_COMMITMENT raw sig getter");
        }

        // 10. Thread-local error isolation
        LibGeo.clearLastError();
        AtomicReference<String> workerErr = new AtomicReference<>("");
        Thread t = new Thread(() -> {
            LibGeo.estimateMinFeeForSize(-99);
            workerErr.set(LibGeo.lastError());
        });
        t.start();
        t.join();
        check(!workerErr.get().isEmpty(), "worker thread saw its own error");
        check(LibGeo.lastError().isEmpty(), "main thread error stayed isolated");

        // 11. LIBGEO_1.2: streaming SHA-256
        try (LibGeo.Sha256 sha = new LibGeo.Sha256()) {
            sha.update("ab".getBytes(StandardCharsets.UTF_8));
            sha.update("c".getBytes(StandardCharsets.UTF_8));
            byte[] streamDigest = sha.digest();
            check(Arrays.equals(streamDigest, abcHash), "streaming Sha256 matches one-shot");

            byte[] photo = new byte[2 * 16384 + 19];
            for (int i = 0; i < photo.length; i++) photo[i] = (byte) (17 * i + 1);
            sha.update(photo, 5, photo.length - 8);
            sha.update(photo, photo.length, 0);
            check(Arrays.equals(sha.digest(), LibGeo.sha256(Arrays.copyOfRange(photo, 5, photo.length - 3))),
                "streaming SHA-256 handles offsets, multiple chunks and a partial last chunk");
            boolean badOffset = false;
            try {
                sha.update(photo, photo.length + 1, 0);
            } catch (IllegalArgumentException expected) {
                badOffset = true;
            }
            check(badOffset, "check offset even for empty slices");
            sha.close();
            boolean closed = false;
            try {
                sha.update(new byte[0]);
            } catch (IllegalStateException expected) {
                closed = true;
            }
            check(closed, "check closed context even for empty updates");
        }

        // 12. LIBGEO_1.2: prefixed message signing vs raw NFT payload signing
        byte[] authMsg = "WORLD IN YOUR HAND\nSign in".getBytes(StandardCharsets.UTF_8);
        byte[] authSig = LibGeo.signMessage(authMsg, sk0);
        check(authSig != null && LibGeo.verifyMessage(authMsg, authSig), "signMessage / verifyMessage");
        check(addr0.equals(LibGeo.recoverMessageSigner(authMsg, authSig)), "recoverMessageSigner");

        byte[] rawPayload = authMsg;
        byte[] nftPaySig = LibGeo.signNftPayload(rawPayload, sk0);
        check(nftPaySig != null && LibGeo.verifyNftPayloadSignature(rawPayload, nftPaySig), "verifyNftPayloadSignature");
        check(!LibGeo.verifyMessage(rawPayload, nftPaySig), "NFT payload sig rejected by prefixed verifyMessage");
        check(addr0.equals(LibGeo.recoverNftPayloadSigner(rawPayload, nftPaySig)), "recoverNftPayloadSigner");

        // 13. LIBGEO_1.2: offline NFT transfer/burn inspect + sign + verify
        byte[] nftId = seed(99);
        try (GeoTransaction tr = GeoTransaction.createNftTransfer(nftId, addr0, addr1, 5000L, 1700001234L)) {
            String intent = tr.inspectNftJson();
            check(intent.contains("\"nft_transfer\"") && intent.contains(addr1), "inspectNftJson");
            byte[] pay = tr.getNftPayloadToSign();
            check(pay.length > 32, "getNftPayloadToSign");
            tr.setNftSignature(LibGeo.signNftPayload(pay, sk0));
            check(tr.verifyNftSignature(), "verifyNftSignature");
        }
        try (GeoTransaction burn = GeoTransaction.createNftBurn(nftId, addr0, 1000L, 1700001235L)) {
            burn.signNftInplace(sk0);
            check(burn.verifyNftSignature(), "burn signNftInplace/verifyNftSignature");
        }

        // 14. LIBGEO_1.2: offline WGS84 geometry analyze + convert
        String nativeGeom =
            "{\"parts\":[{\"exterior\":[" +
            "{\"lat_ndeg\":55755000000,\"lon_ndeg\":37617000000}," +
            "{\"lat_ndeg\":55755000000,\"lon_ndeg\":37618600000}," +
            "{\"lat_ndeg\":55755900000,\"lon_ndeg\":37618600000}," +
            "{\"lat_ndeg\":55755900000,\"lon_ndeg\":37617000000}" +
            "],\"holes\":[]}]}";
        LibGeo.GeometryAnalysis ga = LibGeo.geometryAnalyzeJson(nativeGeom);
        check(ga != null && ga.valid && ga.areaSqM > 9000.0 && ga.perimeterM > 380.0, "geometryAnalyzeJson valid");
        String geoJson = LibGeo.geometryConvertJson(nativeGeom, true, 1.0);
        check(geoJson != null && geoJson.contains("\"Polygon\""), "geometryConvertJson -> GeoJSON");
        LibGeo.GeometryAnalysis ga2 = LibGeo.geometryAnalyzeJson(geoJson);
        check(ga2 != null && ga2.valid && ga2.areaSqM > 9000.0, "geometryAnalyzeJson GeoJSON roundtrip");
        String feature = "{\"type\":\"Feature\",\"properties\":{\"label\":\"Участок \uD83C\uDF33\"},\"geometry\":"
            + geoJson + "}";
        LibGeo.GeometryAnalysis ga3 = LibGeo.geometryAnalyzeJson(feature);
        check(ga3 != null && ga3.valid && ga3.areaSqM == ga2.areaSqM, "GeoJSON with supplementary Unicode");
        check(LibGeo.geometryConvertJson(geoJson, false, 1.0).equals(
            LibGeo.geometryConvertJson(feature, false, 1.0)), "UTF-8 Feature import matches its geometry");
        check(LibGeo.geometryConvertJson(geoJson + "\0suffix", false, 1.0) == null,
            "reject embedded NUL before calling the C API");

        System.out.println("LibGeoSmokeTest: all JNI tests passed!");
    }
}
