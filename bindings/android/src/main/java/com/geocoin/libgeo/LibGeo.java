package com.geocoin.libgeo;

public final class LibGeo {
    static {
        System.loadLibrary("geo");
        System.loadLibrary("geo_jni");
    }

    private LibGeo() {}

    public static int apiVersion() { return nativeApiVersion(); }
    public static String versionString() { return nativeVersionString(); }
    public static boolean init() { return nativeInit(); }
    public static String lastError() { return nativeLastError(); }
    public static void clearLastError() { nativeClearLastError(); }
    public static int maxSignatureSize() { return nativeMaxSignatureSize(); }
    public static int maxRawTxSize() { return nativeMaxRawTxSize(); }
    public static int publicKeySize() { return nativePublicKeySize(); }
    public static void secureZero(byte[] data) { nativeSecureZero(data); }

    public static byte[] sha256(byte[] data) {
        return nativeSha256(data);
    }

    public static byte[] generatePrivateKey() {
        return nativeGeneratePrivateKey();
    }

    public static byte[] derivePublicKeyFromPrivateKey(byte[] privateKey32) {
        return nativeDerivePublicKeyFromPrivateKey(privateKey32);
    }

    public static String addressFromPublicKey(byte[] publicKey) {
        return nativeAddressFromPublicKey(publicKey);
    }

    public static boolean verifyAddress(String address) {
        return nativeVerifyAddress(address);
    }

    public static String deriveAddressFromPrivateKey(byte[] privateKey32) {
        return nativeDeriveAddressFromPrivateKey(privateKey32);
    }

    public static byte[] signDigest32Recoverable(byte[] digest32, byte[] privateKey32) {
        return nativeSignDigest32Recoverable(digest32, privateKey32);
    }

    public static boolean verifySignedMessage(byte[] digest32, byte[] signature) {
        return nativeVerifySignedMessage(digest32, signature);
    }

    public static String recoverSignerAddress(byte[] digest32, byte[] signature) {
        return nativeRecoverSignerAddress(digest32, signature);
    }

    public static String multisigCreate(int m, int n, String[] participants) {
        return nativeMultisigCreate(m, n, participants);
    }

    public static boolean multisigVerify(String multisigAddress) {
        return nativeMultisigVerify(multisigAddress);
    }

    public static long estimateMinFeeForSize(long serializedSize) {
        return nativeEstimateMinFeeForSize(serializedSize);
    }

    public static byte[] txHashFromRaw(byte[] rawTx) {
        return nativeTxHashFromRaw(rawTx);
    }

    public static byte[] txSigningHashFromRaw(byte[] rawTx) {
        return nativeTxSigningHashFromRaw(rawTx);
    }

    public static byte[] txSignInput(byte[] txHash32, long inputIndex, byte[] privateKey32) {
        return nativeTxSignInput(txHash32, inputIndex, privateKey32);
    }

    public static boolean txVerifyInputSignature(byte[] txHash32, long inputIndex, byte[] signature) {
        return nativeTxVerifyInputSignature(txHash32, inputIndex, signature);
    }

    public static String txRecoverInputSignerAddress(byte[] txHash32, long inputIndex, byte[] signature) {
        return nativeTxRecoverInputSignerAddress(txHash32, inputIndex, signature);
    }

    /** Streaming SHA-256 context (e.g. for hashing large photos without buffering the whole file). */
    public static final class Sha256 implements AutoCloseable {
        private long handle;

        public Sha256() {
            this.handle = nativeSha256New();
            if (this.handle == 0L) {
                throw new IllegalStateException("sha256 init failed: " + lastError());
            }
        }

        private long requireHandle() {
            if (handle == 0L) {
                throw new IllegalStateException("Sha256 context is closed");
            }
            return handle;
        }

        public synchronized void update(byte[] data) {
            if (data == null || data.length == 0) return;
            update(data, 0, data.length);
        }

        public synchronized void update(byte[] data, int offset, int length) {
            if (!nativeSha256Update(requireHandle(), data, offset, length)) {
                throw new IllegalArgumentException("sha256 update failed: " + lastError());
            }
        }

        public synchronized byte[] digest() {
            byte[] out = nativeSha256Final(requireHandle());
            if (out == null) {
                throw new IllegalStateException("sha256 final failed: " + lastError());
            }
            return out;
        }

        @Override
        public synchronized void close() {
            long ptr = handle;
            if (ptr != 0L) {
                handle = 0L;
                nativeSha256Free(ptr);
            }
        }
    }

    public static final class GeometryAnalysis {
        public final boolean valid;
        public final double areaSqM;
        public final double perimeterM;
        public final String errorJson;

        public GeometryAnalysis(boolean valid, double areaSqM, double perimeterM, String errorJson) {
            this.valid = valid;
            this.areaSqM = areaSqM;
            this.perimeterM = perimeterM;
            this.errorJson = errorJson;
        }
    }

    public static byte[] signMessage(byte[] message, byte[] privateKey32) {
        return nativeSignMessage(message, privateKey32);
    }

    public static boolean verifyMessage(byte[] message, byte[] signature) {
        return nativeVerifyMessage(message, signature);
    }

    public static String recoverMessageSigner(byte[] message, byte[] signature) {
        return nativeRecoverMessageSigner(message, signature);
    }

    public static byte[] signNftPayload(byte[] payload, byte[] privateKey32) {
        return nativeSignNftPayload(payload, privateKey32);
    }

    public static boolean verifyNftPayloadSignature(byte[] payload, byte[] signature) {
        return nativeVerifyNftPayloadSignature(payload, signature);
    }

    public static String recoverNftPayloadSigner(byte[] payload, byte[] signature) {
        return nativeRecoverNftPayloadSigner(payload, signature);
    }

    public static GeometryAnalysis geometryAnalyzeJson(String geometryJson) {
        return nativeGeometryAnalyzeJson(geometryJson);
    }

    public static String geometryConvertJson(String inputJson, boolean toGeoJson, double toleranceM) {
        return nativeGeometryConvertJson(inputJson, toGeoJson, toleranceM);
    }

    private static native int nativeApiVersion();
    private static native String nativeVersionString();
    private static native boolean nativeInit();
    private static native String nativeLastError();
    private static native void nativeClearLastError();
    private static native int nativeMaxSignatureSize();
    private static native int nativeMaxRawTxSize();
    private static native int nativePublicKeySize();
    private static native void nativeSecureZero(byte[] data);
    private static native byte[] nativeSha256(byte[] data);
    private static native byte[] nativeGeneratePrivateKey();
    private static native byte[] nativeDerivePublicKeyFromPrivateKey(byte[] privateKey32);
    private static native String nativeAddressFromPublicKey(byte[] publicKey);
    private static native boolean nativeVerifyAddress(String address);
    private static native String nativeDeriveAddressFromPrivateKey(byte[] privateKey32);
    private static native byte[] nativeSignDigest32Recoverable(byte[] digest32, byte[] privateKey32);
    private static native boolean nativeVerifySignedMessage(byte[] digest32, byte[] signature);
    private static native String nativeRecoverSignerAddress(byte[] digest32, byte[] signature);
    private static native String nativeMultisigCreate(int m, int n, String[] participants);
    private static native boolean nativeMultisigVerify(String multisigAddress);
    private static native long nativeEstimateMinFeeForSize(long serializedSize);
    private static native byte[] nativeTxHashFromRaw(byte[] rawTx);
    private static native byte[] nativeTxSigningHashFromRaw(byte[] rawTx);
    private static native byte[] nativeTxSignInput(byte[] txHash32, long inputIndex, byte[] privateKey32);
    private static native boolean nativeTxVerifyInputSignature(byte[] txHash32, long inputIndex, byte[] signature);
    private static native String nativeTxRecoverInputSignerAddress(byte[] txHash32, long inputIndex, byte[] signature);
    private static native long nativeSha256New();
    private static native boolean nativeSha256Update(long handle, byte[] data, int offset, int length);
    private static native byte[] nativeSha256Final(long handle);
    private static native void nativeSha256Free(long handle);
    private static native byte[] nativeSignMessage(byte[] message, byte[] privateKey32);
    private static native boolean nativeVerifyMessage(byte[] message, byte[] signature);
    private static native String nativeRecoverMessageSigner(byte[] message, byte[] signature);
    private static native byte[] nativeSignNftPayload(byte[] payload, byte[] privateKey32);
    private static native boolean nativeVerifyNftPayloadSignature(byte[] payload, byte[] signature);
    private static native String nativeRecoverNftPayloadSigner(byte[] payload, byte[] signature);
    private static native GeometryAnalysis nativeGeometryAnalyzeJson(String geometryJson);
    private static native String nativeGeometryConvertJson(String inputJson, boolean toGeoJson, double toleranceM);
}
