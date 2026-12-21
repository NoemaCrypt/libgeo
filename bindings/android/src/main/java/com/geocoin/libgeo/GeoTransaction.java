package com.geocoin.libgeo;

import java.util.Objects;

/**
 * Safe AutoCloseable wrapper around an opaque native {@code geo_tx_t*} handle.
 * Thread-safe with respect to close() and concurrent calls (serialized via monitor).
 */
public final class GeoTransaction implements AutoCloseable {
    static {
        // Ensure libgeo and libgeo_jni are loaded even if GeoTransaction is referenced first.
        LibGeo.apiVersion();
    }

    public static final class Header {
        public final int version;
        public final int type;
        public final long timestamp;
        public final int lockTime;

        public Header(int version, int type, long timestamp, int lockTime) {
            this.version = version;
            this.type = type;
            this.timestamp = timestamp;
            this.lockTime = lockTime;
        }
    }

    public static final class Input {
        public final byte[] prevTxHash32;
        public final int vout;
        public final int sequence;

        public Input(byte[] prevTxHash32, int vout, int sequence) {
            this.prevTxHash32 = prevTxHash32;
            this.vout = vout;
            this.sequence = sequence;
        }
    }

    public static final class Output {
        public final long value;
        public final String address;

        public Output(long value, String address) {
            this.value = value;
            this.address = address;
        }
    }

    private long handle;

    private GeoTransaction(long handle) {
        if (handle == 0L) {
            throw new IllegalStateException("Failed to allocate GeoTransaction: " + LibGeo.lastError());
        }
        this.handle = handle;
    }

    public static GeoTransaction create() {
        return new GeoTransaction(nativeNew());
    }

    public static GeoTransaction deserialize(byte[] rawTx) {
        Objects.requireNonNull(rawTx, "rawTx");
        long ptr = nativeDeserialize(rawTx);
        if (ptr == 0L) {
            throw new IllegalArgumentException("Failed to deserialize transaction: " + LibGeo.lastError());
        }
        return new GeoTransaction(ptr);
    }

    public static GeoTransaction createNftTransfer(
        byte[] nftId32,
        String fromAddress,
        String toAddress,
        long feeAngles,
        long timestamp
    ) {
        Objects.requireNonNull(nftId32, "nftId32");
        Objects.requireNonNull(fromAddress, "fromAddress");
        Objects.requireNonNull(toAddress, "toAddress");
        long ptr = nativeNewNftTransfer(nftId32, fromAddress, toAddress, feeAngles, timestamp);
        if (ptr == 0L) {
            throw new IllegalArgumentException("Failed to create NFT transfer tx: " + LibGeo.lastError());
        }
        return new GeoTransaction(ptr);
    }

    public static GeoTransaction createNftBurn(
        byte[] nftId32,
        String ownerAddress,
        long feeAngles,
        long timestamp
    ) {
        Objects.requireNonNull(nftId32, "nftId32");
        Objects.requireNonNull(ownerAddress, "ownerAddress");
        long ptr = nativeNewNftBurn(nftId32, ownerAddress, feeAngles, timestamp);
        if (ptr == 0L) {
            throw new IllegalArgumentException("Failed to create NFT burn tx: " + LibGeo.lastError());
        }
        return new GeoTransaction(ptr);
    }

    private long requireHandle() {
        if (handle == 0L) {
            throw new IllegalStateException("GeoTransaction is closed");
        }
        return handle;
    }

    public synchronized void setHeader(int version, int type, long timestamp, int lockTime) {
        if (!nativeSetHeader(requireHandle(), version, type, timestamp, lockTime)) {
            throw new IllegalArgumentException("setHeader failed: " + LibGeo.lastError());
        }
    }

    public synchronized Header getHeader() {
        Header h = nativeGetHeader(requireHandle());
        if (h == null) {
            throw new IllegalStateException("getHeader failed: " + LibGeo.lastError());
        }
        return h;
    }

    public synchronized void addInput(byte[] prevTxHash32, int vout, int sequence) {
        Objects.requireNonNull(prevTxHash32, "prevTxHash32");
        if (!nativeAddInput(requireHandle(), prevTxHash32, vout, sequence)) {
            throw new IllegalArgumentException("addInput failed: " + LibGeo.lastError());
        }
    }

    public synchronized int inputCount() {
        int count = nativeInputCount(requireHandle());
        if (count < 0) {
            throw new IllegalStateException("inputCount failed: " + LibGeo.lastError());
        }
        return count;
    }

    public synchronized Input getInput(int inputIndex) {
        Input in = nativeGetInput(requireHandle(), inputIndex);
        if (in == null) {
            throw new IllegalArgumentException("getInput failed: " + LibGeo.lastError());
        }
        return in;
    }

    public synchronized byte[] getInputSignature(int inputIndex) {
        byte[] sig = nativeGetInputSignature(requireHandle(), inputIndex);
        if (sig == null) {
            throw new IllegalArgumentException("getInputSignature failed: " + LibGeo.lastError());
        }
        return sig;
    }

    public synchronized byte[] getInputPubkey(int inputIndex) {
        byte[] pub = nativeGetInputPubkey(requireHandle(), inputIndex);
        if (pub == null) {
            throw new IllegalArgumentException("getInputPubkey failed: " + LibGeo.lastError());
        }
        return pub;
    }

    public synchronized byte[] getInputSignatureHash(int inputIndex) {
        byte[] hash = nativeGetInputSignatureHash(requireHandle(), inputIndex);
        if (hash == null) {
            throw new IllegalArgumentException("getInputSignatureHash failed: " + LibGeo.lastError());
        }
        return hash;
    }

    public synchronized void addOutput(long value, String address) {
        Objects.requireNonNull(address, "address");
        if (!nativeAddOutput(requireHandle(), value, address)) {
            throw new IllegalArgumentException("addOutput failed: " + LibGeo.lastError());
        }
    }

    public synchronized int outputCount() {
        int count = nativeOutputCount(requireHandle());
        if (count < 0) {
            throw new IllegalStateException("outputCount failed: " + LibGeo.lastError());
        }
        return count;
    }

    public synchronized Output getOutput(int outputIndex) {
        Output out = nativeGetOutput(requireHandle(), outputIndex);
        if (out == null) {
            throw new IllegalArgumentException("getOutput failed: " + LibGeo.lastError());
        }
        return out;
    }

    public synchronized void setInputSignature(long inputIndex, byte[] signature) {
        Objects.requireNonNull(signature, "signature");
        if (!nativeSetInputSignature(requireHandle(), inputIndex, signature)) {
            throw new IllegalArgumentException("setInputSignature failed: " + LibGeo.lastError());
        }
    }

    public synchronized void signInputInplace(long inputIndex, byte[] privateKey32) {
        Objects.requireNonNull(privateKey32, "privateKey32");
        if (!nativeSignInputInplace(requireHandle(), inputIndex, privateKey32)) {
            throw new IllegalArgumentException("signInputInplace failed: " + LibGeo.lastError());
        }
    }

    public synchronized byte[] serialize() {
        byte[] raw = nativeSerialize(requireHandle());
        if (raw == null) {
            throw new IllegalStateException("serialize failed: " + LibGeo.lastError());
        }
        return raw;
    }

    public synchronized int serializedSize() {
        int size = nativeSerializedSize(requireHandle());
        if (size < 0) {
            throw new IllegalStateException("serializedSize failed: " + LibGeo.lastError());
        }
        return size;
    }

    public synchronized long estimateMinFee() {
        long fee = nativeEstimateMinFee(requireHandle());
        if (fee < 0L) {
            throw new IllegalStateException("estimateMinFee failed: " + LibGeo.lastError());
        }
        return fee;
    }

    public synchronized byte[] hash() {
        byte[] h = nativeHash(requireHandle());
        if (h == null) {
            throw new IllegalStateException("hash failed: " + LibGeo.lastError());
        }
        return h;
    }

    public synchronized byte[] signingHash() {
        byte[] h = nativeSigningHash(requireHandle());
        if (h == null) {
            throw new IllegalStateException("signingHash failed: " + LibGeo.lastError());
        }
        return h;
    }

    public synchronized boolean verify() {
        return nativeVerify(requireHandle());
    }

    public synchronized boolean verifyInput(long inputIndex) {
        return nativeVerifyInput(requireHandle(), inputIndex);
    }

    public synchronized byte[] getNftPayloadToSign() {
        byte[] payload = nativeGetNftPayloadToSign(requireHandle());
        if (payload == null) {
            throw new IllegalStateException("getNftPayloadToSign failed: " + LibGeo.lastError());
        }
        return payload;
    }

    public synchronized void setNftSignature(byte[] signature) {
        Objects.requireNonNull(signature, "signature");
        if (!nativeSetNftSignature(requireHandle(), signature)) {
            throw new IllegalArgumentException("setNftSignature failed: " + LibGeo.lastError());
        }
    }

    public synchronized void signNftInplace(byte[] privateKey32) {
        Objects.requireNonNull(privateKey32, "privateKey32");
        if (!nativeSignNftInplace(requireHandle(), privateKey32)) {
            throw new IllegalArgumentException("signNftInplace failed: " + LibGeo.lastError());
        }
    }

    public synchronized boolean verifyNftSignature() {
        return nativeVerifyNftSignature(requireHandle());
    }

    public synchronized String inspectNftJson() {
        String json = nativeInspectNftJson(requireHandle());
        if (json == null) {
            throw new IllegalStateException("inspectNftJson failed: " + LibGeo.lastError());
        }
        return json;
    }

    @Override
    public synchronized void close() {
        long ptr = handle;
        if (ptr != 0L) {
            handle = 0L;
            nativeFree(ptr);
        }
    }

    private static native long nativeNew();
    private static native void nativeFree(long handle);
    private static native long nativeDeserialize(byte[] rawTx);
    private static native byte[] nativeSerialize(long handle);
    private static native int nativeSerializedSize(long handle);
    private static native long nativeEstimateMinFee(long handle);
    private static native boolean nativeSetHeader(long handle, int version, int type, long timestamp, int lockTime);
    private static native Header nativeGetHeader(long handle);
    private static native boolean nativeAddInput(long handle, byte[] prevTxHash32, int vout, int sequence);
    private static native int nativeInputCount(long handle);
    private static native Input nativeGetInput(long handle, int inputIndex);
    private static native byte[] nativeGetInputSignature(long handle, int inputIndex);
    private static native byte[] nativeGetInputPubkey(long handle, int inputIndex);
    private static native byte[] nativeGetInputSignatureHash(long handle, int inputIndex);
    private static native boolean nativeAddOutput(long handle, long value, String address);
    private static native int nativeOutputCount(long handle);
    private static native Output nativeGetOutput(long handle, int outputIndex);
    private static native boolean nativeSetInputSignature(long handle, long inputIndex, byte[] signature);
    private static native boolean nativeSignInputInplace(long handle, long inputIndex, byte[] privateKey32);
    private static native byte[] nativeHash(long handle);
    private static native byte[] nativeSigningHash(long handle);
    private static native boolean nativeVerify(long handle);
    private static native boolean nativeVerifyInput(long handle, long inputIndex);
    private static native long nativeNewNftTransfer(byte[] nftId32, String fromAddress, String toAddress, long feeAngles, long timestamp);
    private static native long nativeNewNftBurn(byte[] nftId32, String ownerAddress, long feeAngles, long timestamp);
    private static native byte[] nativeGetNftPayloadToSign(long handle);
    private static native boolean nativeSetNftSignature(long handle, byte[] signature);
    private static native boolean nativeSignNftInplace(long handle, byte[] privateKey32);
    private static native boolean nativeVerifyNftSignature(long handle);
    private static native String nativeInspectNftJson(long handle);
}
