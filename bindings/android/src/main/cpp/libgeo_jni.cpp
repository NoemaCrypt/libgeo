#include <jni.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

#include "libgeo/libgeo.h"

namespace {

constexpr size_t kJniErrorBufSize = 512;
constexpr size_t kDigestLen = LIBGEO_HASH32_LEN;
constexpr size_t kPrivateKeyLen = LIBGEO_PRIVATE_KEY_LEN;

thread_local char g_jni_error[kJniErrorBufSize] = {0};

void clear_jni_error() noexcept {
    g_jni_error[0] = '\0';
}

void set_jni_error(const char* msg) noexcept {
    const int written = std::snprintf(
        g_jni_error,
        sizeof(g_jni_error),
        "%s",
        (msg != nullptr) ? msg : ""
    );
    if (written < 0) {
        g_jni_error[0] = '\0';
    }
}

static_assert(noexcept(clear_jni_error()));
static_assert(noexcept(set_jni_error("")));

struct ScopedBytesWiper {
    std::vector<uint8_t>& buf;
    ~ScopedBytesWiper() noexcept {
        if (!buf.empty()) {
            geo_secure_zero(buf.data(), buf.size());
        }
    }
};

template <typename T>
class ScopedLocalRef {
public:
    ScopedLocalRef(JNIEnv* env, T ref) noexcept : env_(env), ref_(ref) {}
    ~ScopedLocalRef() noexcept {
        if (env_ != nullptr && ref_ != nullptr) {
            env_->DeleteLocalRef(ref_);
        }
    }
    ScopedLocalRef(const ScopedLocalRef&) = delete;
    ScopedLocalRef& operator=(const ScopedLocalRef&) = delete;

    T get() const noexcept { return ref_; }
    T release() noexcept {
        T out = ref_;
        ref_ = nullptr;
        return out;
    }
    explicit operator bool() const noexcept { return ref_ != nullptr; }

private:
    JNIEnv* env_;
    T ref_;
};

class ScopedUtfChars {
public:
    ScopedUtfChars(JNIEnv* env, jstring str) noexcept : env_(env), str_(str) {
        if (env_ != nullptr && str_ != nullptr) {
            chars_ = env_->GetStringUTFChars(str_, nullptr);
        }
    }
    ~ScopedUtfChars() noexcept {
        if (env_ != nullptr && str_ != nullptr && chars_ != nullptr) {
            env_->ReleaseStringUTFChars(str_, chars_);
        }
    }
    ScopedUtfChars(const ScopedUtfChars&) = delete;
    ScopedUtfChars& operator=(const ScopedUtfChars&) = delete;

    const char* c_str() const noexcept { return chars_; }
    explicit operator bool() const noexcept { return chars_ != nullptr; }

private:
    JNIEnv* env_;
    jstring str_;
    const char* chars_ = nullptr;
};

bool check_jstring_utf_length(JNIEnv* env, jstring s, size_t max_len) noexcept {
    if (env == nullptr || s == nullptr) {
        set_jni_error("string argument is null");
        return false;
    }
    const jsize utf_len = env->GetStringUTFLength(s);
    if (env->ExceptionCheck()) {
        set_jni_error("JNI exception in GetStringUTFLength");
        return false;
    }
    if (utf_len < 0 || static_cast<size_t>(utf_len) > max_len) {
        set_jni_error("string exceeds maximum allowed length");
        return false;
    }
    return true;
}

bool has_no_embedded_nul(const ScopedUtfChars& chars, jsize expected_mutf8_len) noexcept {
    if (!chars) {
        return false;
    }
    return expected_mutf8_len >= 0 && std::strlen(chars.c_str()) == static_cast<size_t>(expected_mutf8_len);
}

bool jbytearray_to_vec_bounded(
    JNIEnv* env,
    jbyteArray arr,
    size_t min_len,
    size_t max_len,
    std::vector<uint8_t>& out,
    const char* field_name = nullptr
) {
    out.clear();
    if (env == nullptr || arr == nullptr) {
        set_jni_error("null byte array argument");
        return false;
    }
    const jsize len = env->GetArrayLength(arr);
    if (env->ExceptionCheck()) {
        set_jni_error("JNI exception in GetArrayLength");
        return false;
    }
    if (len < 0) {
        set_jni_error("negative byte array length");
        return false;
    }
    const size_t ulen = static_cast<size_t>(len);
    if (ulen < min_len || ulen > max_len) {
        char buf[128];
        std::snprintf(
            buf,
            sizeof(buf),
            "%s length out of bounds",
            (field_name != nullptr) ? field_name : "byte array"
        );
        set_jni_error(buf);
        return false;
    }
    if (ulen == 0) {
        return true;
    }
    out.resize(ulen);
    env->GetByteArrayRegion(arr, 0, len, reinterpret_cast<jbyte*>(out.data()));
    if (env->ExceptionCheck()) {
        geo_secure_zero(out.data(), out.size());
        out.clear();
        set_jni_error("JNI exception in GetByteArrayRegion");
        return false;
    }
    return true;
}

jbyteArray vec_to_jbytearray(JNIEnv* env, const uint8_t* data, size_t len) {
    if (env == nullptr || (len > 0 && data == nullptr)) {
        set_jni_error("invalid output byte array arguments");
        return nullptr;
    }
    if (len > static_cast<size_t>((std::numeric_limits<jsize>::max)())) {
        set_jni_error("output byte array exceeds jsize limit");
        return nullptr;
    }
    const jsize jlen = static_cast<jsize>(len);
    ScopedLocalRef<jbyteArray> arr(env, env->NewByteArray(jlen));
    if (env->ExceptionCheck() || !arr) {
        set_jni_error("failed to allocate jbyteArray");
        return nullptr;
    }
    if (jlen > 0) {
        env->SetByteArrayRegion(arr.get(), 0, jlen, reinterpret_cast<const jbyte*>(data));
        if (env->ExceptionCheck()) {
            set_jni_error("JNI exception in SetByteArrayRegion");
            return nullptr;
        }
    }
    return arr.release();
}

jstring new_string_or_null(JNIEnv* env, const char* s) {
    if (env == nullptr || s == nullptr) {
        return nullptr;
    }
    jstring out = env->NewStringUTF(s);
    if (env->ExceptionCheck() || out == nullptr) {
        set_jni_error("JNI exception in NewStringUTF");
        return nullptr;
    }
    return out;
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeApiVersion(JNIEnv*, jclass) {
    try {
        return static_cast<jint>(geo_api_version());
    } catch (...) {
        set_jni_error("internal native exception");
        return 0;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeVersionString(JNIEnv* env, jclass) {
    try {
        return new_string_or_null(env, geo_version_string());
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeInit(JNIEnv*, jclass) {
    try {
        clear_jni_error();
        return (geo_init() == GEO_OK) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT void JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeClearLastError(JNIEnv*, jclass) {
    clear_jni_error();
    geo_clear_last_error();
}

extern "C" JNIEXPORT jint JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeMaxSignatureSize(JNIEnv*, jclass) {
    return static_cast<jint>(geo_max_signature_size());
}

extern "C" JNIEXPORT jint JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeMaxRawTxSize(JNIEnv*, jclass) {
    return static_cast<jint>(geo_max_raw_tx_size());
}

extern "C" JNIEXPORT jint JNICALL
Java_com_geocoin_libgeo_LibGeo_nativePublicKeySize(JNIEnv*, jclass) {
    return static_cast<jint>(geo_public_key_size());
}

extern "C" JNIEXPORT void JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeSecureZero(JNIEnv* env, jclass, jbyteArray data) {
    try {
        if (env == nullptr || data == nullptr) {
            return;
        }
        const jsize len = env->GetArrayLength(data);
        if (env->ExceptionCheck() || len <= 0) {
            return;
        }
        static const jbyte kZeros[4096] = {0};
        jsize offset = 0;
        while (offset < len) {
            const jsize remaining = len - offset;
            const jsize chunk = (remaining > static_cast<jsize>(sizeof(kZeros)))
                ? static_cast<jsize>(sizeof(kZeros))
                : remaining;
            env->SetByteArrayRegion(data, offset, chunk, kZeros);
            if (env->ExceptionCheck()) {
                return;
            }
            offset += chunk;
        }
    } catch (...) {
        set_jni_error("internal native exception");
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeSha256(JNIEnv* env, jclass, jbyteArray data) {
    try {
        clear_jni_error();
        if (env == nullptr || data == nullptr) {
            set_jni_error("data is null");
            return nullptr;
        }
        std::vector<uint8_t> in;
        if (!jbytearray_to_vec_bounded(env, data, 0, 16u * 1024u * 1024u, in, "data")) {
            return nullptr;
        }
        uint8_t out[kDigestLen] = {0};
        if (geo_sha256(in.empty() ? nullptr : in.data(), in.size(), out) != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, out, sizeof(out));
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeGeneratePrivateKey(JNIEnv* env, jclass) {
    try {
        clear_jni_error();
        std::vector<uint8_t> sk(kPrivateKeyLen, 0);
        ScopedBytesWiper wiper{sk};
        if (geo_generate_private_key(sk.data()) != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, sk.data(), sk.size());
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeDerivePublicKeyFromPrivateKey(JNIEnv* env, jclass, jbyteArray private_key) {
    try {
        clear_jni_error();
        if (env == nullptr || private_key == nullptr) {
            set_jni_error("private_key is null");
            return nullptr;
        }
        std::vector<uint8_t> sk;
        ScopedBytesWiper wiper{sk};
        if (!jbytearray_to_vec_bounded(env, private_key, kPrivateKeyLen, kPrivateKeyLen, sk, "private_key")) {
            return nullptr;
        }
        std::vector<uint8_t> pub(geo_public_key_size(), 0);
        size_t written = 0;
        if (geo_derive_public_key_from_private_key(sk.data(), sk.size(), pub.data(), pub.size(), &written) != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, pub.data(), written);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeAddressFromPublicKey(JNIEnv* env, jclass, jbyteArray public_key) {
    try {
        clear_jni_error();
        if (env == nullptr || public_key == nullptr) {
            set_jni_error("public_key is null");
            return nullptr;
        }
        const size_t pk_size = geo_public_key_size();
        std::vector<uint8_t> pub;
        if (!jbytearray_to_vec_bounded(env, public_key, pk_size, pk_size, pub, "public_key")) {
            return nullptr;
        }
        char out[LIBGEO_ADDRESS_MAX_LEN] = {0};
        if (geo_address_from_public_key(pub.data(), pub.size(), out, sizeof(out)) != GEO_OK) {
            return nullptr;
        }
        return new_string_or_null(env, out);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}
extern "C" JNIEXPORT jlong JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeEstimateMinFeeForSize(JNIEnv*, jclass, jlong serialized_size) {
    try {
        clear_jni_error();
        if (serialized_size < 0) {
            set_jni_error("serialized_size must be non-negative");
            return -1;
        }
        int64_t fee = 0;
        if (geo_estimate_min_fee_for_size(static_cast<size_t>(serialized_size), &fee) != GEO_OK) {
            return -1;
        }
        return static_cast<jlong>(fee);
    } catch (...) {
        set_jni_error("internal native exception");
        return -1;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeTxSigningHashFromRaw(JNIEnv* env, jclass, jbyteArray raw_tx) {
    try {
        clear_jni_error();
        if (env == nullptr || raw_tx == nullptr) {
            set_jni_error("raw_tx is null");
            return nullptr;
        }
        std::vector<uint8_t> raw;
        if (!jbytearray_to_vec_bounded(env, raw_tx, 1, geo_max_raw_tx_size(), raw, "raw_tx")) {
            return nullptr;
        }
        uint8_t out[kDigestLen] = {0};
        if (geo_tx_signing_hash_from_raw(raw.data(), raw.size(), out) != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, out, sizeof(out));
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeLastError(JNIEnv* env, jclass) {
    try {
        if (env == nullptr) {
            return nullptr;
        }
        const char* msg = (g_jni_error[0] != '\0') ? g_jni_error : geo_last_error();
        return new_string_or_null(env, msg);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeVerifyAddress(JNIEnv* env, jclass, jstring address) {
    try {
        clear_jni_error();
        if (env == nullptr || address == nullptr) {
            set_jni_error("address is null");
            return JNI_FALSE;
        }
        if (!check_jstring_utf_length(env, address, LIBGEO_ADDRESS_MAX_LEN)) {
            return JNI_FALSE;
        }
        const jsize utf_len = env->GetStringUTFLength(address);
        if (env->ExceptionCheck()) {
            set_jni_error("JNI exception in GetStringUTFLength");
            return JNI_FALSE;
        }

        ScopedUtfChars addr_chars(env, address);
        if (env->ExceptionCheck() || !addr_chars) {
            set_jni_error("failed to read address string");
            return JNI_FALSE;
        }
        if (!has_no_embedded_nul(addr_chars, utf_len)) {
            return JNI_FALSE;
        }

        clear_jni_error();
        int is_valid = 0;
        const geo_status_t st = geo_verify_address(addr_chars.c_str(), &is_valid);
        return (st == GEO_OK && is_valid != 0) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeDeriveAddressFromPrivateKey(JNIEnv* env, jclass, jbyteArray private_key) {
    try {
        clear_jni_error();
        if (env == nullptr || private_key == nullptr) {
            set_jni_error("private_key is null");
            return nullptr;
        }

        std::vector<uint8_t> pk;
        ScopedBytesWiper pk_wiper{pk};
        if (!jbytearray_to_vec_bounded(env, private_key, kPrivateKeyLen, kPrivateKeyLen, pk, "private_key")) {
            return nullptr;
        }

        clear_jni_error();
        char out[LIBGEO_ADDRESS_MAX_LEN] = {0};
        const geo_status_t st = geo_derive_address_from_private_key(pk.data(), pk.size(), out, sizeof(out));
        if (st != GEO_OK) {
            return nullptr;
        }

        return new_string_or_null(env, out);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeSignDigest32Recoverable(
    JNIEnv* env,
    jclass,
    jbyteArray digest32,
    jbyteArray private_key
) {
    try {
        clear_jni_error();
        if (env == nullptr || digest32 == nullptr || private_key == nullptr) {
            set_jni_error("digest32/private_key is null");
            return nullptr;
        }

        std::vector<uint8_t> msg;
        if (!jbytearray_to_vec_bounded(env, digest32, kDigestLen, kDigestLen, msg, "digest32")) {
            return nullptr;
        }

        std::vector<uint8_t> pk;
        ScopedBytesWiper pk_wiper{pk};
        if (!jbytearray_to_vec_bounded(env, private_key, kPrivateKeyLen, kPrivateKeyLen, pk, "private_key")) {
            return nullptr;
        }

        clear_jni_error();
        std::vector<uint8_t> sig_buf(geo_max_signature_size(), 0);
        size_t sig_written = 0;

        const geo_status_t st = geo_sign_digest32_recoverable(
            msg.data(),
            pk.data(),
            pk.size(),
            sig_buf.data(),
            sig_buf.size(),
            &sig_written
        );
        if (st != GEO_OK) {
            return nullptr;
        }

        return vec_to_jbytearray(env, sig_buf.data(), sig_written);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeVerifySignedMessage(
    JNIEnv* env,
    jclass,
    jbyteArray digest32,
    jbyteArray signature
) {
    try {
        clear_jni_error();
        if (env == nullptr || digest32 == nullptr || signature == nullptr) {
            set_jni_error("digest32/signature is null");
            return JNI_FALSE;
        }

        std::vector<uint8_t> msg;
        if (!jbytearray_to_vec_bounded(env, digest32, kDigestLen, kDigestLen, msg, "digest32")) {
            return JNI_FALSE;
        }

        std::vector<uint8_t> sig;
        if (!jbytearray_to_vec_bounded(env, signature, 1, geo_max_signature_size(), sig, "signature")) {
            return JNI_FALSE;
        }

        clear_jni_error();
        int is_valid = 0;
        const geo_status_t st = geo_verify_signed_message(msg.data(), sig.data(), sig.size(), &is_valid);
        return (st == GEO_OK && is_valid != 0) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeRecoverSignerAddress(
    JNIEnv* env,
    jclass,
    jbyteArray digest32,
    jbyteArray signature
) {
    try {
        clear_jni_error();
        if (env == nullptr || digest32 == nullptr || signature == nullptr) {
            set_jni_error("digest32/signature is null");
            return nullptr;
        }

        std::vector<uint8_t> msg;
        if (!jbytearray_to_vec_bounded(env, digest32, kDigestLen, kDigestLen, msg, "digest32")) {
            return nullptr;
        }

        std::vector<uint8_t> sig;
        if (!jbytearray_to_vec_bounded(env, signature, 1, geo_max_signature_size(), sig, "signature")) {
            return nullptr;
        }

        clear_jni_error();
        char out[LIBGEO_ADDRESS_MAX_LEN] = {0};
        const geo_status_t st = geo_recover_signer_address(msg.data(), sig.data(), sig.size(), out, sizeof(out));
        if (st != GEO_OK) {
            return nullptr;
        }

        return new_string_or_null(env, out);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeMultisigCreate(
    JNIEnv* env,
    jclass,
    jint m,
    jint n,
    jobjectArray participants
) {
    try {
        clear_jni_error();
        if (env == nullptr || participants == nullptr || m < 1 || n < m || n > 15) {
            set_jni_error("invalid multisig arguments");
            return nullptr;
        }

        const jsize size = env->GetArrayLength(participants);
        if (env->ExceptionCheck()) {
            set_jni_error("JNI exception in GetArrayLength");
            return nullptr;
        }
        if (size != n) {
            set_jni_error("participants array length does not match n");
            return nullptr;
        }

        std::vector<std::string> storage;
        std::vector<const char*> ptrs;
        storage.reserve(static_cast<size_t>(size));
        ptrs.reserve(static_cast<size_t>(size));

        for (jsize i = 0; i < size; ++i) {
            ScopedLocalRef<jstring> s(
                env,
                static_cast<jstring>(env->GetObjectArrayElement(participants, i))
            );
            if (env->ExceptionCheck()) {
                set_jni_error("JNI exception in GetObjectArrayElement");
                return nullptr;
            }
            if (!s) {
                set_jni_error("participant address is null");
                return nullptr;
            }
            if (!check_jstring_utf_length(env, s.get(), LIBGEO_ADDRESS_MAX_LEN)) {
                return nullptr;
            }
            const jsize s_utf_len = env->GetStringUTFLength(s.get());
            if (env->ExceptionCheck()) {
                set_jni_error("JNI exception in GetStringUTFLength");
                return nullptr;
            }
            ScopedUtfChars chars(env, s.get());
            if (env->ExceptionCheck() || !chars) {
                set_jni_error("failed to read participant address string");
                return nullptr;
            }
            if (!has_no_embedded_nul(chars, s_utf_len)) {
                set_jni_error("participant address contains invalid character");
                return nullptr;
            }
            storage.emplace_back(chars.c_str());
        }

        for (const auto& it : storage) {
            ptrs.push_back(it.c_str());
        }

        clear_jni_error();
        char out[LIBGEO_ADDRESS_MAX_LEN] = {0};
        const geo_status_t st = geo_multisig_create(
            static_cast<uint8_t>(m),
            static_cast<uint8_t>(n),
            ptrs.data(),
            out,
            sizeof(out)
        );
        if (st != GEO_OK) {
            return nullptr;
        }

        return new_string_or_null(env, out);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeMultisigVerify(JNIEnv* env, jclass, jstring multisig_address) {
    try {
        clear_jni_error();
        if (env == nullptr || multisig_address == nullptr) {
            set_jni_error("multisig_address is null");
            return JNI_FALSE;
        }
        if (!check_jstring_utf_length(env, multisig_address, LIBGEO_ADDRESS_MAX_LEN)) {
            return JNI_FALSE;
        }
        const jsize ms_utf_len = env->GetStringUTFLength(multisig_address);
        if (env->ExceptionCheck()) {
            set_jni_error("JNI exception in GetStringUTFLength");
            return JNI_FALSE;
        }

        ScopedUtfChars chars(env, multisig_address);
        if (env->ExceptionCheck() || !chars) {
            set_jni_error("failed to read multisig address string");
            return JNI_FALSE;
        }
        if (!has_no_embedded_nul(chars, ms_utf_len)) {
            return JNI_FALSE;
        }

        clear_jni_error();
        int is_valid = 0;
        const geo_status_t st = geo_multisig_verify(chars.c_str(), &is_valid);
        return (st == GEO_OK && is_valid != 0) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeTxHashFromRaw(JNIEnv* env, jclass, jbyteArray raw_tx) {
    try {
        clear_jni_error();
        if (env == nullptr || raw_tx == nullptr) {
            set_jni_error("raw_tx is null");
            return nullptr;
        }

        std::vector<uint8_t> raw;
        if (!jbytearray_to_vec_bounded(env, raw_tx, 1, geo_max_raw_tx_size(), raw, "raw_tx")) {
            return nullptr;
        }

        clear_jni_error();
        std::array<uint8_t, 32> out{};
        const geo_status_t st = geo_tx_hash_from_raw(raw.data(), raw.size(), out.data());
        if (st != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, out.data(), out.size());
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeTxSignInput(
    JNIEnv* env,
    jclass,
    jbyteArray tx_hash32,
    jlong input_index,
    jbyteArray private_key
) {
    try {
        clear_jni_error();
        if (env == nullptr || tx_hash32 == nullptr || private_key == nullptr || input_index < 0) {
            set_jni_error("invalid txSignInput arguments");
            return nullptr;
        }

        std::vector<uint8_t> hash;
        if (!jbytearray_to_vec_bounded(env, tx_hash32, kDigestLen, kDigestLen, hash, "tx_hash32")) {
            return nullptr;
        }

        std::vector<uint8_t> pk;
        ScopedBytesWiper pk_wiper{pk};
        if (!jbytearray_to_vec_bounded(env, private_key, kPrivateKeyLen, kPrivateKeyLen, pk, "private_key")) {
            return nullptr;
        }

        clear_jni_error();
        std::vector<uint8_t> sig_buf(geo_max_signature_size(), 0);
        size_t sig_written = 0;
        const geo_status_t st = geo_tx_sign_input(
            hash.data(),
            static_cast<uint64_t>(input_index),
            pk.data(),
            pk.size(),
            sig_buf.data(),
            sig_buf.size(),
            &sig_written
        );
        if (st != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, sig_buf.data(), sig_written);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeTxVerifyInputSignature(
    JNIEnv* env,
    jclass,
    jbyteArray tx_hash32,
    jlong input_index,
    jbyteArray signature
) {
    try {
        clear_jni_error();
        if (env == nullptr || tx_hash32 == nullptr || signature == nullptr || input_index < 0) {
            set_jni_error("invalid txVerifyInputSignature arguments");
            return JNI_FALSE;
        }

        std::vector<uint8_t> hash;
        if (!jbytearray_to_vec_bounded(env, tx_hash32, kDigestLen, kDigestLen, hash, "tx_hash32")) {
            return JNI_FALSE;
        }

        std::vector<uint8_t> sig;
        if (!jbytearray_to_vec_bounded(env, signature, 1, geo_max_signature_size(), sig, "signature")) {
            return JNI_FALSE;
        }

        clear_jni_error();
        int valid = 0;
        const geo_status_t st = geo_tx_verify_input_signature(
            hash.data(),
            static_cast<uint64_t>(input_index),
            sig.data(),
            sig.size(),
            &valid
        );
        return (st == GEO_OK && valid != 0) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeTxRecoverInputSignerAddress(
    JNIEnv* env,
    jclass,
    jbyteArray tx_hash32,
    jlong input_index,
    jbyteArray signature
) {
    try {
        clear_jni_error();
        if (env == nullptr || tx_hash32 == nullptr || signature == nullptr || input_index < 0) {
            set_jni_error("invalid txRecoverInputSignerAddress arguments");
            return nullptr;
        }

        std::vector<uint8_t> hash;
        if (!jbytearray_to_vec_bounded(env, tx_hash32, kDigestLen, kDigestLen, hash, "tx_hash32")) {
            return nullptr;
        }

        std::vector<uint8_t> sig;
        if (!jbytearray_to_vec_bounded(env, signature, 1, geo_max_signature_size(), sig, "signature")) {
            return nullptr;
        }

        clear_jni_error();
        char out[LIBGEO_ADDRESS_MAX_LEN] = {0};
        const geo_status_t st = geo_tx_recover_input_signer_address(
            hash.data(),
            static_cast<uint64_t>(input_index),
            sig.data(),
            sig.size(),
            out,
            sizeof(out)
        );
        if (st != GEO_OK) {
            return nullptr;
        }
        return new_string_or_null(env, out);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}


// === GeoTransaction JNI bindings ===

namespace {

geo_tx_t* to_tx(jlong handle) noexcept {
    return reinterpret_cast<geo_tx_t*>(static_cast<uintptr_t>(handle));
}

jlong from_tx(geo_tx_t* tx) noexcept {
    return static_cast<jlong>(reinterpret_cast<uintptr_t>(tx));
}

}  // namespace

extern "C" JNIEXPORT jlong JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeNew(JNIEnv*, jclass) {
    try {
        clear_jni_error();
        geo_tx_t* tx = nullptr;
        if (geo_tx_new(&tx) != GEO_OK || tx == nullptr) {
            return 0;
        }
        return from_tx(tx);
    } catch (...) {
        set_jni_error("internal native exception");
        return 0;
    }
}

extern "C" JNIEXPORT void JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeFree(JNIEnv*, jclass, jlong handle) {
    if (handle != 0) {
        geo_tx_free(to_tx(handle));
    }
}

extern "C" JNIEXPORT jlong JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeDeserialize(JNIEnv* env, jclass, jbyteArray raw_tx) {
    try {
        clear_jni_error();
        std::vector<uint8_t> raw;
        if (!jbytearray_to_vec_bounded(env, raw_tx, 1, geo_max_raw_tx_size(), raw, "raw_tx")) {
            return 0;
        }
        geo_tx_t* tx = nullptr;
        if (geo_tx_deserialize(raw.data(), raw.size(), &tx) != GEO_OK || tx == nullptr) {
            return 0;
        }
        return from_tx(tx);
    } catch (...) {
        set_jni_error("internal native exception");
        return 0;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeSerialize(JNIEnv* env, jclass, jlong handle) {
    try {
        clear_jni_error();
        const geo_tx_t* tx = to_tx(handle);
        if (tx == nullptr) {
            set_jni_error("tx handle is null");
            return nullptr;
        }
        size_t needed = 0;
        const geo_status_t probe = geo_tx_serialize(tx, nullptr, 0, &needed);
        if (probe != GEO_ERR_BUFFER_TOO_SMALL || needed == 0) {
            return nullptr;
        }
        std::vector<uint8_t> out(needed, 0);
        size_t written = 0;
        if (geo_tx_serialize(tx, out.data(), out.size(), &written) != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, out.data(), written);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jint JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeSerializedSize(JNIEnv*, jclass, jlong handle) {
    try {
        clear_jni_error();
        const geo_tx_t* tx = to_tx(handle);
        size_t size = 0;
        if (tx == nullptr || geo_tx_serialized_size(tx, &size) != GEO_OK) {
            return -1;
        }
        if (size > static_cast<size_t>((std::numeric_limits<jint>::max)())) {
            set_jni_error("serialized size exceeds jint limit");
            return -1;
        }
        return static_cast<jint>(size);
    } catch (...) {
        set_jni_error("internal native exception");
        return -1;
    }
}

extern "C" JNIEXPORT jlong JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeEstimateMinFee(JNIEnv*, jclass, jlong handle) {
    try {
        clear_jni_error();
        const geo_tx_t* tx = to_tx(handle);
        int64_t fee = 0;
        if (tx == nullptr || geo_tx_estimate_min_fee(tx, &fee) != GEO_OK) {
            return -1;
        }
        return static_cast<jlong>(fee);
    } catch (...) {
        set_jni_error("internal native exception");
        return -1;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeSetHeader(
    JNIEnv*,
    jclass,
    jlong handle,
    jint version,
    jint type,
    jlong timestamp,
    jint lock_time
) {
    try {
        clear_jni_error();
        if (type < 0 || type > 255) {
            set_jni_error("transaction type out of byte range");
            return JNI_FALSE;
        }
        const geo_status_t st = geo_tx_set_header(
            to_tx(handle),
            static_cast<uint32_t>(version),
            static_cast<uint8_t>(type),
            static_cast<uint64_t>(timestamp),
            static_cast<uint32_t>(lock_time)
        );
        return (st == GEO_OK) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jobject JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeGetHeader(JNIEnv* env, jclass, jlong handle) {
    try {
        clear_jni_error();
        uint32_t version = 0, lock_time = 0;
        uint8_t type = 0;
        uint64_t timestamp = 0;
        if (env == nullptr || geo_tx_get_header(to_tx(handle), &version, &type, &timestamp, &lock_time) != GEO_OK) {
            return nullptr;
        }
        ScopedLocalRef<jclass> cls(env, env->FindClass("com/geocoin/libgeo/GeoTransaction$Header"));
        if (env->ExceptionCheck() || !cls) {
            set_jni_error("failed to find GeoTransaction$Header");
            return nullptr;
        }
        jmethodID ctor = env->GetMethodID(cls.get(), "<init>", "(IIJI)V");
        if (env->ExceptionCheck() || ctor == nullptr) {
            set_jni_error("failed to find GeoTransaction$Header constructor");
            return nullptr;
        }
        jobject obj = env->NewObject(
            cls.get(),
            ctor,
            static_cast<jint>(version),
            static_cast<jint>(type),
            static_cast<jlong>(timestamp),
            static_cast<jint>(lock_time)
        );
        if (env->ExceptionCheck()) {
            set_jni_error("failed to construct GeoTransaction$Header");
            return nullptr;
        }
        return obj;
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeAddInput(
    JNIEnv* env,
    jclass,
    jlong handle,
    jbyteArray prev_tx_hash32,
    jint vout,
    jint sequence
) {
    try {
        clear_jni_error();
        std::vector<uint8_t> prev;
        if (!jbytearray_to_vec_bounded(env, prev_tx_hash32, kDigestLen, kDigestLen, prev, "prev_tx_hash32")) {
            return JNI_FALSE;
        }
        const geo_status_t st = geo_tx_add_input(
            to_tx(handle),
            prev.data(),
            static_cast<uint32_t>(vout),
            static_cast<uint32_t>(sequence)
        );
        return (st == GEO_OK) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jint JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeInputCount(JNIEnv*, jclass, jlong handle) {
    try {
        clear_jni_error();
        size_t count = 0;
        if (geo_tx_input_count(to_tx(handle), &count) != GEO_OK) {
            return -1;
        }
        if (count > static_cast<size_t>((std::numeric_limits<jint>::max)())) {
            set_jni_error("input count exceeds jint limit");
            return -1;
        }
        return static_cast<jint>(count);
    } catch (...) {
        set_jni_error("internal native exception");
        return -1;
    }
}

extern "C" JNIEXPORT jobject JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeGetInput(JNIEnv* env, jclass, jlong handle, jint input_index) {
    try {
        clear_jni_error();
        if (env == nullptr || input_index < 0) {
            set_jni_error("invalid input_index");
            return nullptr;
        }
        uint8_t prev[kDigestLen] = {0};
        uint32_t vout = 0, seq = 0;
        if (geo_tx_get_input(to_tx(handle), static_cast<size_t>(input_index), prev, &vout, &seq) != GEO_OK) {
            return nullptr;
        }
        ScopedLocalRef<jbyteArray> prev_arr(env, vec_to_jbytearray(env, prev, sizeof(prev)));
        if (!prev_arr) {
            return nullptr;
        }
        ScopedLocalRef<jclass> cls(env, env->FindClass("com/geocoin/libgeo/GeoTransaction$Input"));
        if (env->ExceptionCheck() || !cls) {
            set_jni_error("failed to find GeoTransaction$Input");
            return nullptr;
        }
        jmethodID ctor = env->GetMethodID(cls.get(), "<init>", "([BII)V");
        if (env->ExceptionCheck() || ctor == nullptr) {
            set_jni_error("failed to find GeoTransaction$Input constructor");
            return nullptr;
        }
        jobject obj = env->NewObject(
            cls.get(),
            ctor,
            prev_arr.get(),
            static_cast<jint>(vout),
            static_cast<jint>(seq)
        );
        if (env->ExceptionCheck()) {
            set_jni_error("failed to construct GeoTransaction$Input");
            return nullptr;
        }
        return obj;
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeGetInputSignature(JNIEnv* env, jclass, jlong handle, jint input_index) {
    try {
        clear_jni_error();
        if (env == nullptr || input_index < 0) {
            set_jni_error("invalid input_index");
            return nullptr;
        }
        size_t needed = 0;
        const geo_status_t probe = geo_tx_get_input_signature(
            to_tx(handle),
            static_cast<size_t>(input_index),
            nullptr,
            0,
            &needed
        );
        if (probe == GEO_OK && needed == 0) {
            return vec_to_jbytearray(env, nullptr, 0);
        }
        if (probe != GEO_ERR_BUFFER_TOO_SMALL) {
            return nullptr;
        }
        std::vector<uint8_t> out(needed, 0);
        size_t written = 0;
        if (geo_tx_get_input_signature(
                to_tx(handle),
                static_cast<size_t>(input_index),
                out.data(),
                out.size(),
                &written) != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, out.data(), written);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeGetInputPubkey(JNIEnv* env, jclass, jlong handle, jint input_index) {
    try {
        clear_jni_error();
        if (env == nullptr || input_index < 0) {
            set_jni_error("invalid input_index");
            return nullptr;
        }
        size_t needed = 0;
        const geo_status_t probe = geo_tx_get_input_pubkey(
            to_tx(handle),
            static_cast<size_t>(input_index),
            nullptr,
            0,
            &needed
        );
        if (probe == GEO_OK && needed == 0) {
            return vec_to_jbytearray(env, nullptr, 0);
        }
        if (probe != GEO_ERR_BUFFER_TOO_SMALL) {
            return nullptr;
        }
        std::vector<uint8_t> out(needed, 0);
        size_t written = 0;
        if (geo_tx_get_input_pubkey(
                to_tx(handle),
                static_cast<size_t>(input_index),
                out.data(),
                out.size(),
                &written) != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, out.data(), written);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeGetInputSignatureHash(JNIEnv* env, jclass, jlong handle, jint input_index) {
    try {
        clear_jni_error();
        if (env == nullptr || input_index < 0) {
            set_jni_error("invalid input_index");
            return nullptr;
        }
        uint8_t out[kDigestLen] = {0};
        if (geo_tx_get_input_signature_hash(to_tx(handle), static_cast<size_t>(input_index), out) != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, out, sizeof(out));
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeAddOutput(
    JNIEnv* env,
    jclass,
    jlong handle,
    jlong value,
    jstring address
) {
    try {
        clear_jni_error();
        if (!check_jstring_utf_length(env, address, LIBGEO_ADDRESS_MAX_LEN)) {
            return JNI_FALSE;
        }
        const jsize addr_utf_len = env->GetStringUTFLength(address);
        if (env->ExceptionCheck()) {
            set_jni_error("JNI exception in GetStringUTFLength");
            return JNI_FALSE;
        }
        ScopedUtfChars addr(env, address);
        if (env->ExceptionCheck() || !addr) {
            set_jni_error("failed to read address");
            return JNI_FALSE;
        }
        if (!has_no_embedded_nul(addr, addr_utf_len)) {
            set_jni_error("address contains invalid character");
            return JNI_FALSE;
        }
        const geo_status_t st = geo_tx_add_output(to_tx(handle), static_cast<int64_t>(value), addr.c_str());
        return (st == GEO_OK) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jint JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeOutputCount(JNIEnv*, jclass, jlong handle) {
    try {
        clear_jni_error();
        size_t count = 0;
        if (geo_tx_output_count(to_tx(handle), &count) != GEO_OK) {
            return -1;
        }
        if (count > static_cast<size_t>((std::numeric_limits<jint>::max)())) {
            set_jni_error("output count exceeds jint limit");
            return -1;
        }
        return static_cast<jint>(count);
    } catch (...) {
        set_jni_error("internal native exception");
        return -1;
    }
}

extern "C" JNIEXPORT jobject JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeGetOutput(JNIEnv* env, jclass, jlong handle, jint output_index) {
    try {
        clear_jni_error();
        if (env == nullptr || output_index < 0) {
            set_jni_error("invalid output_index");
            return nullptr;
        }
        int64_t value = 0;
        char addr_buf[LIBGEO_ADDRESS_MAX_LEN] = {0};
        if (geo_tx_get_output(
                to_tx(handle),
                static_cast<size_t>(output_index),
                &value,
                addr_buf,
                sizeof(addr_buf)) != GEO_OK) {
            return nullptr;
        }
        ScopedLocalRef<jstring> jaddr(env, new_string_or_null(env, addr_buf));
        if (!jaddr) {
            return nullptr;
        }
        ScopedLocalRef<jclass> cls(env, env->FindClass("com/geocoin/libgeo/GeoTransaction$Output"));
        if (env->ExceptionCheck() || !cls) {
            set_jni_error("failed to find GeoTransaction$Output");
            return nullptr;
        }
        jmethodID ctor = env->GetMethodID(cls.get(), "<init>", "(JLjava/lang/String;)V");
        if (env->ExceptionCheck() || ctor == nullptr) {
            set_jni_error("failed to find GeoTransaction$Output constructor");
            return nullptr;
        }
        jobject obj = env->NewObject(cls.get(), ctor, static_cast<jlong>(value), jaddr.get());
        if (env->ExceptionCheck()) {
            set_jni_error("failed to construct GeoTransaction$Output");
            return nullptr;
        }
        return obj;
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeSetInputSignature(
    JNIEnv* env,
    jclass,
    jlong handle,
    jlong input_index,
    jbyteArray signature
) {
    try {
        clear_jni_error();
        if (input_index < 0) {
            set_jni_error("input_index must be non-negative");
            return JNI_FALSE;
        }
        std::vector<uint8_t> sig;
        if (!jbytearray_to_vec_bounded(env, signature, 1, geo_max_signature_size(), sig, "signature")) {
            return JNI_FALSE;
        }
        const geo_status_t st = geo_tx_set_input_signature(
            to_tx(handle),
            static_cast<uint64_t>(input_index),
            sig.data(),
            sig.size()
        );
        return (st == GEO_OK) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeSignInputInplace(
    JNIEnv* env,
    jclass,
    jlong handle,
    jlong input_index,
    jbyteArray private_key
) {
    try {
        clear_jni_error();
        if (input_index < 0) {
            set_jni_error("input_index must be non-negative");
            return JNI_FALSE;
        }
        std::vector<uint8_t> sk;
        ScopedBytesWiper wiper{sk};
        if (!jbytearray_to_vec_bounded(env, private_key, kPrivateKeyLen, kPrivateKeyLen, sk, "private_key")) {
            return JNI_FALSE;
        }
        const geo_status_t st = geo_tx_sign_input_inplace(
            to_tx(handle),
            static_cast<uint64_t>(input_index),
            sk.data(),
            sk.size()
        );
        return (st == GEO_OK) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeHash(JNIEnv* env, jclass, jlong handle) {
    try {
        clear_jni_error();
        uint8_t out[kDigestLen] = {0};
        if (geo_tx_hash(to_tx(handle), out) != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, out, sizeof(out));
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeSigningHash(JNIEnv* env, jclass, jlong handle) {
    try {
        clear_jni_error();
        uint8_t out[kDigestLen] = {0};
        if (geo_tx_signing_hash(to_tx(handle), out) != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, out, sizeof(out));
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeVerify(JNIEnv*, jclass, jlong handle) {
    try {
        clear_jni_error();
        int valid = 0;
        const geo_status_t st = geo_tx_verify(to_tx(handle), &valid);
        return (st == GEO_OK && valid != 0) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeVerifyInput(JNIEnv*, jclass, jlong handle, jlong input_index) {
    try {
        clear_jni_error();
        if (input_index < 0) {
            set_jni_error("input_index must be non-negative");
            return JNI_FALSE;
        }
        int valid = 0;
        const geo_status_t st = geo_tx_verify_input(to_tx(handle), static_cast<uint64_t>(input_index), &valid);
        return (st == GEO_OK && valid != 0) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}


// === LIBGEO_1.2 JNI bindings (streaming SHA-256, message/NFT signing, NFT tx, geometry) ===

namespace {

geo_sha256_ctx_t* to_sha(jlong handle) noexcept {
    return reinterpret_cast<geo_sha256_ctx_t*>(static_cast<uintptr_t>(handle));
}

jlong from_sha(geo_sha256_ctx_t* ctx) noexcept {
    return static_cast<jlong>(reinterpret_cast<uintptr_t>(ctx));
}

constexpr size_t kMaxGeometryJsonLen = 256u * 1024u;

}  // namespace

extern "C" JNIEXPORT jlong JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeSha256New(JNIEnv*, jclass) {
    try {
        clear_jni_error();
        geo_sha256_ctx_t* ctx = nullptr;
        if (geo_sha256_new(&ctx) != GEO_OK || ctx == nullptr) {
            return 0;
        }
        return from_sha(ctx);
    } catch (...) {
        set_jni_error("internal native exception");
        return 0;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeSha256Update(JNIEnv* env, jclass, jlong handle, jbyteArray data, jint offset, jint length) {
    try {
        clear_jni_error();
        if (handle == 0 || offset < 0 || length < 0) {
            set_jni_error("invalid sha256 update argument");
            return JNI_FALSE;
        }
        if (length == 0) {
            return JNI_TRUE;
        }
        if (env == nullptr || data == nullptr) {
            set_jni_error("data is null");
            return JNI_FALSE;
        }
        const jsize total = env->GetArrayLength(data);
        if (env->ExceptionCheck()) {
            set_jni_error("JNI exception in GetArrayLength");
            return JNI_FALSE;
        }
        if (offset > total || length > total - offset) {
            set_jni_error("offset/length out of bounds");
            return JNI_FALSE;
        }
        // Stream in fixed 16 KiB stack chunks to avoid unbounded heap duplication.
        uint8_t chunk_buf[16384];
        jsize pos = offset;
        jsize remaining = length;
        bool ok = true;
        while (remaining > 0) {
            const jsize chunk = (remaining > static_cast<jsize>(sizeof(chunk_buf)))
                ? static_cast<jsize>(sizeof(chunk_buf))
                : remaining;
            env->GetByteArrayRegion(data, pos, chunk, reinterpret_cast<jbyte*>(chunk_buf));
            if (env->ExceptionCheck()) {
                set_jni_error("failed to read data array");
                ok = false;
                break;
            }
            if (geo_sha256_update(to_sha(handle), chunk_buf, static_cast<size_t>(chunk)) != GEO_OK) {
                ok = false;
                break;
            }
            pos += chunk;
            remaining -= chunk;
        }
        geo_secure_zero(chunk_buf, sizeof(chunk_buf));
        return ok ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeSha256Final(JNIEnv* env, jclass, jlong handle) {
    try {
        clear_jni_error();
        if (env == nullptr || handle == 0) {
            set_jni_error("sha256 handle is closed");
            return nullptr;
        }
        uint8_t out[kDigestLen] = {0};
        if (geo_sha256_final(to_sha(handle), out) != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, out, sizeof(out));
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT void JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeSha256Free(JNIEnv*, jclass, jlong handle) {
    if (handle != 0) {
        geo_sha256_free(to_sha(handle));
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeSignMessage(JNIEnv* env, jclass, jbyteArray message, jbyteArray private_key) {
    try {
        clear_jni_error();
        if (env == nullptr || message == nullptr || private_key == nullptr) {
            set_jni_error("message/private_key is null");
            return nullptr;
        }
        std::vector<uint8_t> msg;
        std::vector<uint8_t> sk;
        ScopedBytesWiper wipe_sk{sk};
        if (!jbytearray_to_vec_bounded(env, message, 0, LIBGEO_MAX_SIGNED_MESSAGE_LEN, msg, "message")) {
            return nullptr;
        }
        if (!jbytearray_to_vec_bounded(env, private_key, kPrivateKeyLen, kPrivateKeyLen, sk, "private_key")) {
            return nullptr;
        }
        std::vector<uint8_t> sig(geo_max_signature_size());
        size_t written = 0;
        if (geo_sign_message(msg.data(), msg.size(), sk.data(), sk.size(), sig.data(), sig.size(), &written) != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, sig.data(), written);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeVerifyMessage(JNIEnv* env, jclass, jbyteArray message, jbyteArray signature) {
    try {
        clear_jni_error();
        if (env == nullptr || message == nullptr || signature == nullptr) {
            set_jni_error("message/signature is null");
            return JNI_FALSE;
        }
        std::vector<uint8_t> msg;
        std::vector<uint8_t> sig;
        if (!jbytearray_to_vec_bounded(env, message, 0, LIBGEO_MAX_SIGNED_MESSAGE_LEN, msg, "message")) {
            return JNI_FALSE;
        }
        if (!jbytearray_to_vec_bounded(env, signature, 1, geo_max_signature_size(), sig, "signature")) {
            return JNI_FALSE;
        }
        int valid = 0;
        if (geo_verify_message(msg.data(), msg.size(), sig.data(), sig.size(), &valid) != GEO_OK) {
            return JNI_FALSE;
        }
        return (valid != 0) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeRecoverMessageSigner(JNIEnv* env, jclass, jbyteArray message, jbyteArray signature) {
    try {
        clear_jni_error();
        if (env == nullptr || message == nullptr || signature == nullptr) {
            set_jni_error("message/signature is null");
            return nullptr;
        }
        std::vector<uint8_t> msg;
        std::vector<uint8_t> sig;
        if (!jbytearray_to_vec_bounded(env, message, 0, LIBGEO_MAX_SIGNED_MESSAGE_LEN, msg, "message")) {
            return nullptr;
        }
        if (!jbytearray_to_vec_bounded(env, signature, 1, geo_max_signature_size(), sig, "signature")) {
            return nullptr;
        }
        char out[LIBGEO_ADDRESS_MAX_LEN] = {0};
        if (geo_recover_message_signer(msg.data(), msg.size(), sig.data(), sig.size(), out, sizeof(out)) != GEO_OK) {
            return nullptr;
        }
        return new_string_or_null(env, out);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeSignNftPayload(JNIEnv* env, jclass, jbyteArray payload, jbyteArray private_key) {
    try {
        clear_jni_error();
        if (env == nullptr || payload == nullptr || private_key == nullptr) {
            set_jni_error("payload/private_key is null");
            return nullptr;
        }
        std::vector<uint8_t> pay;
        std::vector<uint8_t> sk;
        ScopedBytesWiper wipe_sk{sk};
        if (!jbytearray_to_vec_bounded(env, payload, 1, geo_max_raw_tx_size(), pay, "payload")) {
            return nullptr;
        }
        if (!jbytearray_to_vec_bounded(env, private_key, kPrivateKeyLen, kPrivateKeyLen, sk, "private_key")) {
            return nullptr;
        }
        std::vector<uint8_t> sig(geo_max_signature_size());
        size_t written = 0;
        if (geo_sign_nft_payload(pay.data(), pay.size(), sk.data(), sk.size(), sig.data(), sig.size(), &written) != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, sig.data(), written);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeVerifyNftPayloadSignature(JNIEnv* env, jclass, jbyteArray payload, jbyteArray signature) {
    try {
        clear_jni_error();
        if (env == nullptr || payload == nullptr || signature == nullptr) {
            set_jni_error("payload/signature is null");
            return JNI_FALSE;
        }
        std::vector<uint8_t> pay;
        std::vector<uint8_t> sig;
        if (!jbytearray_to_vec_bounded(env, payload, 1, geo_max_raw_tx_size(), pay, "payload")) {
            return JNI_FALSE;
        }
        if (!jbytearray_to_vec_bounded(env, signature, 1, geo_max_signature_size(), sig, "signature")) {
            return JNI_FALSE;
        }
        int valid = 0;
        if (geo_verify_nft_payload_signature(pay.data(), pay.size(), sig.data(), sig.size(), &valid) != GEO_OK) {
            return JNI_FALSE;
        }
        return (valid != 0) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeRecoverNftPayloadSigner(JNIEnv* env, jclass, jbyteArray payload, jbyteArray signature) {
    try {
        clear_jni_error();
        if (env == nullptr || payload == nullptr || signature == nullptr) {
            set_jni_error("payload/signature is null");
            return nullptr;
        }
        std::vector<uint8_t> pay;
        std::vector<uint8_t> sig;
        if (!jbytearray_to_vec_bounded(env, payload, 1, geo_max_raw_tx_size(), pay, "payload")) {
            return nullptr;
        }
        if (!jbytearray_to_vec_bounded(env, signature, 1, geo_max_signature_size(), sig, "signature")) {
            return nullptr;
        }
        char out[LIBGEO_ADDRESS_MAX_LEN] = {0};
        if (geo_recover_nft_payload_signer(pay.data(), pay.size(), sig.data(), sig.size(), out, sizeof(out)) != GEO_OK) {
            return nullptr;
        }
        return new_string_or_null(env, out);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jobject JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeGeometryAnalyzeJson(JNIEnv* env, jclass, jstring geometry_json) {
    try {
        clear_jni_error();
        if (env == nullptr || geometry_json == nullptr) {
            set_jni_error("geometry_json is null");
            return nullptr;
        }
        if (!check_jstring_utf_length(env, geometry_json, kMaxGeometryJsonLen)) {
            return nullptr;
        }
        ScopedUtfChars json_utf(env, geometry_json);
        if (!json_utf) {
            set_jni_error("failed to read geometry_json");
            return nullptr;
        }
        int is_valid = 0;
        double area = 0.0;
        double perim = 0.0;
        char err[1024] = {0};
        if (geo_geometry_analyze_json(json_utf.c_str(), &is_valid, &area, &perim, err, sizeof(err)) != GEO_OK) {
            return nullptr;
        }
        ScopedLocalRef<jclass> cls_ref(env, env->FindClass("com/geocoin/libgeo/LibGeo$GeometryAnalysis"));
        if (env->ExceptionCheck() || !cls_ref) {
            set_jni_error("GeometryAnalysis class not found");
            return nullptr;
        }
        jmethodID ctor = env->GetMethodID(cls_ref.get(), "<init>", "(ZDDLjava/lang/String;)V");
        if (env->ExceptionCheck() || ctor == nullptr) {
            set_jni_error("GeometryAnalysis ctor not found");
            return nullptr;
        }
        ScopedLocalRef<jstring> err_str(env, new_string_or_null(env, err));
        if (!err_str) {
            return nullptr;
        }
        jobject obj = env->NewObject(
            cls_ref.get(), ctor, (is_valid != 0) ? JNI_TRUE : JNI_FALSE, area, perim, err_str.get()
        );
        if (env->ExceptionCheck()) {
            set_jni_error("failed to construct GeometryAnalysis");
            return nullptr;
        }
        return obj;
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeGeometryConvertJson(JNIEnv* env, jclass, jstring input_json, jboolean to_geojson, jdouble tolerance_m) {
    try {
        clear_jni_error();
        if (env == nullptr || input_json == nullptr) {
            set_jni_error("input_json is null");
            return nullptr;
        }
        if (!check_jstring_utf_length(env, input_json, kMaxGeometryJsonLen)) {
            return nullptr;
        }
        ScopedUtfChars json_utf(env, input_json);
        if (!json_utf) {
            set_jni_error("failed to read input_json");
            return nullptr;
        }
        size_t needed = 0;
        const geo_status_t probe = geo_geometry_convert_json(
            json_utf.c_str(), to_geojson == JNI_TRUE ? 1 : 0, tolerance_m, nullptr, 0, &needed
        );
        if (probe != GEO_ERR_BUFFER_TOO_SMALL || needed == 0) {
            return nullptr;
        }
        std::vector<char> out(needed);
        if (geo_geometry_convert_json(
                json_utf.c_str(), to_geojson == JNI_TRUE ? 1 : 0, tolerance_m, out.data(), out.size(), &needed
            ) != GEO_OK) {
            return nullptr;
        }
        return new_string_or_null(env, out.data());
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jlong JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeNewNftTransfer(
    JNIEnv* env, jclass, jbyteArray nft_id32, jstring from_addr, jstring to_addr, jlong fee_angles, jlong timestamp
) {
    try {
        clear_jni_error();
        if (env == nullptr || nft_id32 == nullptr || from_addr == nullptr || to_addr == nullptr) {
            set_jni_error("null argument");
            return 0;
        }
        std::vector<uint8_t> id;
        if (!jbytearray_to_vec_bounded(env, nft_id32, kDigestLen, kDigestLen, id, "nft_id32")) {
            return 0;
        }
        if (!check_jstring_utf_length(env, from_addr, LIBGEO_ADDRESS_MAX_LEN) ||
            !check_jstring_utf_length(env, to_addr, LIBGEO_ADDRESS_MAX_LEN)) {
            return 0;
        }
        const jsize from_utf_len = env->GetStringUTFLength(from_addr);
        if (env->ExceptionCheck()) {
            set_jni_error("JNI exception in GetStringUTFLength");
            return 0;
        }
        const jsize to_utf_len = env->GetStringUTFLength(to_addr);
        if (env->ExceptionCheck()) {
            set_jni_error("JNI exception in GetStringUTFLength");
            return 0;
        }
        ScopedUtfChars from_utf(env, from_addr);
        ScopedUtfChars to_utf(env, to_addr);
        if (!from_utf || !to_utf) {
            set_jni_error("failed to read address string");
            return 0;
        }
        if (!has_no_embedded_nul(from_utf, from_utf_len) ||
            !has_no_embedded_nul(to_utf, to_utf_len)) {
            set_jni_error("address contains invalid character");
            return 0;
        }
        geo_tx_t* tx = nullptr;
        if (geo_nft_tx_new_transfer(id.data(), from_utf.c_str(), to_utf.c_str(), fee_angles, static_cast<uint64_t>(timestamp), &tx) != GEO_OK) {
            return 0;
        }
        return from_tx(tx);
    } catch (...) {
        set_jni_error("internal native exception");
        return 0;
    }
}

extern "C" JNIEXPORT jlong JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeNewNftBurn(
    JNIEnv* env, jclass, jbyteArray nft_id32, jstring owner_addr, jlong fee_angles, jlong timestamp
) {
    try {
        clear_jni_error();
        if (env == nullptr || nft_id32 == nullptr || owner_addr == nullptr) {
            set_jni_error("null argument");
            return 0;
        }
        std::vector<uint8_t> id;
        if (!jbytearray_to_vec_bounded(env, nft_id32, kDigestLen, kDigestLen, id, "nft_id32")) {
            return 0;
        }
        if (!check_jstring_utf_length(env, owner_addr, LIBGEO_ADDRESS_MAX_LEN)) {
            return 0;
        }
        const jsize owner_utf_len = env->GetStringUTFLength(owner_addr);
        if (env->ExceptionCheck()) {
            set_jni_error("JNI exception in GetStringUTFLength");
            return 0;
        }
        ScopedUtfChars owner_utf(env, owner_addr);
        if (!owner_utf) {
            set_jni_error("failed to read owner string");
            return 0;
        }
        if (!has_no_embedded_nul(owner_utf, owner_utf_len)) {
            set_jni_error("owner address contains invalid character");
            return 0;
        }
        geo_tx_t* tx = nullptr;
        if (geo_nft_tx_new_burn(id.data(), owner_utf.c_str(), fee_angles, static_cast<uint64_t>(timestamp), &tx) != GEO_OK) {
            return 0;
        }
        return from_tx(tx);
    } catch (...) {
        set_jni_error("internal native exception");
        return 0;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeGetNftPayloadToSign(JNIEnv* env, jclass, jlong handle) {
    try {
        clear_jni_error();
        size_t needed = 0;
        const geo_status_t probe = geo_nft_tx_get_payload_to_sign(to_tx(handle), nullptr, 0, &needed);
        if (probe == GEO_OK && needed == 0) {
            return vec_to_jbytearray(env, nullptr, 0);
        }
        if (probe != GEO_ERR_BUFFER_TOO_SMALL) {
            return nullptr;
        }
        std::vector<uint8_t> buf(needed);
        size_t written = 0;
        if (geo_nft_tx_get_payload_to_sign(to_tx(handle), buf.data(), buf.size(), &written) != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, buf.data(), written);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeSetNftSignature(JNIEnv* env, jclass, jlong handle, jbyteArray signature) {
    try {
        clear_jni_error();
        if (env == nullptr || signature == nullptr) {
            set_jni_error("signature is null");
            return JNI_FALSE;
        }
        std::vector<uint8_t> sig;
        if (!jbytearray_to_vec_bounded(env, signature, 10, geo_max_signature_size(), sig, "signature")) {
            return JNI_FALSE;
        }
        return (geo_nft_tx_set_signature(to_tx(handle), sig.data(), sig.size()) == GEO_OK) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeSignNftInplace(JNIEnv* env, jclass, jlong handle, jbyteArray private_key) {
    try {
        clear_jni_error();
        if (env == nullptr || private_key == nullptr) {
            set_jni_error("private_key is null");
            return JNI_FALSE;
        }
        std::vector<uint8_t> sk;
        ScopedBytesWiper wipe_sk{sk};
        if (!jbytearray_to_vec_bounded(env, private_key, kPrivateKeyLen, kPrivateKeyLen, sk, "private_key")) {
            return JNI_FALSE;
        }
        return (geo_nft_tx_sign_inplace(to_tx(handle), sk.data(), sk.size()) == GEO_OK) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeVerifyNftSignature(JNIEnv*, jclass, jlong handle) {
    try {
        clear_jni_error();
        int valid = 0;
        const geo_status_t st = geo_nft_tx_verify_signature(to_tx(handle), &valid);
        return (st == GEO_OK && valid != 0) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_geocoin_libgeo_GeoTransaction_nativeInspectNftJson(JNIEnv* env, jclass, jlong handle) {
    try {
        clear_jni_error();
        size_t needed = 0;
        const geo_status_t probe = geo_nft_tx_inspect_json(to_tx(handle), nullptr, 0, &needed);
        if (probe != GEO_ERR_BUFFER_TOO_SMALL || needed == 0) {
            return nullptr;
        }
        std::vector<char> out(needed);
        if (geo_nft_tx_inspect_json(to_tx(handle), out.data(), out.size(), &needed) != GEO_OK) {
            return nullptr;
        }
        return new_string_or_null(env, out.data());
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}
