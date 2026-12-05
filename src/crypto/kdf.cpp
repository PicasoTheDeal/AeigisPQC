#include "aegis/kdf.hpp"
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <climits>
#include <stdexcept>

namespace aegis::crypto {

namespace {

// openssl takes int lengths, refuse anything that would truncate
int checked_int(size_t len) {
    if (len > static_cast<size_t>(INT_MAX)) throw std::invalid_argument("kdf input too large");
    return static_cast<int>(len);
}

// empty spans may carry a null data() pointer, give openssl a valid one
const uint8_t* non_null(std::span<const uint8_t> s) noexcept {
    static const uint8_t empty = 0;
    return s.empty() ? &empty : s.data();
}

} // namespace

secure_vector hkdf_extract(const EVP_MD* md, std::span<const uint8_t> salt, std::span<const uint8_t> ikm) {
    evp_pkey_ctx_ptr pctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr));
    if (!pctx) throw std::runtime_error("hkdf context allocation failed");

    // rfc 5869: an absent salt is a string of hash-length zeros
    std::vector<uint8_t> zero_salt;
    if (salt.empty()) {
        zero_salt.assign(static_cast<size_t>(EVP_MD_get_size(md)), 0);
        salt = zero_salt;
    }

    if (EVP_PKEY_derive_init(pctx.get()) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_mode(pctx.get(), EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_md(pctx.get(), md) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_salt(pctx.get(), salt.data(), checked_int(salt.size())) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_key(pctx.get(), non_null(ikm), checked_int(ikm.size())) <= 0) {
        throw std::runtime_error("hkdf extract setup failed");
    }

    secure_vector prk(static_cast<size_t>(EVP_MD_get_size(md)));
    size_t out_len = prk.size();
    if (EVP_PKEY_derive(pctx.get(), prk.data(), &out_len) <= 0 || out_len != prk.size()) {
        throw std::runtime_error("hkdf extract failed");
    }
    return prk;
}

secure_vector hkdf_expand(const EVP_MD* md, std::span<const uint8_t> prk, std::span<const uint8_t> info, size_t out_len) {
    if (out_len == 0 || out_len > 255 * static_cast<size_t>(EVP_MD_get_size(md))) {
        throw std::invalid_argument("invalid hkdf output length");
    }

    evp_pkey_ctx_ptr pctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr));
    if (!pctx) throw std::runtime_error("hkdf context allocation failed");

    if (EVP_PKEY_derive_init(pctx.get()) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_mode(pctx.get(), EVP_PKEY_HKDEF_MODE_EXPAND_ONLY) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_md(pctx.get(), md) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_key(pctx.get(), non_null(prk), checked_int(prk.size())) <= 0 ||
        EVP_PKEY_CTX_add1_hkdf_info(pctx.get(), non_null(info), checked_int(info.size())) <= 0) {
        throw std::runtime_error("hkdf expand setup failed");
    }

    secure_vector okm(out_len);
    size_t len = okm.size();
    if (EVP_PKEY_derive(pctx.get(), okm.data(), &len) <= 0 || len != okm.size()) {
        throw std::runtime_error("hkdf expand failed");
    }
    return okm;
}

secure_vector hkdf(const EVP_MD* md, std::span<const uint8_t> salt, std::span<const uint8_t> ikm,
                   std::span<const uint8_t> info, size_t out_len) {
    auto prk = hkdf_extract(md, salt, ikm);
    return hkdf_expand(md, prk, info, out_len);
}

std::vector<uint8_t> digest(const EVP_MD* md, std::span<const uint8_t> data) {
    evp_md_ctx_ptr ctx(EVP_MD_CTX_new());
    if (!ctx) throw std::runtime_error("digest context allocation failed");

    std::vector<uint8_t> out(static_cast<size_t>(EVP_MD_get_size(md)));
    unsigned int out_len = 0;
    if (EVP_DigestInit_ex(ctx.get(), md, nullptr) != 1 ||
        EVP_DigestUpdate(ctx.get(), non_null(data), data.size()) != 1 ||
        EVP_DigestFinal_ex(ctx.get(), out.data(), &out_len) != 1 ||
        out_len != out.size()) {
        throw std::runtime_error("digest failed");
    }
    return out;
}

std::vector<uint8_t> hmac(const EVP_MD* md, std::span<const uint8_t> key, std::span<const uint8_t> data) {
    std::vector<uint8_t> out(static_cast<size_t>(EVP_MD_get_size(md)));
    unsigned int out_len = 0;
    if (!HMAC(md, non_null(key), checked_int(key.size()), non_null(data), data.size(), out.data(), &out_len) ||
        out_len != out.size()) {
        throw std::runtime_error("hmac failed");
    }
    return out;
}

bool constant_time_equal(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

} // namespace aegis::crypto
