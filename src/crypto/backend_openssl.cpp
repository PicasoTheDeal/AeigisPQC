#include "pq_backend.hpp"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdexcept>
#include <string>

// ml-kem (fips 203) and ml-dsa (fips 204) straight from openssl 3.5+ providers.
// works with the default provider and with the fips provider (fips 140-3 cert #5586)
namespace aegis::crypto::pq::openssl_backend {

namespace {

// openssl wants null terminated algorithm names
std::string cstr(std::string_view s) { return std::string(s); }

[[noreturn]] void fail(const char* what) {
    ERR_clear_error(); // don't leave stale errors on the thread's queue
    throw std::runtime_error(what);
}

[[noreturn]] void reject(const char* what) {
    ERR_clear_error();
    throw std::invalid_argument(what);
}

bool fetchable(std::string_view alg) noexcept {
    EVP_KEYMGMT* km = EVP_KEYMGMT_fetch(nullptr, cstr(alg).c_str(), nullptr);
    if (!km) {
        ERR_clear_error();
        return false;
    }
    EVP_KEYMGMT_free(km);
    return true;
}

// generate a keypair and export both halves in their fips byte formats
void keygen(std::string_view alg, size_t pub_len, size_t priv_len, std::vector<uint8_t>& pub, secure_vector& priv) {
    evp_pkey_ctx_ptr ctx(EVP_PKEY_CTX_new_from_name(nullptr, cstr(alg).c_str(), nullptr));
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0) fail("pq keygen init failed (openssl 3.5+ required)");

    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &raw) <= 0) fail("pq keygen failed");
    evp_pkey_ptr pkey(raw);

    size_t len = pub_len;
    pub.assign(pub_len, 0);
    if (EVP_PKEY_get_raw_public_key(pkey.get(), pub.data(), &len) != 1 || len != pub_len) {
        fail("pq public key export failed");
    }

    len = priv_len;
    priv.assign(priv_len, 0);
    if (EVP_PKEY_get_raw_private_key(pkey.get(), priv.data(), &len) != 1 || len != priv_len) {
        fail("pq private key export failed");
    }
}

// import raw keys. openssl runs the fips 203 / 204 input checks on import
evp_pkey_ptr import_public(std::string_view alg, std::span<const uint8_t> pub) {
    evp_pkey_ptr pkey(EVP_PKEY_new_raw_public_key_ex(nullptr, cstr(alg).c_str(), nullptr, pub.data(), pub.size()));
    if (!pkey) reject("invalid post-quantum public key");
    return pkey;
}

evp_pkey_ptr import_private(std::string_view alg, std::span<const uint8_t> priv) {
    evp_pkey_ptr pkey(EVP_PKEY_new_raw_private_key_ex(nullptr, cstr(alg).c_str(), nullptr, priv.data(), priv.size()));
    if (!pkey) reject("invalid post-quantum private key");
    return pkey;
}

} // namespace

std::string_view name() noexcept { return "openssl"; }

bool kem_available(std::string_view alg) noexcept { return fetchable(alg); }
bool sig_available(std::string_view alg) noexcept { return fetchable(alg); }

// ---------------------------------------------------------------------------
// ml-kem
// ---------------------------------------------------------------------------

void kem_keypair(std::string_view alg, std::vector<uint8_t>& pub, secure_vector& priv) {
    const auto& p = kem_params_for(alg);
    keygen(alg, p.public_key, p.secret_key, pub, priv);
}

void kem_encaps(std::string_view alg, std::span<const uint8_t> pub, std::vector<uint8_t>& ct, secure_vector& ss) {
    const auto& p = kem_params_for(alg);
    if (pub.size() != p.public_key) reject("invalid ml-kem public key size");

    auto pkey = import_public(alg, pub);
    evp_pkey_ctx_ptr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr));
    if (!ctx || EVP_PKEY_encapsulate_init(ctx.get(), nullptr) <= 0) fail("ml-kem encapsulate init failed");

    size_t ct_len = p.ciphertext;
    size_t ss_len = p.shared_secret;
    ct.assign(ct_len, 0);
    ss.assign(ss_len, 0);
    if (EVP_PKEY_encapsulate(ctx.get(), ct.data(), &ct_len, ss.data(), &ss_len) <= 0 ||
        ct_len != p.ciphertext || ss_len != p.shared_secret) {
        wipe(ss);
        fail("ml-kem encapsulation failed");
    }
}

void kem_decaps(std::string_view alg, std::span<const uint8_t> ct, std::span<const uint8_t> priv, secure_vector& ss) {
    const auto& p = kem_params_for(alg);
    if (ct.size() != p.ciphertext) reject("invalid ml-kem ciphertext size");
    if (priv.size() != p.secret_key) reject("invalid ml-kem secret key size");

    auto pkey = import_private(alg, priv);
    evp_pkey_ctx_ptr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr));
    if (!ctx || EVP_PKEY_decapsulate_init(ctx.get(), nullptr) <= 0) fail("ml-kem decapsulate init failed");

    // implicit rejection: a bad ciphertext gives a pseudo random secret, not an error
    size_t ss_len = p.shared_secret;
    ss.assign(ss_len, 0);
    if (EVP_PKEY_decapsulate(ctx.get(), ss.data(), &ss_len, ct.data(), ct.size()) <= 0 || ss_len != p.shared_secret) {
        wipe(ss);
        fail("ml-kem decapsulation failed");
    }
}

// ---------------------------------------------------------------------------
// ml-dsa (pure mode, empty context string, hedged randomized signing)
// ---------------------------------------------------------------------------

void sig_keypair(std::string_view alg, std::vector<uint8_t>& pub, secure_vector& priv) {
    const auto& p = sig_params_for(alg);
    keygen(alg, p.public_key, p.secret_key, pub, priv);
}

std::vector<uint8_t> sig_sign(std::string_view alg, std::span<const uint8_t> msg, std::span<const uint8_t> priv) {
    const auto& p = sig_params_for(alg);
    if (priv.size() != p.secret_key) reject("invalid ml-dsa secret key size");

    auto pkey = import_private(alg, priv);
    evp_md_ctx_ptr md(EVP_MD_CTX_new());
    if (!md || EVP_DigestSignInit_ex(md.get(), nullptr, nullptr, nullptr, nullptr, pkey.get(), nullptr) != 1) {
        fail("ml-dsa sign init failed");
    }

    std::vector<uint8_t> sig(p.signature);
    size_t sig_len = sig.size();
    if (EVP_DigestSign(md.get(), sig.data(), &sig_len, msg.data(), msg.size()) != 1) fail("ml-dsa signing failed");
    sig.resize(sig_len);
    return sig;
}

bool sig_verify(std::string_view alg, std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pub) noexcept {
    try {
        const auto& p = sig_params_for(alg);
        if (pub.size() != p.public_key || sig.size() != p.signature) return false;

        evp_pkey_ptr pkey(EVP_PKEY_new_raw_public_key_ex(nullptr, cstr(alg).c_str(), nullptr, pub.data(), pub.size()));
        evp_md_ctx_ptr md(EVP_MD_CTX_new());
        bool ok = pkey && md &&
                  EVP_DigestVerifyInit_ex(md.get(), nullptr, nullptr, nullptr, nullptr, pkey.get(), nullptr) == 1 &&
                  EVP_DigestVerify(md.get(), sig.data(), sig.size(), msg.data(), msg.size()) == 1;
        ERR_clear_error();
        return ok;
    } catch (...) {
        ERR_clear_error();
        return false;
    }
}

} // namespace aegis::crypto::pq::openssl_backend
