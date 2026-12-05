#include "pq_backend.hpp"
#include <oqs/oqs.h>
#include <memory>
#include <stdexcept>
#include <string>

// optional research backend (cmake -DAEGIS_BACKEND=liboqs or -DAEGIS_ENABLE_LIBOQS=ON).
// liboqs upstream: "we do not currently recommend relying on this library in a production environment"
namespace aegis::crypto::pq::liboqs_backend {

namespace {

using oqs_kem_ptr = std::unique_ptr<OQS_KEM, raii_deleter<OQS_KEM, OQS_KEM_free>>;
using oqs_sig_ptr = std::unique_ptr<OQS_SIG, raii_deleter<OQS_SIG, OQS_SIG_free>>;

oqs_kem_ptr new_kem(std::string_view alg) {
    oqs_kem_ptr kem(OQS_KEM_new(std::string(alg).c_str()));
    if (!kem) throw std::runtime_error(std::string(alg) + " not available in linked liboqs");
    return kem;
}

oqs_sig_ptr new_sig(std::string_view alg) {
    oqs_sig_ptr sig(OQS_SIG_new(std::string(alg).c_str()));
    if (!sig) throw std::runtime_error(std::string(alg) + " not available in linked liboqs");
    return sig;
}

} // namespace

std::string_view name() noexcept { return "liboqs"; }

bool kem_available(std::string_view alg) noexcept { return OQS_KEM_alg_is_enabled(std::string(alg).c_str()) == 1; }
bool sig_available(std::string_view alg) noexcept { return OQS_SIG_alg_is_enabled(std::string(alg).c_str()) == 1; }

void kem_keypair(std::string_view alg, std::vector<uint8_t>& pub, secure_vector& priv) {
    const auto& p = kem_params_for(alg);
    auto kem = new_kem(alg);
    pub.assign(p.public_key, 0);
    priv.assign(p.secret_key, 0);
    if (OQS_KEM_keypair(kem.get(), pub.data(), priv.data()) != OQS_SUCCESS) {
        throw std::runtime_error("ml-kem keygen failed");
    }
}

void kem_encaps(std::string_view alg, std::span<const uint8_t> pub, std::vector<uint8_t>& ct, secure_vector& ss) {
    const auto& p = kem_params_for(alg);
    // liboqs reads a fixed number of bytes, check before handing it the buffer
    if (pub.size() != p.public_key) throw std::invalid_argument("invalid ml-kem public key size");
    auto kem = new_kem(alg);
    ct.assign(p.ciphertext, 0);
    ss.assign(p.shared_secret, 0);
    if (OQS_KEM_encaps(kem.get(), ct.data(), ss.data(), pub.data()) != OQS_SUCCESS) {
        wipe(ss);
        throw std::runtime_error("ml-kem encapsulation failed");
    }
}

void kem_decaps(std::string_view alg, std::span<const uint8_t> ct, std::span<const uint8_t> priv, secure_vector& ss) {
    const auto& p = kem_params_for(alg);
    if (ct.size() != p.ciphertext) throw std::invalid_argument("invalid ml-kem ciphertext size");
    if (priv.size() != p.secret_key) throw std::invalid_argument("invalid ml-kem secret key size");
    auto kem = new_kem(alg);
    ss.assign(p.shared_secret, 0);
    if (OQS_KEM_decaps(kem.get(), ss.data(), ct.data(), priv.data()) != OQS_SUCCESS) {
        wipe(ss);
        throw std::runtime_error("ml-kem decapsulation failed");
    }
}

void sig_keypair(std::string_view alg, std::vector<uint8_t>& pub, secure_vector& priv) {
    const auto& p = sig_params_for(alg);
    auto sig = new_sig(alg);
    pub.assign(p.public_key, 0);
    priv.assign(p.secret_key, 0);
    if (OQS_SIG_keypair(sig.get(), pub.data(), priv.data()) != OQS_SUCCESS) {
        throw std::runtime_error("ml-dsa keygen failed");
    }
}

std::vector<uint8_t> sig_sign(std::string_view alg, std::span<const uint8_t> msg, std::span<const uint8_t> priv) {
    const auto& p = sig_params_for(alg);
    if (priv.size() != p.secret_key) throw std::invalid_argument("invalid ml-dsa secret key size");
    auto sig = new_sig(alg);
    std::vector<uint8_t> out(p.signature);
    size_t len = 0;
    if (OQS_SIG_sign(sig.get(), out.data(), &len, msg.data(), msg.size(), priv.data()) != OQS_SUCCESS) {
        throw std::runtime_error("ml-dsa signing failed");
    }
    out.resize(len);
    return out;
}

bool sig_verify(std::string_view alg, std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pub) noexcept {
    try {
        const auto& p = sig_params_for(alg);
        if (pub.size() != p.public_key || sig.size() != p.signature) return false;
        auto s = new_sig(alg);
        return OQS_SIG_verify(s.get(), msg.data(), msg.size(), sig.data(), sig.size(), pub.data()) == OQS_SUCCESS;
    } catch (...) {
        return false;
    }
}

} // namespace aegis::crypto::pq::liboqs_backend
