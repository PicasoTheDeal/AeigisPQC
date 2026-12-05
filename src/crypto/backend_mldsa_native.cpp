#include "pq_backend.hpp"
#include <stdexcept>
#include <string>

// ml-dsa from the vendored mldsa-native (pq code package, linux foundation):
// formally verified memory safety (cbmc) + proven avx2 / neon assembly (hol-light).
// same code liboqs and aws-lc ship for their fast ml-dsa, without the research wrapper.
extern "C" {
#define AEGIS_MLDSA_DECL(L)                                                                                   \
    int aegis_mldsa##L##_keypair(uint8_t* pk, uint8_t* sk);                                                   \
    int aegis_mldsa##L##_signature(uint8_t* sig, const uint8_t* m, size_t mlen, const uint8_t* ctx,           \
                                   size_t ctxlen, const uint8_t* sk);                                         \
    int aegis_mldsa##L##_verify(const uint8_t* sig, const uint8_t* m, size_t mlen, const uint8_t* ctx,        \
                                size_t ctxlen, const uint8_t* pk);
AEGIS_MLDSA_DECL(44)
AEGIS_MLDSA_DECL(65)
AEGIS_MLDSA_DECL(87)
#undef AEGIS_MLDSA_DECL
}

namespace aegis::crypto::pq::mldsa_native_backend {

namespace {

struct mldsa_fns {
    std::string_view name;
    int (*keypair)(uint8_t*, uint8_t*);
    int (*sign)(uint8_t*, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*);
    int (*verify)(const uint8_t*, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*);
};

constexpr mldsa_fns table[] = {
    {"ML-DSA-44", aegis_mldsa44_keypair, aegis_mldsa44_signature, aegis_mldsa44_verify},
    {"ML-DSA-65", aegis_mldsa65_keypair, aegis_mldsa65_signature, aegis_mldsa65_verify},
    {"ML-DSA-87", aegis_mldsa87_keypair, aegis_mldsa87_signature, aegis_mldsa87_verify},
};

const mldsa_fns* lookup(std::string_view alg) noexcept {
    for (const auto& f : table) {
        if (f.name == alg) return &f;
    }
    return nullptr;
}

const mldsa_fns& require(std::string_view alg) {
    auto* f = lookup(alg);
    if (!f) throw std::invalid_argument("unknown ml-dsa parameter set: " + std::string(alg));
    return *f;
}

} // namespace

std::string_view name() noexcept { return "mldsa-native"; }

bool sig_available(std::string_view alg) noexcept { return lookup(alg) != nullptr; }

void sig_keypair(std::string_view alg, std::vector<uint8_t>& pub, secure_vector& priv) {
    const auto& p = sig_params_for(alg);
    const auto& f = require(alg);
    pub.assign(p.public_key, 0);
    priv.assign(p.secret_key, 0);
    if (f.keypair(pub.data(), priv.data()) != 0) {
        wipe(priv);
        throw std::runtime_error("ml-dsa keygen failed");
    }
}

// pure ml-dsa, empty context string, hedged randomized signing (fips 204 default)
std::vector<uint8_t> sig_sign(std::string_view alg, std::span<const uint8_t> msg, std::span<const uint8_t> priv) {
    const auto& p = sig_params_for(alg);
    const auto& f = require(alg);
    if (priv.size() != p.secret_key) throw std::invalid_argument("invalid ml-dsa secret key size");

    std::vector<uint8_t> sig(p.signature);
    if (f.sign(sig.data(), msg.data(), msg.size(), nullptr, 0, priv.data()) != 0) {
        throw std::runtime_error("ml-dsa signing failed");
    }
    return sig;
}

bool sig_verify(std::string_view alg, std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pub) noexcept {
    const auto* f = lookup(alg);
    if (!f) return false;
    const auto& p = sig_params_for(alg);
    if (pub.size() != p.public_key || sig.size() != p.signature) return false;
    return f->verify(sig.data(), msg.data(), msg.size(), nullptr, 0, pub.data()) == 0;
}

} // namespace aegis::crypto::pq::mldsa_native_backend
