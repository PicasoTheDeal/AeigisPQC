#include "aegis/suite.hpp"
#include "../crypto/pq_backend.hpp"
#include <stdexcept>
#include <string>

namespace aegis {

namespace {

// --- standard family: x25519 / x448 ---

const suite_params level_1_suite{
    security_level::nist_level_1, suite_family::standard, 0x01, "AEGIS_X25519_MLKEM512_MLDSA44_AES256GCM_SHA256",
    EVP_PKEY_X25519, nullptr, x25519_pub_len, x25519_priv_len, x25519_priv_len,
    "ML-KEM-512", "ML-DSA-44", &EVP_sha256
};

const suite_params level_3_suite{
    security_level::nist_level_3, suite_family::standard, 0x03, "AEGIS_X25519_MLKEM768_MLDSA65_AES256GCM_SHA256",
    EVP_PKEY_X25519, nullptr, x25519_pub_len, x25519_priv_len, x25519_priv_len,
    "ML-KEM-768", "ML-DSA-65", &EVP_sha256
};

const suite_params level_5_suite{
    security_level::nist_level_5, suite_family::standard, 0x05, "AEGIS_X448_MLKEM1024_MLDSA87_AES256GCM_SHA384",
    EVP_PKEY_X448, nullptr, x448_pub_len, x448_priv_len, x448_priv_len,
    "ML-KEM-1024", "ML-DSA-87", &EVP_sha384
};

// --- fips family: p-256 / p-384 (uncompressed points, priv blob = scalar || point) ---

const suite_params fips_level_1_suite{
    security_level::nist_level_1, suite_family::fips, 0x11, "AEGIS_P256_MLKEM512_MLDSA44_AES256GCM_SHA256",
    EVP_PKEY_EC, "P-256", p256_pub_len, p256_scalar_len, p256_scalar_len + p256_pub_len,
    "ML-KEM-512", "ML-DSA-44", &EVP_sha256
};

const suite_params fips_level_3_suite{
    security_level::nist_level_3, suite_family::fips, 0x13, "AEGIS_P256_MLKEM768_MLDSA65_AES256GCM_SHA256",
    EVP_PKEY_EC, "P-256", p256_pub_len, p256_scalar_len, p256_scalar_len + p256_pub_len,
    "ML-KEM-768", "ML-DSA-65", &EVP_sha256
};

const suite_params fips_level_5_suite{
    security_level::nist_level_5, suite_family::fips, 0x15, "AEGIS_P384_MLKEM1024_MLDSA87_AES256GCM_SHA384",
    EVP_PKEY_EC, "P-384", p384_pub_len, p384_scalar_len, p384_scalar_len + p384_pub_len,
    "ML-KEM-1024", "ML-DSA-87", &EVP_sha384
};

} // namespace

bool fips_build() noexcept {
#if defined(AEGIS_FIPS_BUILD)
    return true;
#else
    return false;
#endif
}

suite_family default_suite_family() noexcept {
    return fips_build() ? suite_family::fips : suite_family::standard;
}

const suite_params& suite_for(security_level level, suite_family family) {
    const bool fips = (family == suite_family::fips);
    switch (level) {
        case security_level::nist_level_1: return fips ? fips_level_1_suite : level_1_suite;
        case security_level::nist_level_3: return fips ? fips_level_3_suite : level_3_suite;
        case security_level::nist_level_5: return fips ? fips_level_5_suite : level_5_suite;
    }
    // no silent fallback: an unknown level is a caller bug
    throw std::invalid_argument("unknown security level");
}

const suite_params* suite_from_id(uint8_t id) noexcept {
    switch (id) {
        case 0x01: return &level_1_suite;
        case 0x03: return &level_3_suite;
        case 0x05: return &level_5_suite;
        case 0x11: return &fips_level_1_suite;
        case 0x13: return &fips_level_3_suite;
        case 0x15: return &fips_level_5_suite;
        default: return nullptr;
    }
}

bool suite_available(const suite_params& suite) noexcept {
    return crypto::pq::kem_active::kem_available(suite.kem_alg) && crypto::pq::sig_active::sig_available(suite.sig_alg);
}

std::string_view kem_backend_name() noexcept { return crypto::pq::kem_active::name(); }
std::string_view sig_backend_name() noexcept { return crypto::pq::sig_active::name(); }

std::string_view backend_name() noexcept {
    static const std::string combined = [] {
        std::string k(kem_backend_name()), s(sig_backend_name());
        return k == s ? k : k + "+" + s;
    }();
    return combined;
}

} // namespace aegis
