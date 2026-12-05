#pragma once
#include "common.hpp"
#include <cstdint>
#include <string_view>

namespace aegis {

// standard : x25519 / x448 classical half (fast, modern, not fips approved for key agreement)
// fips     : p-256 / p-384 classical half (sp 800-56a), every primitive fips 140-3 approved
enum class suite_family {
    standard,
    fips
};

// one cipher suite per nist security level and family. no mix and match on the wire:
// both peers must be configured for the same suite or the handshake aborts
struct suite_params {
    security_level level;
    suite_family family;
    uint8_t id;                     // wire id (standard: 1, 3, 5 / fips: 0x11, 0x13, 0x15)
    std::string_view name;          // human readable suite name
    int classical_nid;              // EVP_PKEY_X25519, EVP_PKEY_X448 or EVP_PKEY_EC
    const char* classical_group;    // "P-256" / "P-384" for EVP_PKEY_EC, nullptr otherwise
    size_t classical_pub_len;       // raw key (x25519/x448) or uncompressed point (p-256/p-384)
    size_t classical_scalar_len;    // private scalar
    size_t classical_priv_len;      // internal secret blob: scalar (x25519/x448) or scalar || point (ec)
    std::string_view kem_alg;       // fips 203 name, e.g. "ML-KEM-768"
    std::string_view sig_alg;       // fips 204 name, e.g. "ML-DSA-65"
    const EVP_MD* (*md)();          // hash for hkdf, hmac and transcript
};

// standard level 1 : X25519 + ML-KEM-512  | ML-DSA-44 | AES-256-GCM | SHA-256
// standard level 3 : X25519 + ML-KEM-768  | ML-DSA-65 | AES-256-GCM | SHA-256
// standard level 5 : X448   + ML-KEM-1024 | ML-DSA-87 | AES-256-GCM | SHA-384
// fips     level 1 : P-256  + ML-KEM-512  | ML-DSA-44 | AES-256-GCM | SHA-256
// fips     level 3 : P-256  + ML-KEM-768  | ML-DSA-65 | AES-256-GCM | SHA-256
// fips     level 5 : P-384  + ML-KEM-1024 | ML-DSA-87 | AES-256-GCM | SHA-384

// true when the library was built with AEGIS_PROFILE=fips
[[nodiscard]] bool fips_build() noexcept;

// fips in a fips build, standard otherwise
[[nodiscard]] suite_family default_suite_family() noexcept;

[[nodiscard]] const suite_params& suite_for(security_level level, suite_family family = default_suite_family());

// returns nullptr for unknown wire ids
[[nodiscard]] const suite_params* suite_from_id(uint8_t id) noexcept;

// true when the active backends ship the algorithms this suite needs
[[nodiscard]] bool suite_available(const suite_params& suite) noexcept;

// post-quantum backends this build uses, e.g. "openssl+mldsa-native"
[[nodiscard]] std::string_view backend_name() noexcept;
[[nodiscard]] std::string_view kem_backend_name() noexcept;
[[nodiscard]] std::string_view sig_backend_name() noexcept;

} // namespace aegis
