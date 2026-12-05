#pragma once
// internal: post-quantum primitive backends. not installed, not part of the public api.
//
// openssl_backend      : ml-kem / ml-dsa built into openssl 3.5+ (fips 140-3 validated provider available)
// mldsa_native_backend : ml-dsa only, vendored mldsa-native (formally verified, avx2 / neon, fast)
// liboqs_backend       : open quantum safe liboqs (research / prototyping, optional)
//
// kem and signatures pick their backend independently (cmake AEGIS_PROFILE).
// all of them speak the exact fips 203 / fips 204 byte formats, so keys, ciphertexts
// and signatures from one backend are accepted by the others
#include "aegis/common.hpp"
#include <span>
#include <string_view>
#include <vector>

namespace aegis::crypto::pq {

// fixed sizes from fips 203 (ml-kem) and fips 204 (ml-dsa)
struct kem_params {
    std::string_view name;
    size_t public_key;
    size_t secret_key;
    size_t ciphertext;
    size_t shared_secret;
};

struct sig_params {
    std::string_view name;
    size_t public_key;
    size_t secret_key;
    size_t signature;
};

// throws std::invalid_argument for unknown algorithm names
[[nodiscard]] const kem_params& kem_params_for(std::string_view alg);
[[nodiscard]] const sig_params& sig_params_for(std::string_view alg);

#define AEGIS_PQ_SIG_DECLS                                                                                       \
    [[nodiscard]] std::string_view name() noexcept;                                                              \
    [[nodiscard]] bool sig_available(std::string_view alg) noexcept;                                             \
    void sig_keypair(std::string_view alg, std::vector<uint8_t>& pub, secure_vector& priv);                      \
    [[nodiscard]] std::vector<uint8_t> sig_sign(std::string_view alg, std::span<const uint8_t> msg, std::span<const uint8_t> priv); \
    [[nodiscard]] bool sig_verify(std::string_view alg, std::span<const uint8_t> msg, std::span<const uint8_t> sig, std::span<const uint8_t> pub) noexcept;

#define AEGIS_PQ_BACKEND_DECLS                                                                                   \
    AEGIS_PQ_SIG_DECLS                                                                                           \
    [[nodiscard]] bool kem_available(std::string_view alg) noexcept;                                             \
    void kem_keypair(std::string_view alg, std::vector<uint8_t>& pub, secure_vector& priv);                      \
    void kem_encaps(std::string_view alg, std::span<const uint8_t> pub, std::vector<uint8_t>& ct, secure_vector& ss); \
    void kem_decaps(std::string_view alg, std::span<const uint8_t> ct, std::span<const uint8_t> priv, secure_vector& ss);

namespace openssl_backend { AEGIS_PQ_BACKEND_DECLS }

#if defined(AEGIS_HAVE_LIBOQS)
namespace liboqs_backend { AEGIS_PQ_BACKEND_DECLS }
#endif

#if defined(AEGIS_HAVE_MLDSA_NATIVE)
namespace mldsa_native_backend { AEGIS_PQ_SIG_DECLS }
#endif

#undef AEGIS_PQ_BACKEND_DECLS
#undef AEGIS_PQ_SIG_DECLS

// the backends this build uses (cmake: -DAEGIS_PROFILE=performance|openssl|fips|liboqs)
#if defined(AEGIS_KEM_BACKEND_LIBOQS)
namespace kem_active = liboqs_backend;
#else
namespace kem_active = openssl_backend;
#endif

#if defined(AEGIS_SIG_BACKEND_LIBOQS)
namespace sig_active = liboqs_backend;
#elif defined(AEGIS_SIG_BACKEND_MLDSA_NATIVE)
namespace sig_active = mldsa_native_backend;
#else
namespace sig_active = openssl_backend;
#endif

} // namespace aegis::crypto::pq
