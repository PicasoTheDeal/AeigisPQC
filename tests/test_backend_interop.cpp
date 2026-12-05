// Cross-backend interop: keys, ciphertexts and signatures made by one backend must work in
// every other one. Proves they all speak the exact FIPS 203 / 204 formats, so switching
// profiles never breaks stored identities, and a fips server can talk to a performance device.
#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include "crypto/pq_backend.hpp"
#include <string>
#include <vector>

namespace pq = aegis::crypto::pq;

namespace {

struct sig_backend {
    std::string name;
    bool (*available)(std::string_view) noexcept;
    void (*keypair)(std::string_view, std::vector<uint8_t>&, aegis::secure_vector&);
    std::vector<uint8_t> (*sign)(std::string_view, std::span<const uint8_t>, std::span<const uint8_t>);
    bool (*verify)(std::string_view, std::span<const uint8_t>, std::span<const uint8_t>, std::span<const uint8_t>) noexcept;
};

std::vector<sig_backend> sig_backends() {
    std::vector<sig_backend> out;
    out.push_back({"openssl", pq::openssl_backend::sig_available, pq::openssl_backend::sig_keypair,
                   pq::openssl_backend::sig_sign, pq::openssl_backend::sig_verify});
#if defined(AEGIS_HAVE_MLDSA_NATIVE)
    out.push_back({"mldsa-native", pq::mldsa_native_backend::sig_available, pq::mldsa_native_backend::sig_keypair,
                   pq::mldsa_native_backend::sig_sign, pq::mldsa_native_backend::sig_verify});
#endif
#if defined(AEGIS_HAVE_LIBOQS)
    out.push_back({"liboqs", pq::liboqs_backend::sig_available, pq::liboqs_backend::sig_keypair,
                   pq::liboqs_backend::sig_sign, pq::liboqs_backend::sig_verify});
#endif
    return out;
}

} // namespace

TEST_CASE("ML-DSA interop across every compiled backend", "[backend][interop][sig]") {
    auto alg = GENERATE(as<std::string>{}, "ML-DSA-44", "ML-DSA-65", "ML-DSA-87");
    const std::vector<uint8_t> msg = {'a', 'e', 'g', 'i', 's', ' ', 'i', 'n', 't', 'e', 'r', 'o', 'p'};

    std::vector<sig_backend> usable;
    for (auto& b : sig_backends()) {
        if (b.available(alg)) usable.push_back(b);
    }
    if (usable.size() < 2) SKIP("fewer than two ML-DSA backends available (OpenSSL older than 3.5?)");

    for (const auto& signer : usable) {
        std::vector<uint8_t> pub;
        aegis::secure_vector priv;
        signer.keypair(alg, pub, priv);
        auto sig = signer.sign(alg, msg, priv);

        for (const auto& verifier : usable) {
            INFO(alg << ": signed by " << signer.name << ", verified by " << verifier.name);
            REQUIRE(verifier.verify(alg, msg, sig, pub));

            // the other backend can also sign with a key it didn't create
            auto cross_sig = verifier.sign(alg, msg, priv);
            REQUIRE(signer.verify(alg, msg, cross_sig, pub));

            auto bad = sig;
            bad[10] ^= 0x01;
            REQUIRE_FALSE(verifier.verify(alg, msg, bad, pub));
        }
    }
}

#if defined(AEGIS_HAVE_LIBOQS)
TEST_CASE("ML-KEM interop between OpenSSL and liboqs", "[backend][interop][kem]") {
    auto alg = GENERATE(as<std::string>{}, "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024");
    if (!pq::openssl_backend::kem_available(alg)) SKIP("OpenSSL older than 3.5: no native " << alg << " to interop with");
    REQUIRE(pq::liboqs_backend::kem_available(alg));

    SECTION("liboqs keypair, OpenSSL encapsulates, liboqs decapsulates") {
        std::vector<uint8_t> pub, ct;
        aegis::secure_vector priv, ss_enc, ss_dec;
        pq::liboqs_backend::kem_keypair(alg, pub, priv);
        pq::openssl_backend::kem_encaps(alg, pub, ct, ss_enc);
        pq::liboqs_backend::kem_decaps(alg, ct, priv, ss_dec);
        REQUIRE(ss_enc == ss_dec);
    }

    SECTION("OpenSSL keypair, liboqs encapsulates, OpenSSL decapsulates") {
        std::vector<uint8_t> pub, ct;
        aegis::secure_vector priv, ss_enc, ss_dec;
        pq::openssl_backend::kem_keypair(alg, pub, priv);
        pq::liboqs_backend::kem_encaps(alg, pub, ct, ss_enc);
        pq::openssl_backend::kem_decaps(alg, ct, priv, ss_dec);
        REQUIRE(ss_enc == ss_dec);
    }

    SECTION("Secret keys move between backends") {
        std::vector<uint8_t> pub, ct;
        aegis::secure_vector priv, ss_enc, ss_dec;
        pq::liboqs_backend::kem_keypair(alg, pub, priv);
        pq::liboqs_backend::kem_encaps(alg, pub, ct, ss_enc);
        pq::openssl_backend::kem_decaps(alg, ct, priv, ss_dec); // liboqs secret key inside openssl
        REQUIRE(ss_enc == ss_dec);
    }
}
#endif
