#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include "aegis/policy_manager.hpp"
#include "aegis/kdf.hpp"
#include "aegis/fips.hpp"
#include <openssl/err.h>
#include "test_helpers.hpp"
#include <algorithm>

TEST_CASE("Hybrid KEM engine boundary validation", "[crypto][kem]") {
    AEGIS_REQUIRE_STANDARD_SUITES();
    aegis::policy::crypto_agility_engine agility(aegis::security_level::nist_level_3, aegis::suite_family::standard);
    auto kem = agility.create_kem_engine();

    SECTION("Keypair length correctness") {
        auto pair = kem->generate_keypair();
        REQUIRE(pair.public_key.size() == (aegis::x25519_pub_len + aegis::mlkem768_pub_len));
        REQUIRE(pair.secret_key.size() == (aegis::x25519_priv_len + aegis::mlkem768_priv_len));
    }

    SECTION("Reject malformed public keys") {
        std::vector<uint8_t> invalid_pubkey(100, 0xFF); // incorrect length
        REQUIRE_THROWS_AS(kem->encapsulate(invalid_pubkey), std::invalid_argument);
    }

    SECTION("Reject malformed ciphertext and secret key lengths") {
        auto pair = kem->generate_keypair();
        auto enc = kem->encapsulate(pair.public_key);

        std::vector<uint8_t> short_ct(enc.ciphertext.begin(), enc.ciphertext.begin() + 40);
        REQUIRE_THROWS_AS(kem->decapsulate(short_ct, pair.secret_key), std::invalid_argument);

        auto long_ct = enc.ciphertext;
        long_ct.push_back(0x00);
        REQUIRE_THROWS_AS(kem->decapsulate(long_ct, pair.secret_key), std::invalid_argument);

        std::vector<uint8_t> short_sk(pair.secret_key.begin(), pair.secret_key.begin() + 64);
        REQUIRE_THROWS_AS(kem->decapsulate(enc.ciphertext, short_sk), std::invalid_argument);
    }

    SECTION("Encapsulation and decapsulation agree") {
        auto pair = kem->generate_keypair();
        auto enc = kem->encapsulate(pair.public_key);
        auto dec = kem->decapsulate(enc.ciphertext, pair.secret_key);
        REQUIRE(enc.shared_secret.size() == 32);
        REQUIRE(dec == enc.shared_secret);
    }

    SECTION("Tampered ML-KEM ciphertext yields a different secret (implicit rejection)") {
        auto pair = kem->generate_keypair();
        auto enc = kem->encapsulate(pair.public_key);
        enc.ciphertext.back() ^= 0x01;
        auto dec = kem->decapsulate(enc.ciphertext, pair.secret_key);
        REQUIRE(dec != enc.shared_secret);
    }
}

TEST_CASE("Every NIST level maps to its own suite", "[crypto][policy]") {
    AEGIS_REQUIRE_STANDARD_SUITES();
    struct expected_sizes {
        aegis::security_level level;
        size_t kem_pub;
        uint8_t id;
    };

    auto e = GENERATE(
        expected_sizes{aegis::security_level::nist_level_1, aegis::x25519_pub_len + aegis::mlkem512_pub_len, 1},
        expected_sizes{aegis::security_level::nist_level_3, aegis::x25519_pub_len + aegis::mlkem768_pub_len, 3},
        expected_sizes{aegis::security_level::nist_level_5, aegis::x448_pub_len + aegis::mlkem1024_pub_len, 5}
    );

    aegis::policy::crypto_agility_engine agility(e.level, aegis::suite_family::standard);
    REQUIRE(agility.suite().id == e.id);

    auto kem = agility.create_kem_engine();
    auto pair = kem->generate_keypair();
    REQUIRE(pair.public_key.size() == e.kem_pub);

    auto enc = kem->encapsulate(pair.public_key);
    REQUIRE(kem->decapsulate(enc.ciphertext, pair.secret_key) == enc.shared_secret);

    auto sig = agility.create_signature_engine();
    auto keys = sig->generate_keypair();
    std::vector<uint8_t> msg = {0x01, 0x02, 0x03};
    REQUIRE(sig->verify(msg, sig->sign(msg, keys.secret_key), keys.public_key));
}

TEST_CASE("Active backend ships every suite", "[crypto][backend]") {
    INFO("backend: " << aegis::backend_name());
    const auto kem = aegis::kem_backend_name();
    const auto sig = aegis::sig_backend_name();
    REQUIRE((kem == "openssl" || kem == "liboqs"));
    REQUIRE((sig == "openssl" || sig == "mldsa-native" || sig == "liboqs"));
    for (auto family : {aegis::suite_family::standard, aegis::suite_family::fips}) {
        REQUIRE(aegis::suite_available(aegis::suite_for(aegis::security_level::nist_level_1, family)));
        REQUIRE(aegis::suite_available(aegis::suite_for(aegis::security_level::nist_level_3, family)));
        REQUIRE(aegis::suite_available(aegis::suite_for(aegis::security_level::nist_level_5, family)));
    }
}

TEST_CASE("FIPS suites use NIST curves and their own wire ids", "[crypto][policy][fips]") {
    struct expected {
        aegis::security_level level;
        size_t kem_pub;
        uint8_t id;
    };

    auto e = GENERATE(
        expected{aegis::security_level::nist_level_1, aegis::p256_pub_len + aegis::mlkem512_pub_len, 0x11},
        expected{aegis::security_level::nist_level_3, aegis::p256_pub_len + aegis::mlkem768_pub_len, 0x13},
        expected{aegis::security_level::nist_level_5, aegis::p384_pub_len + aegis::mlkem1024_pub_len, 0x15}
    );

    aegis::policy::crypto_agility_engine agility(e.level, aegis::suite_family::fips);
    REQUIRE(agility.suite().id == e.id);
    REQUIRE(aegis::suite_from_id(e.id) == &agility.suite());

    auto kem = agility.create_kem_engine();
    auto pair = kem->generate_keypair();
    REQUIRE(pair.public_key.size() == e.kem_pub);
    REQUIRE(pair.public_key[0] == 0x04); // uncompressed point

    auto enc = kem->encapsulate(pair.public_key);
    REQUIRE(kem->decapsulate(enc.ciphertext, pair.secret_key) == enc.shared_secret);
}

TEST_CASE("Standard suites are refused in a fips build", "[crypto][policy][fips]") {
    if (!aegis::fips_build()) SKIP("not a fips build");
    aegis::policy::crypto_agility_engine agility(aegis::security_level::nist_level_3, aegis::suite_family::standard);
    REQUIRE_THROWS_AS(agility.create_kem_engine(), std::logic_error);

    // once a fips engine exists, everything goes through the fips provider only
    aegis::policy::crypto_agility_engine fips_engine(aegis::security_level::nist_level_3, aegis::suite_family::fips);
    (void)fips_engine.create_kem_engine();
    REQUIRE(aegis::fips::provider_active());
    EVP_MD* md5 = EVP_MD_fetch(nullptr, "MD5", nullptr); // not in the fips provider
    REQUIRE(md5 == nullptr);
    ERR_clear_error();
}

TEST_CASE("ML-KEM rejects an invalid public key encoding", "[crypto][kem]") {
    // fips 203 input check: coefficients must be < q (3329). 0xFF.. bytes break that
    aegis::policy::crypto_agility_engine agility(aegis::security_level::nist_level_3);
    auto kem = agility.create_kem_engine();
    auto pair = kem->generate_keypair();
    auto bad = pair.public_key;
    const auto off = static_cast<std::ptrdiff_t>(agility.suite().classical_pub_len);
    std::fill(bad.begin() + off, bad.begin() + off + 384, 0xFF);

    if (aegis::kem_backend_name() == "openssl") {
        REQUIRE_THROWS_AS(kem->encapsulate(bad), std::invalid_argument);
    } else {
        SUCCEED("liboqs does not run the fips 203 encapsulation key check");
    }
}

TEST_CASE("ML-DSA signature verification and tampering", "[crypto][sig]") {
    aegis::policy::crypto_agility_engine agility(aegis::security_level::nist_level_3);
    auto sig_engine = agility.create_signature_engine();

    auto keys = sig_engine->generate_keypair();
    std::vector<uint8_t> msg = {0x01, 0x02, 0x03, 0x04, 0x05};

    auto signature = sig_engine->sign(msg, keys.secret_key);
    REQUIRE_FALSE(signature.empty());

    SECTION("Valid signature passes") {
        REQUIRE(sig_engine->verify(msg, signature, keys.public_key));
    }

    SECTION("Corrupted payload fails verification") {
        auto tampered_msg = msg;
        tampered_msg[0] ^= 0xFF;
        REQUIRE_FALSE(sig_engine->verify(tampered_msg, signature, keys.public_key));
    }

    SECTION("Corrupted signature fails verification") {
        auto tampered_sig = signature;
        tampered_sig[0] ^= 0xFF;
        REQUIRE_FALSE(sig_engine->verify(msg, tampered_sig, keys.public_key));
    }

    SECTION("Wrong sized keys and signatures are rejected, never read past") {
        std::vector<uint8_t> short_pub(keys.public_key.begin(), keys.public_key.begin() + 10);
        REQUIRE_FALSE(sig_engine->verify(msg, signature, short_pub));

        auto long_sig = signature;
        long_sig.resize(signature.size() + 4096, 0x00);
        REQUIRE_FALSE(sig_engine->verify(msg, long_sig, keys.public_key));

        std::vector<uint8_t> short_sk(32, 0x01);
        REQUIRE_THROWS_AS(sig_engine->sign(msg, short_sk), std::invalid_argument);
    }
}

TEST_CASE("HKDF matches RFC 5869 test case 1", "[crypto][kdf]") {
    // rfc 5869 appendix a.1
    std::vector<uint8_t> ikm(22, 0x0b);
    std::vector<uint8_t> salt = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c};
    std::vector<uint8_t> info = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9};
    std::vector<uint8_t> expected = {
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
        0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
        0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65
    };

    auto okm = aegis::crypto::hkdf(EVP_sha256(), salt, ikm, info, expected.size());
    REQUIRE(std::vector<uint8_t>(okm.begin(), okm.end()) == expected);
}
