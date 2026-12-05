#include <catch2/catch_test_macros.hpp>
#include "aegis/aead.hpp"
#include "aegis/aegis_session.hpp"
#include "test_helpers.hpp"

using namespace aegis_test;

TEST_CASE("AES-256-GCM Direct Encrypt and Decrypt", "[crypto][aead]") {
    std::vector<uint8_t> key(32, 0x42);
    std::vector<uint8_t> plaintext = {'H', 'e', 'l', 'l', 'o', ' ', 'A', 'E', 'G', 'I', 'S'};
    std::vector<uint8_t> aad = {'a', 'd', 'd', 'i', 't', 'i', 'o', 'n', 'a', 'l'};

    SECTION("Successful Encryption and Decryption") {
        auto res = aegis::crypto::aead_encrypt(key, plaintext, aad);
        REQUIRE(res.iv.size() == 12);
        REQUIRE(res.tag.size() == 16);
        REQUIRE(res.ciphertext.size() == plaintext.size());

        auto decrypted = aegis::crypto::aead_decrypt(key, res.iv, res.ciphertext, res.tag, aad);
        REQUIRE(std::vector<uint8_t>(decrypted.begin(), decrypted.end()) == plaintext);
    }

    SECTION("Tampered Ciphertext Fails Decryption") {
        auto res = aegis::crypto::aead_encrypt(key, plaintext, aad);
        res.ciphertext[0] ^= 0xFF; // Corrupt ciphertext byte

        REQUIRE_THROWS_AS(
            aegis::crypto::aead_decrypt(key, res.iv, res.ciphertext, res.tag, aad),
            aegis::security_error
        );
    }

    SECTION("Tampered Tag Fails Decryption") {
        auto res = aegis::crypto::aead_encrypt(key, plaintext, aad);
        res.tag[0] ^= 0xFF; // Corrupt auth tag byte

        REQUIRE_THROWS_AS(
            aegis::crypto::aead_decrypt(key, res.iv, res.ciphertext, res.tag, aad),
            std::runtime_error
        );
    }

    SECTION("Mismatched AAD Fails Decryption") {
        auto res = aegis::crypto::aead_encrypt(key, plaintext, aad);
        std::vector<uint8_t> bad_aad = {'b', 'a', 'd', '_', 'a', 'a', 'd'};

        REQUIRE_THROWS_AS(
            aegis::crypto::aead_decrypt(key, res.iv, res.ciphertext, res.tag, bad_aad),
            std::runtime_error
        );
    }

    SECTION("Explicit IV is deterministic and empty plaintext works") {
        std::vector<uint8_t> iv(12, 0x07);
        auto a = aegis::crypto::aead_encrypt_with_iv(key, iv, plaintext, aad);
        auto b = aegis::crypto::aead_encrypt_with_iv(key, iv, plaintext, aad);
        REQUIRE(a.ciphertext == b.ciphertext);
        REQUIRE(a.tag == b.tag);

        std::vector<uint8_t> empty;
        auto e = aegis::crypto::aead_encrypt_with_iv(key, iv, empty, aad);
        REQUIRE(e.ciphertext.empty());
        REQUIRE(aegis::crypto::aead_decrypt(key, iv, e.ciphertext, e.tag, aad).empty());
    }
}

TEST_CASE("Session Record Layer Encryption/Decryption Flow", "[session][aead]") {
    session_pair p;
    p.handshake();

    std::vector<uint8_t> payload = {'S', 'e', 'c', 'r', 'e', 't', ' ', 'D', 'a', 't', 'a'};
    std::vector<uint8_t> aad = {'c', 'h', 'a', 'n', 'n', 'e', 'l', '_', '1'};

    SECTION("Both directions with derived traffic keys") {
        // Alice encrypts record using c2s traffic key
        auto record = p.alice.encrypt_record(payload, aad);
        REQUIRE(record.size() == payload.size() + aegis::session::record_overhead);

        // Bob decrypts record using the same derived key
        auto decrypted = p.bob.decrypt_record(record, aad);
        REQUIRE(std::vector<uint8_t>(decrypted.begin(), decrypted.end()) == payload);

        // And back the other way with s2c
        auto reply = p.bob.encrypt_record(payload);
        auto reply_pt = p.alice.decrypt_record(reply);
        REQUIRE(std::vector<uint8_t>(reply_pt.begin(), reply_pt.end()) == payload);
    }

    SECTION("Many records in order") {
        for (int i = 0; i < 100; ++i) {
            std::vector<uint8_t> msg(static_cast<size_t>(i), static_cast<uint8_t>(i));
            auto pt = p.bob.decrypt_record(p.alice.encrypt_record(msg));
            REQUIRE(std::vector<uint8_t>(pt.begin(), pt.end()) == msg);
        }
    }

    SECTION("Same plaintext never encrypts to the same record") {
        auto r1 = p.alice.encrypt_record(payload);
        auto r2 = p.alice.encrypt_record(payload);
        REQUIRE(r1 != r2);
    }

    SECTION("Wrong AAD kills the session") {
        auto record = p.alice.encrypt_record(payload, aad);
        REQUIRE_THROWS_AS(p.bob.decrypt_record(record), aegis::security_error);
        REQUIRE(p.bob.get_state() == aegis::session::session_state::failed);
    }

    SECTION("Tampered sequence number is detected") {
        auto record = p.alice.encrypt_record(payload);
        record[aegis::net::frame_header_size + 7] ^= 0x01; // seq goes 0 -> 1
        REQUIRE_THROWS_AS(p.bob.decrypt_record(record), aegis::security_error);
    }
}
