// Regression tests for the attacks found in the v0.1 security review.
// Each one used to succeed against v0.1, each one must now fail closed.
#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include "aegis/aegis_session.hpp"
#include "aegis/policy_manager.hpp"
#include "test_helpers.hpp"
#include <algorithm>
#include <cstring>

using namespace aegis_test;
using aegis::session::session_state;

TEST_CASE("Attack 1: man-in-the-middle with a self-signed identity", "[attack][mitm]") {
    session_pair p;

    // Mallory has her own identity, nobody pinned it
    aegis_session mallory(role::initiator);
    mallory.initialize_identity();
    mallory.trust_peer_identity(p.bob.export_identity_public_key());

    SECTION("Responder rejects an unpinned initiator") {
        auto evil_hello = mallory.create_client_hello();
        REQUIRE_THROWS_AS(p.bob.process_client_hello(evil_hello), aegis::security_error);
        REQUIRE(p.bob.get_state() == session_state::failed);
    }

    SECTION("Initiator rejects an unpinned responder") {
        aegis_session fake_bob(role::responder);
        fake_bob.initialize_identity();
        fake_bob.trust_peer_identity(p.alice.export_identity_public_key());

        auto ch = p.alice.create_client_hello();
        auto evil_sh = fake_bob.process_client_hello(ch);
        REQUIRE_THROWS_AS(p.alice.process_server_hello(evil_sh), aegis::security_error);
        REQUIRE(p.alice.get_state() == session_state::failed);
    }

    SECTION("Claiming Alice's identity without her secret key fails at client finished") {
        // Mallory puts Alice's (public, pinned) identity into her client_hello
        auto evil_hello = mallory.create_client_hello();
        auto mallory_id = mallory.export_identity_public_key();
        auto alice_id = p.alice.export_identity_public_key();
        auto pos = std::search(evil_hello.begin(), evil_hello.end(), mallory_id.begin(), mallory_id.end());
        REQUIRE(pos != evil_hello.end());
        std::copy(alice_id.begin(), alice_id.end(), pos);

        // Bob answers because the claimed identity is pinned...
        (void)p.bob.process_client_hello(evil_hello);
        REQUIRE(p.bob.get_state() == session_state::awaiting_client_finished);

        // ...but the best Mallory can send back is a finished signed with her own key
        aegis_session carol(role::responder);
        carol.initialize_identity();
        carol.trust_peer_identity(mallory_id);
        aegis_session mallory2(role::initiator);
        mallory2.load_identity(mallory.export_identity_keypair());
        mallory2.trust_peer_identity(carol.export_identity_public_key());
        auto forged_finished = mallory2.process_server_hello(carol.process_client_hello(mallory2.create_client_hello()));

        REQUIRE_THROWS_AS(p.bob.process_client_finished(forged_finished), aegis::security_error);
        REQUIRE(p.bob.get_state() == session_state::failed);
    }
}

TEST_CASE("Attack 2: undersized handshake ciphertext (out of bounds read)", "[attack][memory]") {
    SECTION("Truncated server_hello from the network") {
        session_pair p;
        auto ch = p.alice.create_client_hello();
        auto sh = p.bob.process_client_hello(ch);

        // cut the server_hello short and fix up the frame length so it still parses as a frame
        std::vector<uint8_t> evil(sh.begin(), sh.begin() + 120);
        const uint32_t len = static_cast<uint32_t>(evil.size() - aegis::net::frame_header_size);
        evil[3] = static_cast<uint8_t>(len >> 24);
        evil[4] = static_cast<uint8_t>(len >> 16);
        evil[5] = static_cast<uint8_t>(len >> 8);
        evil[6] = static_cast<uint8_t>(len);

        REQUIRE_THROWS_AS(p.alice.process_server_hello(evil), std::invalid_argument);
        REQUIRE(p.alice.get_state() == session_state::failed);
    }

    SECTION("Direct KEM call with a 40 byte ciphertext") {
        aegis::policy::crypto_agility_engine agility;
        auto kem = agility.create_kem_engine();
        auto kp = kem->generate_keypair();
        std::vector<uint8_t> forty(40, 0x41);
        REQUIRE_THROWS_AS(kem->decapsulate(forty, kp.secret_key), std::invalid_argument);
    }
}

TEST_CASE("Attack 3: silent downgrade of NIST level 5 to level 3", "[attack][downgrade]") {
    SECTION("Level 5 really is ML-KEM-1024 + X448") {
        AEGIS_REQUIRE_STANDARD_SUITES();
        aegis::policy::crypto_agility_engine level5(aegis::security_level::nist_level_5, aegis::suite_family::standard);
        auto kp = level5.create_kem_engine()->generate_keypair();
        REQUIRE(kp.public_key.size() == aegis::x448_pub_len + aegis::mlkem1024_pub_len); // not 32 + 1184
        REQUIRE(level5.suite().id == 5);
    }

    SECTION("A level 5 responder refuses a level 3 client_hello") {
        aegis_session alice(role::initiator, aegis::security_level::nist_level_3);
        aegis_session bob(role::responder, aegis::security_level::nist_level_5);
        alice.initialize_identity();
        bob.initialize_identity();

        // pins only need the right size for each side's suite
        aegis_session any_l3(role::responder, aegis::security_level::nist_level_3);
        any_l3.initialize_identity();
        alice.trust_peer_identity(any_l3.export_identity_public_key());

        aegis_session any_l5(role::initiator, aegis::security_level::nist_level_5);
        any_l5.initialize_identity();
        bob.trust_peer_identity(any_l5.export_identity_public_key());

        REQUIRE_THROWS_AS(bob.process_client_hello(alice.create_client_hello()), aegis::security_error);
        REQUIRE(bob.get_state() == session_state::failed);
    }

    SECTION("Rewriting the suite byte on the wire is rejected") {
        session_pair p(aegis::security_level::nist_level_5);
        auto ch = p.alice.create_client_hello();
        ch[aegis::net::frame_header_size + 1] = 3; // 5 -> 3
        REQUIRE_THROWS_AS(p.bob.process_client_hello(ch), aegis::security_error);
    }
}

TEST_CASE("Attack 4: record replay and reflection", "[attack][replay]") {
    session_pair p;
    p.handshake();
    auto record = p.alice.encrypt_record(bytes("transfer $100"));

    SECTION("Replay to the receiver") {
        auto first = p.bob.decrypt_record(record);
        REQUIRE(std::string(first.begin(), first.end()) == "transfer $100");
        REQUIRE_THROWS_AS(p.bob.decrypt_record(record), aegis::security_error);
        REQUIRE(p.bob.get_state() == session_state::failed);
    }

    SECTION("Reflection back to the sender") {
        REQUIRE_THROWS_AS(p.alice.decrypt_record(record), aegis::security_error);
        REQUIRE(p.alice.get_state() == session_state::failed);
    }

    SECTION("Reordering") {
        auto second = p.alice.encrypt_record(bytes("transfer $200"));
        REQUIRE_THROWS_AS(p.bob.decrypt_record(second), aegis::security_error);
    }
}

TEST_CASE("Attack 5: low order X25519 point", "[attack][x25519]") {
    AEGIS_REQUIRE_STANDARD_SUITES();
    aegis::policy::crypto_agility_engine agility(aegis::security_level::nist_level_3, aegis::suite_family::standard);
    auto kem = agility.create_kem_engine();
    auto kp = kem->generate_keypair();

    SECTION("Encapsulating to an all-zero X25519 key aborts") {
        auto pk = kp.public_key;
        std::memset(pk.data(), 0, aegis::x25519_pub_len);
        REQUIRE_THROWS_AS(kem->encapsulate(pk), aegis::security_error);
    }

    SECTION("Decapsulating an all-zero ephemeral key aborts") {
        auto enc = kem->encapsulate(kp.public_key);
        std::memset(enc.ciphertext.data(), 0, aegis::x25519_pub_len);
        REQUIRE_THROWS_AS(kem->decapsulate(enc.ciphertext, kp.secret_key), aegis::security_error);
    }
}

TEST_CASE("Attack 6: invalid P-256 / P-384 points (invalid curve attack)", "[attack][fips][ec]") {
    auto level = GENERATE(aegis::security_level::nist_level_3, aegis::security_level::nist_level_5);
    aegis::policy::crypto_agility_engine agility(level, aegis::suite_family::fips);
    auto kem = agility.create_kem_engine();
    auto kp = kem->generate_keypair();
    const size_t point_len = agility.suite().classical_pub_len;

    SECTION("Point not on the curve") {
        auto pk = kp.public_key;
        pk[point_len - 1] ^= 0x01; // flip a bit of y
        REQUIRE_THROWS_AS(kem->encapsulate(pk), aegis::security_error);
    }

    SECTION("Compressed or garbage encoding") {
        auto pk = kp.public_key;
        pk[0] = 0x02;
        REQUIRE_THROWS_AS(kem->encapsulate(pk), std::invalid_argument);
    }

    SECTION("Off-curve ephemeral key inside a ciphertext") {
        auto enc = kem->encapsulate(kp.public_key);
        enc.ciphertext[point_len - 1] ^= 0x01;
        REQUIRE_THROWS_AS(kem->decapsulate(enc.ciphertext, kp.secret_key), aegis::security_error);
    }
}
