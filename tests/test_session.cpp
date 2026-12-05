#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include "aegis/aegis_session.hpp"
#include "test_helpers.hpp"

using namespace aegis_test;
using aegis::session::session_state;

TEST_CASE("Session state machine constraints", "[session][state]") {
    aegis_session session(role::initiator, aegis::security_level::nist_level_3);

    SECTION("Uninitialized session blocks key export") {
        REQUIRE_THROWS_AS(session.export_identity_public_key(), std::logic_error);
        REQUIRE_THROWS_AS(session.export_identity_keypair(), std::logic_error);
    }

    SECTION("Uninitialized session blocks handshake") {
        REQUIRE_THROWS_AS(session.create_client_hello(), std::logic_error);
    }

    SECTION("Initialization unlocks export functions") {
        session.initialize_identity();
        REQUIRE(session.get_state() == session_state::key_generated);
        REQUIRE_NOTHROW(session.export_identity_public_key());
    }

    SECTION("Handshake refuses to start without a pinned peer") {
        session.initialize_identity();
        REQUIRE_THROWS_AS(session.create_client_hello(), std::logic_error);
    }

    SECTION("Roles are enforced") {
        session.initialize_identity();
        std::vector<uint8_t> dummy(64, 0x00);
        REQUIRE_THROWS_AS(session.process_client_hello(dummy), std::logic_error);
    }

    SECTION("Records are blocked before handshake completion") {
        session.initialize_identity();
        std::vector<uint8_t> msg = {0x01};
        REQUIRE_THROWS_AS(session.encrypt_record(msg), std::logic_error);
    }
}

TEST_CASE("Full mutual handshake at every NIST level", "[session][handshake]") {
    auto level = GENERATE(aegis::security_level::nist_level_1,
                          aegis::security_level::nist_level_3,
                          aegis::security_level::nist_level_5);

    session_pair p(level);
    p.handshake();

    REQUIRE(p.alice.get_state() == session_state::handshake_complete);
    REQUIRE(p.bob.get_state() == session_state::handshake_complete);
    REQUIRE(std::ranges::equal(p.alice.session_id(), p.bob.session_id()));

    // each side learned the other's pinned identity
    REQUIRE(std::ranges::equal(p.alice.peer_identity(), p.bob.export_identity_public_key()));
    REQUIRE(std::ranges::equal(p.bob.peer_identity(), p.alice.export_identity_public_key()));

    // exporter gives both ends the same keying material
    auto a = p.alice.export_keying_material("app channel 1", 32);
    auto b = p.bob.export_keying_material("app channel 1", 32);
    REQUIRE(a == b);
    REQUIRE(a != p.alice.export_keying_material("app channel 2", 32));
}

TEST_CASE("FIPS suites handshake at every level in any build", "[session][handshake][fips]") {
    auto level = GENERATE(aegis::security_level::nist_level_1,
                          aegis::security_level::nist_level_3,
                          aegis::security_level::nist_level_5);

    session_pair p(level, aegis::suite_family::fips);
    p.handshake();
    REQUIRE(p.alice.get_state() == session_state::handshake_complete);
    REQUIRE(p.bob.get_state() == session_state::handshake_complete);
    REQUIRE(std::ranges::equal(p.alice.session_id(), p.bob.session_id()));

    auto pt = p.bob.decrypt_record(p.alice.encrypt_record(bytes("fips channel")));
    REQUIRE(std::string(pt.begin(), pt.end()) == "fips channel");
}

TEST_CASE("Standard and FIPS families never silently mix", "[session][handshake][fips]") {
    AEGIS_REQUIRE_STANDARD_SUITES();
    aegis_session alice(role::initiator, aegis::security_level::nist_level_3, aegis::suite_family::standard);
    aegis_session bob(role::responder, aegis::security_level::nist_level_3, aegis::suite_family::fips);
    alice.initialize_identity();
    bob.initialize_identity();
    // same ml-dsa-65 identity size in both families, so the pins are valid
    alice.trust_peer_identity(bob.export_identity_public_key());
    bob.trust_peer_identity(alice.export_identity_public_key());

    REQUIRE_THROWS_AS(bob.process_client_hello(alice.create_client_hello()), aegis::security_error);
}

TEST_CASE("Two handshakes between the same peers produce different sessions", "[session][handshake]") {
    session_pair p1, p2;
    p1.handshake();
    p2.handshake();
    REQUIRE_FALSE(std::ranges::equal(p1.alice.session_id(), p2.alice.session_id()));
}

TEST_CASE("Long-term identity can be persisted and reloaded", "[session][identity]") {
    aegis_session original(role::responder);
    original.initialize_identity();
    auto stored = original.export_identity_keypair();

    aegis_session alice(role::initiator);
    alice.initialize_identity();

    aegis_session bob(role::responder);
    bob.load_identity(stored);
    REQUIRE(bob.identity_fingerprint() == original.identity_fingerprint());

    alice.trust_peer_identity(original.export_identity_public_key());
    bob.trust_peer_identity(alice.export_identity_public_key());

    auto sh = bob.process_client_hello(alice.create_client_hello());
    bob.process_client_finished(alice.process_server_hello(sh));
    REQUIRE(bob.get_state() == session_state::handshake_complete);

    SECTION("Mismatched keypair halves are rejected") {
        aegis_session other(role::responder);
        other.initialize_identity();
        auto mixed = other.export_identity_keypair();
        mixed.public_key = stored.public_key;

        aegis_session broken(role::responder);
        REQUIRE_THROWS_AS(broken.load_identity(mixed), std::invalid_argument);
    }
}

TEST_CASE("Session peer verification fail-safe", "[session][security]") {
    session_pair p;
    auto ch = p.alice.create_client_hello();
    auto sh = p.bob.process_client_hello(ch);

    SECTION("Tampered server signature transitions session state to failed") {
        // flip a byte inside the server's signature region (near the end, before the finished mac)
        sh[sh.size() - 64] ^= 0xFF;
        REQUIRE_THROWS_AS(p.alice.process_server_hello(sh), aegis::security_error);
        REQUIRE(p.alice.get_state() == session_state::failed);
    }

    SECTION("Tampered server finished is detected") {
        sh.back() ^= 0x01;
        REQUIRE_THROWS_AS(p.alice.process_server_hello(sh), aegis::security_error);
        REQUIRE(p.alice.get_state() == session_state::failed);
    }

    SECTION("Tampered kem ciphertext breaks the signed transcript") {
        // frame header(7) + version(1) + suite(1) + server_random(32) + length(4) = first ct byte
        constexpr size_t kem_ct_offset = aegis::net::frame_header_size + 1 + 1 + aegis::session::handshake_random_len + 4;
        sh[kem_ct_offset + 100] ^= 0x01;
        REQUIRE_THROWS_AS(p.alice.process_server_hello(sh), aegis::security_error);
        REQUIRE(p.alice.get_state() == session_state::failed);
    }

    SECTION("Tampered client finished is detected") {
        auto cf = p.alice.process_server_hello(sh);
        cf.back() ^= 0x01;
        REQUIRE_THROWS_AS(p.bob.process_client_finished(cf), aegis::security_error);
        REQUIRE(p.bob.get_state() == session_state::failed);
    }

    SECTION("Failed sessions stay dead") {
        sh.back() ^= 0x01;
        REQUIRE_THROWS(p.alice.process_server_hello(sh));
        std::vector<uint8_t> msg = {0x01};
        REQUIRE_THROWS_AS(p.alice.encrypt_record(msg), std::logic_error);
    }
}

TEST_CASE("Application signatures are domain separated", "[session][sig]") {
    session_pair p;
    auto payload = bytes("invoice #42");
    auto sig = p.alice.sign_payload(payload);

    REQUIRE(p.bob.verify_payload(payload, sig, p.alice.export_identity_public_key()));
    REQUIRE_FALSE(p.bob.verify_payload(bytes("invoice #43"), sig, p.alice.export_identity_public_key()));
}
