#include <catch2/catch_test_macros.hpp>
#include "aegis/c_api.h"
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> read_outbound(aegis_session_handle_t* h) {
    size_t len = 0;
    REQUIRE(aegis_session_read_outbound(h, nullptr, 0, &len) == AEGIS_SUCCESS); // length query
    std::vector<uint8_t> buf(len);
    REQUIRE(aegis_session_read_outbound(h, buf.data(), buf.size(), &len) == AEGIS_SUCCESS);
    return buf;
}

std::vector<uint8_t> identity_of(aegis_session_handle_t* h) {
    size_t len = 0;
    REQUIRE(aegis_session_export_identity_public_key(h, nullptr, 0, &len) == AEGIS_SUCCESS);
    std::vector<uint8_t> buf(len);
    REQUIRE(aegis_session_export_identity_public_key(h, buf.data(), buf.size(), &len) == AEGIS_SUCCESS);
    return buf;
}

} // namespace

TEST_CASE("C-ABI Handshake and Encryption Lifecycle", "[ffi][c_api]") {
    aegis_session_handle_t* alice = nullptr;
    aegis_session_handle_t* bob = nullptr;

    REQUIRE(aegis_session_create(AEGIS_ROLE_INITIATOR, AEGIS_SEC_LEVEL_NIST_3, &alice) == AEGIS_SUCCESS);
    REQUIRE(aegis_session_create(AEGIS_ROLE_RESPONDER, AEGIS_SEC_LEVEL_NIST_3, &bob) == AEGIS_SUCCESS);

    REQUIRE(aegis_session_initialize_identity(alice) == AEGIS_SUCCESS);
    REQUIRE(aegis_session_initialize_identity(bob) == AEGIS_SUCCESS);

    // Pin identities out of band
    auto alice_id = identity_of(alice);
    auto bob_id = identity_of(bob);
    REQUIRE(aegis_session_trust_peer_identity(alice, bob_id.data(), bob_id.size()) == AEGIS_SUCCESS);
    REQUIRE(aegis_session_trust_peer_identity(bob, alice_id.data(), alice_id.size()) == AEGIS_SUCCESS);

    // Nothing to send yet
    size_t none = 0;
    REQUIRE(aegis_session_read_outbound(alice, nullptr, 0, &none) == AEGIS_ERROR_NO_DATA);

    // Three message handshake
    REQUIRE(aegis_session_create_client_hello(alice) == AEGIS_SUCCESS);
    auto ch = read_outbound(alice);

    REQUIRE(aegis_session_process_client_hello(bob, ch.data(), ch.size()) == AEGIS_SUCCESS);
    auto sh = read_outbound(bob);

    REQUIRE(aegis_session_process_server_hello(alice, sh.data(), sh.size()) == AEGIS_SUCCESS);
    auto cf = read_outbound(alice);

    REQUIRE(aegis_session_process_client_finished(bob, cf.data(), cf.size()) == AEGIS_SUCCESS);

    REQUIRE(aegis_session_is_established(alice));
    REQUIRE(aegis_session_is_established(bob));

    // Session ids agree
    uint8_t id_a[64], id_b[64];
    size_t id_a_len = 0, id_b_len = 0;
    REQUIRE(aegis_session_get_session_id(alice, id_a, sizeof(id_a), &id_a_len) == AEGIS_SUCCESS);
    REQUIRE(aegis_session_get_session_id(bob, id_b, sizeof(id_b), &id_b_len) == AEGIS_SUCCESS);
    REQUIRE(std::vector<uint8_t>(id_a, id_a + id_a_len) == std::vector<uint8_t>(id_b, id_b + id_b_len));

    // Record Encryption via C API (length query first, no state change)
    std::vector<uint8_t> msg = {'F', 'F', 'I', '_', 'T', 'E', 'S', 'T'};
    std::vector<uint8_t> aad = {'A', 'A', 'D'};
    size_t rec_len = 0;
    REQUIRE(aegis_session_encrypt_record(alice, msg.data(), msg.size(), aad.data(), aad.size(), nullptr, 0, &rec_len) == AEGIS_SUCCESS);
    REQUIRE(rec_len == msg.size() + aegis_record_overhead());

    std::vector<uint8_t> small(rec_len - 1);
    REQUIRE(aegis_session_encrypt_record(alice, msg.data(), msg.size(), aad.data(), aad.size(), small.data(), small.size(), &rec_len) == AEGIS_ERROR_BUFFER_TOO_SMALL);

    std::vector<uint8_t> record(rec_len);
    REQUIRE(aegis_session_encrypt_record(alice, msg.data(), msg.size(), aad.data(), aad.size(), record.data(), record.size(), &rec_len) == AEGIS_SUCCESS);

    // Bob decrypts record via C API
    size_t pt_len = 0;
    REQUIRE(aegis_session_decrypt_record(bob, record.data(), record.size(), aad.data(), aad.size(), nullptr, 0, &pt_len) == AEGIS_SUCCESS);
    std::vector<uint8_t> decrypted(pt_len);
    REQUIRE(aegis_session_decrypt_record(bob, record.data(), record.size(), aad.data(), aad.size(), decrypted.data(), decrypted.size(), &pt_len) == AEGIS_SUCCESS);
    REQUIRE(decrypted == msg);

    // Replay is reported as a security failure
    REQUIRE(aegis_session_decrypt_record(bob, record.data(), record.size(), aad.data(), aad.size(), decrypted.data(), decrypted.size(), &pt_len) == AEGIS_ERROR_SECURITY);
    REQUIRE_FALSE(aegis_session_is_established(bob));

    aegis_session_destroy(alice);
    aegis_session_destroy(bob);
}

TEST_CASE("C-ABI rejects unpinned peers and bad arguments", "[ffi][c_api]") {
    aegis_session_handle_t* h = nullptr;
    REQUIRE(aegis_session_create(AEGIS_ROLE_INITIATOR, static_cast<aegis_c_security_level_t>(4), &h) == AEGIS_ERROR_INVALID_ARGUMENT);
    REQUIRE(h == nullptr);
    REQUIRE(aegis_session_create(AEGIS_ROLE_INITIATOR, AEGIS_SEC_LEVEL_NIST_3, nullptr) == AEGIS_ERROR_NULL_POINTER);

    aegis_session_handle_t* alice = nullptr;
    aegis_session_handle_t* bob = nullptr;
    aegis_session_handle_t* mallory = nullptr;
    REQUIRE(aegis_session_create(AEGIS_ROLE_INITIATOR, AEGIS_SEC_LEVEL_NIST_3, &alice) == AEGIS_SUCCESS);
    REQUIRE(aegis_session_create(AEGIS_ROLE_RESPONDER, AEGIS_SEC_LEVEL_NIST_3, &bob) == AEGIS_SUCCESS);
    REQUIRE(aegis_session_create(AEGIS_ROLE_INITIATOR, AEGIS_SEC_LEVEL_NIST_3, &mallory) == AEGIS_SUCCESS);
    REQUIRE(aegis_session_initialize_identity(alice) == AEGIS_SUCCESS);
    REQUIRE(aegis_session_initialize_identity(bob) == AEGIS_SUCCESS);
    REQUIRE(aegis_session_initialize_identity(mallory) == AEGIS_SUCCESS);

    // Handshake without a pin is a logic error, not a silent success
    REQUIRE(aegis_session_create_client_hello(alice) == AEGIS_ERROR_LOGIC);

    auto alice_id = identity_of(alice);
    auto bob_id = identity_of(bob);
    REQUIRE(aegis_session_trust_peer_identity(bob, alice_id.data(), alice_id.size()) == AEGIS_SUCCESS);
    REQUIRE(aegis_session_trust_peer_identity(mallory, bob_id.data(), bob_id.size()) == AEGIS_SUCCESS);

    REQUIRE(aegis_session_create_client_hello(mallory) == AEGIS_SUCCESS);
    auto evil = read_outbound(mallory);
    REQUIRE(aegis_session_process_client_hello(bob, evil.data(), evil.size()) == AEGIS_ERROR_SECURITY);

    REQUIRE(std::string(aegis_status_string(AEGIS_ERROR_SECURITY)).find("authentication") != std::string::npos);
    REQUIRE(std::string(aegis_backend_name()).size() > 0);

    // explicit families: fips always works, standard only outside a fips build
    aegis_session_handle_t* f = nullptr;
    REQUIRE(aegis_session_create_ex(AEGIS_ROLE_INITIATOR, AEGIS_SEC_LEVEL_NIST_5, AEGIS_SUITE_FIPS, &f) == AEGIS_SUCCESS);
    aegis_session_destroy(f);
    aegis_session_handle_t* s = nullptr;
    auto st = aegis_session_create_ex(AEGIS_ROLE_INITIATOR, AEGIS_SEC_LEVEL_NIST_3, AEGIS_SUITE_STANDARD, &s);
    REQUIRE(st == (aegis_fips_build() ? AEGIS_ERROR_LOGIC : AEGIS_SUCCESS));
    aegis_session_destroy(s);
    REQUIRE(aegis_session_create_ex(AEGIS_ROLE_INITIATOR, AEGIS_SEC_LEVEL_NIST_3, static_cast<aegis_c_suite_family_t>(9), &s) == AEGIS_ERROR_INVALID_ARGUMENT);

    aegis_session_destroy(alice);
    aegis_session_destroy(bob);
    aegis_session_destroy(mallory);
}
