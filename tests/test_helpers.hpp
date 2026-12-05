#pragma once
#include <catch2/catch_test_macros.hpp>
#include "aegis/aegis_session.hpp"
#include <string_view>
#include <vector>

namespace aegis_test {

using aegis::session::aegis_session;
using aegis::session::role;

inline std::vector<uint8_t> bytes(std::string_view s) {
    return {s.begin(), s.end()};
}

// X25519 / X448 suites are refused in a fips build, tests that need them skip there
#define AEGIS_REQUIRE_STANDARD_SUITES()                                                       \
    do {                                                                                     \
        if (aegis::fips_build()) SKIP("standard (X25519/X448) suites are disabled in a fips build"); \
    } while (0)

// alice = initiator, bob = responder, identities pinned both ways
struct session_pair {
    aegis_session alice;
    aegis_session bob;

    explicit session_pair(aegis::security_level level = aegis::security_level::nist_level_3,
                          aegis::suite_family family = aegis::default_suite_family())
        : alice(role::initiator, level, family), bob(role::responder, level, family) {
        alice.initialize_identity();
        bob.initialize_identity();
        alice.trust_peer_identity(bob.export_identity_public_key());
        bob.trust_peer_identity(alice.export_identity_public_key());
    }

    void handshake() {
        auto ch = alice.create_client_hello();
        auto sh = bob.process_client_hello(ch);
        auto cf = alice.process_server_hello(sh);
        bob.process_client_finished(cf);
    }
};

} // namespace aegis_test
