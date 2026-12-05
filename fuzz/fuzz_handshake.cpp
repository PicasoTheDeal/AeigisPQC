// libFuzzer harness: throws arbitrary bytes at every parser that faces the network.
// build: cmake -B build-fuzz -DCMAKE_CXX_COMPILER=clang++ -DAEGIS_BUILD_FUZZERS=ON
// run  : ./build-fuzz/aegis_fuzz_handshake -max_total_time=60
#include "aegis/aegis_session.hpp"
#include <cstddef>
#include <cstdint>
#include <exception>

namespace {

using aegis::session::aegis_session;
using aegis::session::role;

// one fixed pair of identities so every iteration reaches deep into the handshake
struct fixture {
    aegis::key_pair alice_keys;
    aegis::key_pair bob_keys;

    fixture() {
        aegis_session a(role::initiator), b(role::responder);
        a.initialize_identity();
        b.initialize_identity();
        alice_keys = a.export_identity_keypair();
        bob_keys = b.export_identity_keypair();
    }
};

const fixture& fx() {
    static const fixture f;
    return f;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::span<const uint8_t> input(data, size);

    // raw frame parser
    try { (void)aegis::net::unpack_frame(input); } catch (const std::exception&) {}

    // responder parsing a client_hello
    try {
        aegis_session bob(role::responder);
        bob.load_identity(fx().bob_keys);
        bob.trust_peer_identity(fx().alice_keys.public_key);
        (void)bob.process_client_hello(input);
    } catch (const std::exception&) {}

    // initiator parsing a server_hello after a real client_hello
    try {
        aegis_session alice(role::initiator);
        alice.load_identity(fx().alice_keys);
        alice.trust_peer_identity(fx().bob_keys.public_key);
        (void)alice.create_client_hello();
        (void)alice.process_server_hello(input);
    } catch (const std::exception&) {}

    return 0;
}
