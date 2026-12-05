#include "aegis/aegis_session.hpp"
#include "aegis/fips.hpp"
#include <iostream>
#include <iomanip>
#include <algorithm>
#include <string>
#include <string_view>

void print_hex(std::string_view label, std::span<const uint8_t> data) {
    std::cout << label << " (" << data.size() << " bytes): ";
    for (size_t i = 0; i < std::min(data.size(), size_t{16}); ++i) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
    }
    std::cout << "...\n" << std::dec;
}

std::span<const uint8_t> as_bytes(std::string_view s) {
    return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}

int main() {
    using aegis::session::aegis_session;
    using aegis::session::role;

    try {
        std::cout << "--- starting aegispqc session handshake ---\n\n";

        // 1. initialize alice (initiator) and bob (responder) with long-term identities
        aegis_session alice(role::initiator, aegis::security_level::nist_level_3);
        aegis_session bob(role::responder, aegis::security_level::nist_level_3);

        alice.initialize_identity();
        bob.initialize_identity();

        std::cout << "[1] identities initialized, suite " << alice.suite().name << "\n";
        std::cout << "    post-quantum backend: " << aegis::backend_name() << "\n";
        if (aegis::fips_build()) std::cout << "    " << aegis::fips::status() << "\n";
        std::cout << "    alice fingerprint: " << alice.identity_fingerprint() << "\n";
        std::cout << "    bob fingerprint  : " << bob.identity_fingerprint() << "\n\n";

        // 2. pin each other's identity keys (out of band: config file, qr code, provisioning)
        alice.trust_peer_identity(bob.export_identity_public_key());
        bob.trust_peer_identity(alice.export_identity_public_key());
        std::cout << "[2] peer identities pinned on both sides\n";

        // 3. alice -> bob : client_hello
        auto client_hello = alice.create_client_hello();
        print_hex("[3] client_hello frame", client_hello);

        // 4. bob verifies alice is pinned, encapsulates, signs transcript -> server_hello
        auto server_hello = bob.process_client_hello(client_hello);
        print_hex("[4] server_hello frame", server_hello);

        // 5. alice verifies bob's signature + finished, decapsulates -> client_finished
        auto client_finished = alice.process_server_hello(server_hello);
        print_hex("[5] client_finished frame", client_finished);

        // 6. bob verifies alice's signature + finished
        bob.process_client_finished(client_finished);
        std::cout << "[6] mutual authentication + key confirmation done\n\n";

        // 7. both ends must agree on the transcript bound session id
        print_hex("[7] alice session id", alice.session_id());
        print_hex("    bob session id  ", bob.session_id());

        if (!std::ranges::equal(alice.session_id(), bob.session_id())) {
            std::cout << "\n[failure] session ids do not match!\n";
            return 1;
        }
        std::cout << "\n[success] hybrid handshake complete, transcripts match perfectly!\n\n";

        // 8. encrypted records in both directions (separate keys + sequence numbers)
        auto rec_ab = alice.encrypt_record(as_bytes("hello bob, this is quantum-safe"));
        auto pt_ab = bob.decrypt_record(rec_ab);
        std::cout << "[8] bob received  : " << std::string(pt_ab.begin(), pt_ab.end()) << "\n";

        auto rec_ba = bob.encrypt_record(as_bytes("hi alice, loud and clear"));
        auto pt_ba = alice.decrypt_record(rec_ba);
        std::cout << "    alice received: " << std::string(pt_ba.begin(), pt_ba.end()) << "\n\n";

        // 9. replaying a record is detected and kills the session (fail closed)
        try {
            (void)bob.decrypt_record(rec_ab);
            std::cout << "[9] replay accepted?! this should never print\n";
            return 1;
        } catch (const aegis::security_error& e) {
            std::cout << "[9] replay rejected: " << e.what() << "\n";
        }

        // 10. a man-in-the-middle with his own (unpinned) identity is rejected
        aegis_session mallory(role::initiator, aegis::security_level::nist_level_3);
        aegis_session carol(role::responder, aegis::security_level::nist_level_3);
        mallory.initialize_identity();
        carol.initialize_identity();
        mallory.trust_peer_identity(carol.export_identity_public_key());
        carol.trust_peer_identity(alice.export_identity_public_key()); // carol only trusts alice

        try {
            (void)carol.process_client_hello(mallory.create_client_hello());
            std::cout << "[10] mitm accepted?! this should never print\n";
            return 1;
        } catch (const aegis::security_error& e) {
            std::cout << "[10] mitm rejected: " << e.what() << "\n";
        }

    } catch (const std::exception& e) {
        std::cerr << "fatal error: " << e.what() << '\n';
        return 1;
    }

    return 0;
}
