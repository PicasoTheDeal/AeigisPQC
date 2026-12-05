#pragma once
#include "common.hpp"
#include "crypto_interface.hpp"
#include "policy_manager.hpp"
#include "trust_store.hpp"
#include "frame.hpp"
#include "aead.hpp"
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace aegis::session {

constexpr uint8_t protocol_version = 0x01;
constexpr size_t handshake_random_len = 32;
constexpr size_t record_seq_len = 8;
constexpr uint64_t max_records_per_key = 1ull << 24; // aes-gcm usage limit, rekey before this
constexpr size_t record_overhead = net::frame_header_size + record_seq_len + crypto::aes_gcm_tag_len;

enum class role {
    initiator, // sends client_hello, the "client"
    responder  // answers with server_hello, the "server"
};

enum class session_state {
    uninitialized,
    key_generated,            // long-term identity loaded, ready to handshake
    client_hello_sent,        // initiator waiting for server_hello
    awaiting_client_finished, // responder waiting for client_finished
    handshake_complete,
    failed                    // terminal: any error poisons the session (fail closed)
};

// one session object = one handshake + one record stream
class aegis_session {
private:
    struct traffic_keys {
        secure_vector key;
        secure_vector iv;
        uint64_t seq = 0;
    };

    struct key_schedule {
        traffic_keys c2s;               // initiator -> responder
        traffic_keys s2c;               // responder -> initiator
        secure_vector client_finished_key;
        secure_vector server_finished_key;
        secure_vector exporter_secret;
    };

    role role_;
    session_state state_{session_state::uninitialized};
    policy::crypto_agility_engine agility_engine_;
    const suite_params* suite_;
    std::unique_ptr<crypto::ikem_engine> kem_engine_;
    std::unique_ptr<crypto::isignature_engine> sig_engine_;

    key_pair identity_keys_;       // long-term ml-dsa identity
    key_pair ephemeral_kem_keys_;  // fresh hybrid kem keypair per handshake (initiator)
    trust_store trusted_peers_;
    std::vector<uint8_t> peer_identity_;

    // handshake transcript
    std::vector<uint8_t> client_hello_frame_;
    std::vector<uint8_t> server_hello_frame_;
    std::vector<uint8_t> session_id_;

    key_schedule pending_;         // derived keys, installed only after key confirmation
    traffic_keys send_;
    traffic_keys recv_;
    secure_vector exporter_secret_;

    void require_state(session_state expected, const char* operation) const;
    void require_role(role expected, const char* operation) const;
    void require_trust_anchor() const;
    void wipe_secrets() noexcept;
    void install_traffic_keys();

    template <typename Fn>
    auto fail_closed(Fn&& fn) -> decltype(fn());

    [[nodiscard]] std::vector<uint8_t> transcript_hash(std::initializer_list<std::span<const uint8_t>> parts) const;
    [[nodiscard]] key_schedule derive_key_schedule(std::span<const uint8_t> shared_secret, std::span<const uint8_t> salt) const;
    [[nodiscard]] std::vector<uint8_t> nonce_for(const traffic_keys& keys, uint64_t seq) const;

public:
    explicit aegis_session(role r = role::initiator,
                           security_level level = security_level::nist_level_3,
                           suite_family family = default_suite_family());

    // --- identity & trust ---
    void initialize_identity();                       // fresh ml-dsa identity keypair
    void load_identity(key_pair identity);            // long-term identity from your own storage
    void trust_peer_identity(std::span<const uint8_t> peer_identity_pubkey);

    [[nodiscard]] std::vector<uint8_t> export_identity_public_key() const;
    [[nodiscard]] key_pair export_identity_keypair() const; // contains the secret key, store it safely
    [[nodiscard]] std::string identity_fingerprint() const;

    // --- handshake (each call takes and returns complete wire frames) ---
    [[nodiscard]] std::vector<uint8_t> create_client_hello();                                   // initiator
    [[nodiscard]] std::vector<uint8_t> process_client_hello(std::span<const uint8_t> frame);    // responder -> server_hello
    [[nodiscard]] std::vector<uint8_t> process_server_hello(std::span<const uint8_t> frame);    // initiator -> client_finished
    void process_client_finished(std::span<const uint8_t> frame);                               // responder

    // --- application signatures (domain separated from handshake signatures) ---
    [[nodiscard]] std::vector<uint8_t> sign_payload(std::span<const uint8_t> payload) const;
    [[nodiscard]] bool verify_payload(
        std::span<const uint8_t> payload,
        std::span<const uint8_t> sig,
        std::span<const uint8_t> pubkey
    ) const;

    // --- record layer ---
    [[nodiscard]] std::vector<uint8_t> encrypt_record(
        std::span<const uint8_t> plaintext,
        std::span<const uint8_t> aad = {}
    );

    [[nodiscard]] secure_vector decrypt_record(
        std::span<const uint8_t> record_frame,
        std::span<const uint8_t> aad = {}
    );

    // rfc 5705 style exporter: derive keys for other protocols from this session
    [[nodiscard]] secure_vector export_keying_material(std::string_view label, size_t length) const;

    [[nodiscard]] session_state get_state() const noexcept { return state_; }
    [[nodiscard]] role get_role() const noexcept { return role_; }
    [[nodiscard]] const suite_params& suite() const noexcept { return *suite_; }
    [[nodiscard]] std::span<const uint8_t> session_id() const noexcept { return session_id_; }
    [[nodiscard]] std::span<const uint8_t> peer_identity() const noexcept { return peer_identity_; }
};

} // namespace aegis::session
