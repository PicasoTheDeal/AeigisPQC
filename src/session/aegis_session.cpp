#include "aegis/aegis_session.hpp"
#include "aegis/kdf.hpp"
#include "aegis/wire.hpp"
#include <openssl/rand.h>
#include <stdexcept>
#include <string>

namespace aegis::session {

namespace {

// protocol labels: every signature and every derived key is bound to its purpose
constexpr std::string_view label_server_sig = "aegispqc/v1 server signature";
constexpr std::string_view label_client_sig = "aegispqc/v1 client signature";
constexpr std::string_view label_app_sig = "aegispqc/v1 application signature";
constexpr std::string_view label_c2s_key = "aegispqc/v1 c2s key";
constexpr std::string_view label_c2s_iv = "aegispqc/v1 c2s iv";
constexpr std::string_view label_s2c_key = "aegispqc/v1 s2c key";
constexpr std::string_view label_s2c_iv = "aegispqc/v1 s2c iv";
constexpr std::string_view label_client_finished = "aegispqc/v1 client finished";
constexpr std::string_view label_server_finished = "aegispqc/v1 server finished";
constexpr std::string_view label_exporter = "aegispqc/v1 exporter";

// label || 0x00 || data
std::vector<uint8_t> signing_input(std::string_view label, std::span<const uint8_t> data) {
    std::vector<uint8_t> out;
    out.reserve(label.size() + 1 + data.size());
    out.insert(out.end(), label.begin(), label.end());
    out.push_back(0x00);
    out.insert(out.end(), data.begin(), data.end());
    return out;
}

std::vector<uint8_t> random_bytes(size_t n) {
    std::vector<uint8_t> out(n);
    if (RAND_bytes(out.data(), static_cast<int>(n)) != 1) throw std::runtime_error("rng failure");
    return out;
}

const char* state_name(session_state s) noexcept {
    switch (s) {
        case session_state::uninitialized: return "uninitialized";
        case session_state::key_generated: return "key_generated";
        case session_state::client_hello_sent: return "client_hello_sent";
        case session_state::awaiting_client_finished: return "awaiting_client_finished";
        case session_state::handshake_complete: return "handshake_complete";
        case session_state::failed: return "failed";
    }
    return "unknown";
}

} // namespace

aegis_session::aegis_session(role r, security_level level, suite_family family)
    : role_(r),
      agility_engine_(level, family),
      suite_(&agility_engine_.suite()),
      kem_engine_(agility_engine_.create_kem_engine()),
      sig_engine_(agility_engine_.create_signature_engine()) {}

// ---------------------------------------------------------------------------
// guards
// ---------------------------------------------------------------------------

void aegis_session::require_state(session_state expected, const char* operation) const {
    if (state_ != expected) {
        throw std::logic_error(std::string("invalid session state for ") + operation +
                               " (state: " + state_name(state_) + ")");
    }
}

void aegis_session::require_role(role expected, const char* operation) const {
    if (role_ != expected) {
        throw std::logic_error(std::string(operation) + " is not valid for this session role");
    }
}

void aegis_session::require_trust_anchor() const {
    if (trusted_peers_.empty()) {
        throw std::logic_error("no pinned peer identity: refusing an unauthenticated handshake");
    }
}

void aegis_session::wipe_secrets() noexcept {
    wipe(ephemeral_kem_keys_.secret_key);
    wipe(pending_.c2s.key);
    wipe(pending_.c2s.iv);
    wipe(pending_.s2c.key);
    wipe(pending_.s2c.iv);
    wipe(pending_.client_finished_key);
    wipe(pending_.server_finished_key);
    wipe(pending_.exporter_secret);
    wipe(send_.key);
    wipe(send_.iv);
    wipe(recv_.key);
    wipe(recv_.iv);
    wipe(exporter_secret_);
}

// run a protocol step, any exception moves the session to failed and wipes key material
template <typename Fn>
auto aegis_session::fail_closed(Fn&& fn) -> decltype(fn()) {
    try {
        return fn();
    } catch (...) {
        state_ = session_state::failed;
        wipe_secrets();
        throw;
    }
}

std::vector<uint8_t> aegis_session::transcript_hash(std::initializer_list<std::span<const uint8_t>> parts) const {
    evp_md_ctx_ptr ctx(EVP_MD_CTX_new());
    if (!ctx || EVP_DigestInit_ex(ctx.get(), suite_->md(), nullptr) != 1) {
        throw std::runtime_error("transcript hash init failed");
    }
    for (auto part : parts) {
        if (!part.empty() && EVP_DigestUpdate(ctx.get(), part.data(), part.size()) != 1) {
            throw std::runtime_error("transcript hash update failed");
        }
    }
    std::vector<uint8_t> out(static_cast<size_t>(EVP_MD_get_size(suite_->md())));
    unsigned int len = 0;
    if (EVP_DigestFinal_ex(ctx.get(), out.data(), &len) != 1 || len != out.size()) {
        throw std::runtime_error("transcript hash final failed");
    }
    return out;
}

// prk = hkdf-extract(salt = transcript hash, ikm = hybrid shared secret)
// every key below is an hkdf-expand of prk with its own label
aegis_session::key_schedule aegis_session::derive_key_schedule(std::span<const uint8_t> shared_secret,
                                                               std::span<const uint8_t> salt) const {
    const EVP_MD* md = suite_->md();
    const size_t hash_len = static_cast<size_t>(EVP_MD_get_size(md));
    auto prk = crypto::hkdf_extract(md, salt, shared_secret);

    key_schedule ks;
    ks.c2s.key = crypto::hkdf_expand(md, prk, crypto::label_bytes(label_c2s_key), crypto::aes_gcm_key_len);
    ks.c2s.iv = crypto::hkdf_expand(md, prk, crypto::label_bytes(label_c2s_iv), crypto::aes_gcm_iv_len);
    ks.s2c.key = crypto::hkdf_expand(md, prk, crypto::label_bytes(label_s2c_key), crypto::aes_gcm_key_len);
    ks.s2c.iv = crypto::hkdf_expand(md, prk, crypto::label_bytes(label_s2c_iv), crypto::aes_gcm_iv_len);
    ks.client_finished_key = crypto::hkdf_expand(md, prk, crypto::label_bytes(label_client_finished), hash_len);
    ks.server_finished_key = crypto::hkdf_expand(md, prk, crypto::label_bytes(label_server_finished), hash_len);
    ks.exporter_secret = crypto::hkdf_expand(md, prk, crypto::label_bytes(label_exporter), hash_len);
    return ks;
}

// separate keys per direction: a record can never be reflected back to its sender
void aegis_session::install_traffic_keys() {
    if (role_ == role::initiator) {
        send_ = std::move(pending_.c2s);
        recv_ = std::move(pending_.s2c);
    } else {
        send_ = std::move(pending_.s2c);
        recv_ = std::move(pending_.c2s);
    }
    send_.seq = 0;
    recv_.seq = 0;
    exporter_secret_ = std::move(pending_.exporter_secret);
    wipe(pending_.client_finished_key);
    wipe(pending_.server_finished_key);
}

// nonce = static iv XOR 64-bit sequence number (tls 1.3 style), unique per record
std::vector<uint8_t> aegis_session::nonce_for(const traffic_keys& keys, uint64_t seq) const {
    std::vector<uint8_t> nonce(keys.iv.begin(), keys.iv.end());
    for (size_t i = 0; i < 8; ++i) {
        nonce[crypto::aes_gcm_iv_len - 1 - i] ^= static_cast<uint8_t>((seq >> (8 * i)) & 0xFF);
    }
    return nonce;
}

// ---------------------------------------------------------------------------
// identity & trust
// ---------------------------------------------------------------------------

void aegis_session::initialize_identity() {
    require_state(session_state::uninitialized, "initialize_identity");
    identity_keys_ = sig_engine_->generate_keypair();
    state_ = session_state::key_generated;
}

void aegis_session::load_identity(key_pair identity) {
    require_state(session_state::uninitialized, "load_identity");
    if (identity.public_key.size() != sig_engine_->public_key_size() ||
        identity.secret_key.size() != sig_engine_->secret_key_size()) {
        throw std::invalid_argument("identity key sizes do not match the session suite");
    }

    // make sure the two halves actually belong together
    static constexpr uint8_t probe[] = {'a', 'e', 'g', 'i', 's', ' ', 'k', 'e', 'y', ' ', 'c', 'h', 'e', 'c', 'k'};
    auto probe_sig = sig_engine_->sign(probe, identity.secret_key);
    if (!sig_engine_->verify(probe, probe_sig, identity.public_key)) {
        throw std::invalid_argument("identity public key does not match secret key");
    }

    identity_keys_ = std::move(identity);
    state_ = session_state::key_generated;
}

void aegis_session::trust_peer_identity(std::span<const uint8_t> peer_identity_pubkey) {
    if (state_ != session_state::uninitialized && state_ != session_state::key_generated) {
        throw std::logic_error("peer identities must be pinned before the handshake starts");
    }
    if (peer_identity_pubkey.size() != sig_engine_->public_key_size()) {
        throw std::invalid_argument("peer identity key size does not match the session suite");
    }
    trusted_peers_.pin(peer_identity_pubkey);
}

std::vector<uint8_t> aegis_session::export_identity_public_key() const {
    if (identity_keys_.public_key.empty()) {
        throw std::logic_error("session identity uninitialized");
    }
    return identity_keys_.public_key;
}

key_pair aegis_session::export_identity_keypair() const {
    if (identity_keys_.public_key.empty()) {
        throw std::logic_error("session identity uninitialized");
    }
    return identity_keys_;
}

std::string aegis_session::identity_fingerprint() const {
    return fingerprint(export_identity_public_key());
}

// ---------------------------------------------------------------------------
// handshake
//
//   client_hello    : ver | suite | client_random | kem_pk | client_identity
//   server_hello    : ver | suite | server_random | kem_ct | server_identity
//                     | sig_s(H(ch || sh..)) | hmac(server_finished_key, H(ch || sh..sig))
//   client_finished : sig_c(H(ch || sh)) | hmac(client_finished_key, H(ch || sh || cf..sig))
// ---------------------------------------------------------------------------

std::vector<uint8_t> aegis_session::create_client_hello() {
    require_role(role::initiator, "create_client_hello");
    require_state(session_state::key_generated, "create_client_hello");
    require_trust_anchor();

    return fail_closed([&] {
        // fresh hybrid kem keypair for this handshake only (forward secrecy)
        ephemeral_kem_keys_ = kem_engine_->generate_keypair();

        net::wire_writer w;
        w.u8(protocol_version);
        w.u8(suite_->id);
        w.raw(random_bytes(handshake_random_len));
        w.var_bytes(ephemeral_kem_keys_.public_key);
        w.var_bytes(identity_keys_.public_key);

        client_hello_frame_ = net::pack_frame(net::frame_type::client_hello, w.bytes());
        state_ = session_state::client_hello_sent;
        return client_hello_frame_;
    });
}

std::vector<uint8_t> aegis_session::process_client_hello(std::span<const uint8_t> frame) {
    require_role(role::responder, "process_client_hello");
    require_state(session_state::key_generated, "process_client_hello");
    require_trust_anchor();

    return fail_closed([&] {
        auto view = net::expect_frame(frame, net::frame_type::client_hello);
        net::wire_reader r(view.payload);

        // version and suite are fixed by local policy, no negotiation means no downgrade
        if (r.u8() != protocol_version) throw std::invalid_argument("unsupported protocol version");
        if (r.u8() != suite_->id) throw security_error("cipher suite mismatch with local policy");
        (void)r.raw(handshake_random_len);
        auto peer_kem_pk = r.var_bytes(kem_engine_->public_key_size());
        auto peer_identity = r.var_bytes(sig_engine_->public_key_size());
        r.expect_end();

        if (peer_kem_pk.size() != kem_engine_->public_key_size()) throw std::invalid_argument("invalid kem public key size");
        if (peer_identity.size() != sig_engine_->public_key_size()) throw std::invalid_argument("invalid identity key size");

        // identity check happens before any expensive work
        if (!trusted_peers_.is_trusted(peer_identity)) {
            throw security_error("peer identity is not pinned: possible man-in-the-middle");
        }

        client_hello_frame_.assign(frame.begin(), frame.end());
        peer_identity_.assign(peer_identity.begin(), peer_identity.end());

        // encapsulate shared secret against the peer's hybrid kem public key
        auto enc = kem_engine_->encapsulate(peer_kem_pk);

        net::wire_writer w;
        w.u8(protocol_version);
        w.u8(suite_->id);
        w.raw(random_bytes(handshake_random_len));
        w.var_bytes(enc.ciphertext);
        w.var_bytes(identity_keys_.public_key);

        // sign the transcript so far: binds both identities, both randoms, pk and ct
        auto th_sig = transcript_hash({client_hello_frame_, w.bytes()});
        w.var_bytes(sig_engine_->sign(signing_input(label_server_sig, th_sig), identity_keys_.secret_key));

        // key schedule salted with the signed transcript
        auto th_keys = transcript_hash({client_hello_frame_, w.bytes()});
        pending_ = derive_key_schedule(enc.shared_secret, th_keys);

        // server finished: proves we derived the same keys (key confirmation)
        w.var_bytes(crypto::hmac(suite_->md(), pending_.server_finished_key, th_keys));

        server_hello_frame_ = net::pack_frame(net::frame_type::server_hello, w.bytes());
        state_ = session_state::awaiting_client_finished;
        return server_hello_frame_;
    });
}

std::vector<uint8_t> aegis_session::process_server_hello(std::span<const uint8_t> frame) {
    require_role(role::initiator, "process_server_hello");
    require_state(session_state::client_hello_sent, "process_server_hello");

    return fail_closed([&] {
        auto view = net::expect_frame(frame, net::frame_type::server_hello);
        const auto body = view.payload;
        net::wire_reader r(body);
        const size_t hash_len = static_cast<size_t>(EVP_MD_get_size(suite_->md()));

        if (r.u8() != protocol_version) throw std::invalid_argument("unsupported protocol version");
        if (r.u8() != suite_->id) throw security_error("cipher suite mismatch with local policy");
        (void)r.raw(handshake_random_len);
        auto kem_ct = r.var_bytes(kem_engine_->ciphertext_size());
        auto peer_identity = r.var_bytes(sig_engine_->public_key_size());
        const size_t signed_len = r.offset();
        auto peer_sig = r.var_bytes(sig_engine_->max_signature_size());
        const size_t finished_offset = r.offset();
        auto server_finished = r.var_bytes(hash_len);
        r.expect_end();

        if (kem_ct.size() != kem_engine_->ciphertext_size()) throw std::invalid_argument("invalid kem ciphertext size");
        if (peer_identity.size() != sig_engine_->public_key_size()) throw std::invalid_argument("invalid identity key size");

        // server must be a pinned identity
        if (!trusted_peers_.is_trusted(peer_identity)) {
            throw security_error("peer identity is not pinned: possible man-in-the-middle");
        }

        // verify server signature over the transcript (fail-safe check)
        auto th_sig = transcript_hash({client_hello_frame_, body.first(signed_len)});
        if (!sig_engine_->verify(signing_input(label_server_sig, th_sig), peer_sig, peer_identity)) {
            throw security_error("peer verification fail-safe: invalid server signature on transcript");
        }
        peer_identity_.assign(peer_identity.begin(), peer_identity.end());

        // decapsulate session secret using local ephemeral kem private key, then drop it
        auto shared = kem_engine_->decapsulate(kem_ct, ephemeral_kem_keys_.secret_key);
        wipe(ephemeral_kem_keys_.secret_key);

        auto th_keys = transcript_hash({client_hello_frame_, body.first(finished_offset)});
        pending_ = derive_key_schedule(shared, th_keys);

        auto expected_finished = crypto::hmac(suite_->md(), pending_.server_finished_key, th_keys);
        if (!crypto::constant_time_equal(expected_finished, server_finished)) {
            throw security_error("server finished mismatch: key confirmation failed");
        }

        server_hello_frame_.assign(frame.begin(), frame.end());

        // client finished: our signature over the full transcript + our key confirmation
        auto th_full = transcript_hash({client_hello_frame_, server_hello_frame_});
        net::wire_writer w;
        w.var_bytes(sig_engine_->sign(signing_input(label_client_sig, th_full), identity_keys_.secret_key));

        auto th_cf = transcript_hash({client_hello_frame_, server_hello_frame_, w.bytes()});
        w.var_bytes(crypto::hmac(suite_->md(), pending_.client_finished_key, th_cf));

        auto client_finished_frame = net::pack_frame(net::frame_type::client_finished, w.bytes());

        session_id_ = transcript_hash({client_hello_frame_, server_hello_frame_, client_finished_frame});
        install_traffic_keys();
        state_ = session_state::handshake_complete;
        return client_finished_frame;
    });
}

void aegis_session::process_client_finished(std::span<const uint8_t> frame) {
    require_role(role::responder, "process_client_finished");
    require_state(session_state::awaiting_client_finished, "process_client_finished");

    fail_closed([&] {
        auto view = net::expect_frame(frame, net::frame_type::client_finished);
        const auto body = view.payload;
        net::wire_reader r(body);
        const size_t hash_len = static_cast<size_t>(EVP_MD_get_size(suite_->md()));

        auto peer_sig = r.var_bytes(sig_engine_->max_signature_size());
        const size_t finished_offset = r.offset();
        auto client_finished = r.var_bytes(hash_len);
        r.expect_end();

        // client proves it owns the pinned identity it announced in client_hello
        auto th_full = transcript_hash({client_hello_frame_, server_hello_frame_});
        if (!sig_engine_->verify(signing_input(label_client_sig, th_full), peer_sig, peer_identity_)) {
            throw security_error("peer verification fail-safe: invalid client signature on transcript");
        }

        // and that it derived the same keys
        auto th_cf = transcript_hash({client_hello_frame_, server_hello_frame_, body.first(finished_offset)});
        auto expected_finished = crypto::hmac(suite_->md(), pending_.client_finished_key, th_cf);
        if (!crypto::constant_time_equal(expected_finished, client_finished)) {
            throw security_error("client finished mismatch: key confirmation failed");
        }

        session_id_ = transcript_hash({client_hello_frame_, server_hello_frame_, frame});
        install_traffic_keys();
        state_ = session_state::handshake_complete;
    });
}

// ---------------------------------------------------------------------------
// application signatures
// ---------------------------------------------------------------------------

std::vector<uint8_t> aegis_session::sign_payload(std::span<const uint8_t> payload) const {
    if (state_ == session_state::uninitialized || state_ == session_state::failed) {
        throw std::logic_error("cannot sign with invalid session state");
    }
    // domain separated, an application signature can never pass as a handshake signature
    return sig_engine_->sign(signing_input(label_app_sig, payload), identity_keys_.secret_key);
}

bool aegis_session::verify_payload(
    std::span<const uint8_t> payload,
    std::span<const uint8_t> sig,
    std::span<const uint8_t> pubkey
) const {
    return sig_engine_->verify(signing_input(label_app_sig, payload), sig, pubkey);
}

// ---------------------------------------------------------------------------
// record layer
//
//   encrypted_record : seq(8) | aes-256-gcm ciphertext | tag(16)
//   aad              : seq(8) | caller aad
// ---------------------------------------------------------------------------

std::vector<uint8_t> aegis_session::encrypt_record(
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> aad
) {
    require_state(session_state::handshake_complete, "encrypt_record");
    if (send_.seq >= max_records_per_key) {
        throw std::logic_error("record limit reached for this key: start a new session (rekey)");
    }
    if (plaintext.size() > net::max_frame_payload - record_seq_len - crypto::aes_gcm_tag_len) {
        throw std::invalid_argument("record plaintext too large");
    }

    return fail_closed([&] {
        const uint64_t seq = send_.seq;

        net::wire_writer header;
        header.u64(seq);

        std::vector<uint8_t> record_aad(header.bytes());
        record_aad.insert(record_aad.end(), aad.begin(), aad.end());

        auto res = crypto::aead_encrypt_with_iv(send_.key, nonce_for(send_, seq), plaintext, record_aad);

        net::wire_writer payload;
        payload.raw(header.bytes());
        payload.raw(res.ciphertext);
        payload.raw(res.tag);

        ++send_.seq;
        return net::pack_frame(net::frame_type::encrypted_record, payload.bytes());
    });
}

secure_vector aegis_session::decrypt_record(
    std::span<const uint8_t> record_frame,
    std::span<const uint8_t> aad
) {
    require_state(session_state::handshake_complete, "decrypt_record");

    return fail_closed([&] {
        auto view = net::expect_frame(record_frame, net::frame_type::encrypted_record);
        if (view.payload.size() < record_seq_len + crypto::aes_gcm_tag_len) {
            throw std::invalid_argument("record too short");
        }

        net::wire_reader r(view.payload);
        const uint64_t seq = r.u64();

        // strict ordering: replayed, reordered or dropped records kill the session
        if (seq != recv_.seq) {
            throw security_error("record sequence mismatch: replayed, reordered or dropped record");
        }

        auto ciphertext = r.raw(r.remaining() - crypto::aes_gcm_tag_len);
        auto tag = r.raw(crypto::aes_gcm_tag_len);

        std::vector<uint8_t> record_aad(view.payload.begin(), view.payload.begin() + record_seq_len);
        record_aad.insert(record_aad.end(), aad.begin(), aad.end());

        auto plaintext = crypto::aead_decrypt(recv_.key, nonce_for(recv_, seq), ciphertext, tag, record_aad);
        ++recv_.seq;
        return plaintext;
    });
}

secure_vector aegis_session::export_keying_material(std::string_view label, size_t length) const {
    require_state(session_state::handshake_complete, "export_keying_material");
    std::string info = std::string(label_exporter) + " " + std::string(label);
    return crypto::hkdf_expand(suite_->md(), exporter_secret_, crypto::label_bytes(info), length);
}

} // namespace aegis::session
