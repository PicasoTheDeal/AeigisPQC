#include "aegis/c_api.h"
#include "aegis/aegis_session.hpp"
#include <exception>
#include <new>
#include <cstring>
#include <algorithm>
#include <optional>

struct aegis_session_handle {
    aegis::session::aegis_session impl;
    std::vector<uint8_t> outbound; // pending handshake frame for the caller to send
    aegis_session_handle(aegis::session::role r, aegis::security_level level, aegis::suite_family family)
        : impl(r, level, family) {}
};

#define C_ABI_BEGIN try {
#define C_ABI_END \
    return AEGIS_SUCCESS; \
    } catch (const aegis::security_error&) { \
        return AEGIS_ERROR_SECURITY; \
    } catch (const std::invalid_argument&) { \
        return AEGIS_ERROR_INVALID_ARGUMENT; \
    } catch (const std::logic_error&) { \
        return AEGIS_ERROR_LOGIC; \
    } catch (const std::runtime_error&) { \
        return AEGIS_ERROR_RUNTIME; \
    } catch (const std::bad_alloc&) { \
        return AEGIS_ERROR_RUNTIME; \
    } catch (...) { \
        return AEGIS_ERROR_UNKNOWN; \
    }

namespace {

std::optional<aegis::security_level> to_level(aegis_c_security_level_t level) noexcept {
    switch (level) {
        case AEGIS_SEC_LEVEL_NIST_1: return aegis::security_level::nist_level_1;
        case AEGIS_SEC_LEVEL_NIST_3: return aegis::security_level::nist_level_3;
        case AEGIS_SEC_LEVEL_NIST_5: return aegis::security_level::nist_level_5;
    }
    return std::nullopt;
}

// copy out with the length query convention
template <typename Container>
aegis_status_t copy_out(const Container& src, uint8_t* out_buf, size_t buf_cap, size_t* out_len) {
    *out_len = src.size();
    if (!out_buf) return AEGIS_SUCCESS; // length query
    if (buf_cap < src.size()) return AEGIS_ERROR_BUFFER_TOO_SMALL;
    if (!src.empty()) std::memcpy(out_buf, src.data(), src.size());
    return AEGIS_SUCCESS;
}

} // namespace

extern "C" {

const char* aegis_status_string(aegis_status_t status) {
    switch (status) {
        case AEGIS_SUCCESS: return "success";
        case AEGIS_ERROR_NULL_POINTER: return "null pointer";
        case AEGIS_ERROR_INVALID_ARGUMENT: return "invalid argument";
        case AEGIS_ERROR_LOGIC: return "invalid call for current session state";
        case AEGIS_ERROR_RUNTIME: return "runtime failure";
        case AEGIS_ERROR_BUFFER_TOO_SMALL: return "buffer too small";
        case AEGIS_ERROR_SECURITY: return "authentication failure (session terminated)";
        case AEGIS_ERROR_NO_DATA: return "no pending outbound message";
        case AEGIS_ERROR_UNKNOWN: return "unknown error";
    }
    return "unrecognized status";
}

size_t aegis_record_overhead(void) {
    return aegis::session::record_overhead;
}

const char* aegis_backend_name(void) {
    return aegis::backend_name().data(); // backed by a static std::string, null terminated
}

bool aegis_fips_build(void) {
    return aegis::fips_build();
}

aegis_status_t aegis_session_create(aegis_c_role_t role, aegis_c_security_level_t level, aegis_session_handle_t** out_handle) {
    return aegis_session_create_ex(role, level, AEGIS_SUITE_DEFAULT, out_handle);
}

aegis_status_t aegis_session_create_ex(
    aegis_c_role_t role,
    aegis_c_security_level_t level,
    aegis_c_suite_family_t family,
    aegis_session_handle_t** out_handle
) {
    if (!out_handle) return AEGIS_ERROR_NULL_POINTER;
    *out_handle = nullptr;
    auto sec_level = to_level(level);
    if (!sec_level) return AEGIS_ERROR_INVALID_ARGUMENT;
    if (role != AEGIS_ROLE_INITIATOR && role != AEGIS_ROLE_RESPONDER) return AEGIS_ERROR_INVALID_ARGUMENT;

    aegis::suite_family fam;
    switch (family) {
        case AEGIS_SUITE_DEFAULT: fam = aegis::default_suite_family(); break;
        case AEGIS_SUITE_STANDARD: fam = aegis::suite_family::standard; break;
        case AEGIS_SUITE_FIPS: fam = aegis::suite_family::fips; break;
        default: return AEGIS_ERROR_INVALID_ARGUMENT;
    }

    C_ABI_BEGIN
    auto r = (role == AEGIS_ROLE_INITIATOR) ? aegis::session::role::initiator : aegis::session::role::responder;
    *out_handle = new aegis_session_handle(r, *sec_level, fam);
    C_ABI_END
}

void aegis_session_destroy(aegis_session_handle_t* handle) {
    delete handle;
}

aegis_status_t aegis_session_initialize_identity(aegis_session_handle_t* handle) {
    if (!handle) return AEGIS_ERROR_NULL_POINTER;
    C_ABI_BEGIN
    handle->impl.initialize_identity();
    C_ABI_END
}

aegis_status_t aegis_session_load_identity(
    aegis_session_handle_t* handle,
    const uint8_t* public_key, size_t public_key_len,
    const uint8_t* secret_key, size_t secret_key_len
) {
    if (!handle || !public_key || !secret_key) return AEGIS_ERROR_NULL_POINTER;
    C_ABI_BEGIN
    aegis::key_pair identity;
    identity.public_key.assign(public_key, public_key + public_key_len);
    identity.secret_key.assign(secret_key, secret_key + secret_key_len);
    handle->impl.load_identity(std::move(identity));
    C_ABI_END
}

aegis_status_t aegis_session_export_identity_public_key(
    const aegis_session_handle_t* handle,
    uint8_t* out_buf,
    size_t buf_cap,
    size_t* out_len
) {
    if (!handle || !out_len) return AEGIS_ERROR_NULL_POINTER;
    C_ABI_BEGIN
    return copy_out(handle->impl.export_identity_public_key(), out_buf, buf_cap, out_len);
    C_ABI_END
}

aegis_status_t aegis_session_export_identity_secret_key(
    const aegis_session_handle_t* handle,
    uint8_t* out_buf,
    size_t buf_cap,
    size_t* out_len
) {
    if (!handle || !out_len) return AEGIS_ERROR_NULL_POINTER;
    C_ABI_BEGIN
    auto identity = handle->impl.export_identity_keypair();
    return copy_out(identity.secret_key, out_buf, buf_cap, out_len);
    C_ABI_END
}

aegis_status_t aegis_session_trust_peer_identity(
    aegis_session_handle_t* handle,
    const uint8_t* peer_identity,
    size_t peer_identity_len
) {
    if (!handle || !peer_identity) return AEGIS_ERROR_NULL_POINTER;
    C_ABI_BEGIN
    handle->impl.trust_peer_identity({peer_identity, peer_identity_len});
    C_ABI_END
}

aegis_status_t aegis_session_create_client_hello(aegis_session_handle_t* handle) {
    if (!handle) return AEGIS_ERROR_NULL_POINTER;
    C_ABI_BEGIN
    handle->outbound = handle->impl.create_client_hello();
    C_ABI_END
}

aegis_status_t aegis_session_process_client_hello(aegis_session_handle_t* handle, const uint8_t* frame, size_t frame_len) {
    if (!handle || !frame) return AEGIS_ERROR_NULL_POINTER;
    C_ABI_BEGIN
    handle->outbound = handle->impl.process_client_hello({frame, frame_len});
    C_ABI_END
}

aegis_status_t aegis_session_process_server_hello(aegis_session_handle_t* handle, const uint8_t* frame, size_t frame_len) {
    if (!handle || !frame) return AEGIS_ERROR_NULL_POINTER;
    C_ABI_BEGIN
    handle->outbound = handle->impl.process_server_hello({frame, frame_len});
    C_ABI_END
}

aegis_status_t aegis_session_process_client_finished(aegis_session_handle_t* handle, const uint8_t* frame, size_t frame_len) {
    if (!handle || !frame) return AEGIS_ERROR_NULL_POINTER;
    C_ABI_BEGIN
    handle->impl.process_client_finished({frame, frame_len});
    C_ABI_END
}

aegis_status_t aegis_session_read_outbound(
    aegis_session_handle_t* handle,
    uint8_t* out_buf,
    size_t buf_cap,
    size_t* out_len
) {
    if (!handle || !out_len) return AEGIS_ERROR_NULL_POINTER;
    if (handle->outbound.empty()) {
        *out_len = 0;
        return AEGIS_ERROR_NO_DATA;
    }
    auto status = copy_out(handle->outbound, out_buf, buf_cap, out_len);
    // consumed only after a successful copy (length queries keep it)
    if (status == AEGIS_SUCCESS && out_buf) handle->outbound.clear();
    return status;
}

bool aegis_session_is_established(const aegis_session_handle_t* handle) {
    return handle && handle->impl.get_state() == aegis::session::session_state::handshake_complete;
}

aegis_status_t aegis_session_get_session_id(
    const aegis_session_handle_t* handle,
    uint8_t* out_buf,
    size_t buf_cap,
    size_t* out_len
) {
    if (!handle || !out_len) return AEGIS_ERROR_NULL_POINTER;
    if (!aegis_session_is_established(handle)) return AEGIS_ERROR_LOGIC;
    C_ABI_BEGIN
    return copy_out(handle->impl.session_id(), out_buf, buf_cap, out_len);
    C_ABI_END
}

aegis_status_t aegis_session_encrypt_record(
    aegis_session_handle_t* handle,
    const uint8_t* plaintext,
    size_t plaintext_len,
    const uint8_t* aad,
    size_t aad_len,
    uint8_t* out_record,
    size_t record_cap,
    size_t* out_record_len
) {
    if (!handle || (!plaintext && plaintext_len > 0) || (!aad && aad_len > 0) || !out_record_len) {
        return AEGIS_ERROR_NULL_POINTER;
    }
    // size is deterministic, answer length queries without touching the sequence number
    const size_t needed = plaintext_len + aegis::session::record_overhead;
    *out_record_len = needed;
    if (!out_record) return AEGIS_SUCCESS;
    if (record_cap < needed) return AEGIS_ERROR_BUFFER_TOO_SMALL;
    C_ABI_BEGIN
    auto record = handle->impl.encrypt_record({plaintext, plaintext_len}, {aad, aad_len});
    std::memcpy(out_record, record.data(), record.size());
    *out_record_len = record.size();
    C_ABI_END
}

aegis_status_t aegis_session_decrypt_record(
    aegis_session_handle_t* handle,
    const uint8_t* record,
    size_t record_len,
    const uint8_t* aad,
    size_t aad_len,
    uint8_t* out_plaintext,
    size_t plaintext_cap,
    size_t* out_plaintext_len
) {
    if (!handle || !record || (!aad && aad_len > 0) || !out_plaintext_len) {
        return AEGIS_ERROR_NULL_POINTER;
    }
    if (record_len < aegis::session::record_overhead) return AEGIS_ERROR_INVALID_ARGUMENT;
    // check capacity before decrypting so a short buffer never burns a sequence number
    const size_t needed = record_len - aegis::session::record_overhead;
    *out_plaintext_len = needed;
    if (!out_plaintext) return AEGIS_SUCCESS;
    if (plaintext_cap < needed) return AEGIS_ERROR_BUFFER_TOO_SMALL;
    C_ABI_BEGIN
    auto pt = handle->impl.decrypt_record({record, record_len}, {aad, aad_len});
    if (!pt.empty()) std::memcpy(out_plaintext, pt.data(), pt.size());
    *out_plaintext_len = pt.size();
    C_ABI_END
}

} // extern "C"
