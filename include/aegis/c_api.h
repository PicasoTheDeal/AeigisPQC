#ifndef AEGIS_C_API_H
#define AEGIS_C_API_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    AEGIS_SUCCESS = 0,
    AEGIS_ERROR_NULL_POINTER = -1,
    AEGIS_ERROR_INVALID_ARGUMENT = -2,
    AEGIS_ERROR_LOGIC = -3,
    AEGIS_ERROR_RUNTIME = -4,
    AEGIS_ERROR_BUFFER_TOO_SMALL = -5,
    AEGIS_ERROR_SECURITY = -6,     /* authentication failed: session is now dead */
    AEGIS_ERROR_NO_DATA = -7,      /* no pending outbound handshake message */
    AEGIS_ERROR_UNKNOWN = -99
} aegis_status_t;

typedef enum {
    AEGIS_SEC_LEVEL_NIST_1 = 1,
    AEGIS_SEC_LEVEL_NIST_3 = 3,
    AEGIS_SEC_LEVEL_NIST_5 = 5
} aegis_c_security_level_t;

typedef enum {
    AEGIS_ROLE_INITIATOR = 0,
    AEGIS_ROLE_RESPONDER = 1
} aegis_c_role_t;

typedef enum {
    AEGIS_SUITE_DEFAULT = 0,   /* fips in a fips build, standard otherwise */
    AEGIS_SUITE_STANDARD = 1,  /* X25519 / X448 + ML-KEM */
    AEGIS_SUITE_FIPS = 2       /* P-256 / P-384 + ML-KEM, FIPS 140-3 approved primitives only */
} aegis_c_suite_family_t;

typedef struct aegis_session_handle aegis_session_handle_t;

/* buffer convention: pass out_buf = NULL to query the required length in *out_len.
   length queries never change session state. */

const char* aegis_status_string(aegis_status_t status);
size_t aegis_record_overhead(void);

/* build info: "openssl+mldsa-native", "openssl", "liboqs" ... and whether this is a fips build */
const char* aegis_backend_name(void);
bool aegis_fips_build(void);

aegis_status_t aegis_session_create(aegis_c_role_t role, aegis_c_security_level_t level, aegis_session_handle_t** out_handle);
aegis_status_t aegis_session_create_ex(
    aegis_c_role_t role,
    aegis_c_security_level_t level,
    aegis_c_suite_family_t family,
    aegis_session_handle_t** out_handle
);
void aegis_session_destroy(aegis_session_handle_t* handle);

/* --- identity & trust --- */
aegis_status_t aegis_session_initialize_identity(aegis_session_handle_t* handle);

aegis_status_t aegis_session_load_identity(
    aegis_session_handle_t* handle,
    const uint8_t* public_key, size_t public_key_len,
    const uint8_t* secret_key, size_t secret_key_len
);

aegis_status_t aegis_session_export_identity_public_key(
    const aegis_session_handle_t* handle,
    uint8_t* out_buf,
    size_t buf_cap,
    size_t* out_len
);

/* exports the long-term secret key so you can persist it. treat the output as secret. */
aegis_status_t aegis_session_export_identity_secret_key(
    const aegis_session_handle_t* handle,
    uint8_t* out_buf,
    size_t buf_cap,
    size_t* out_len
);

aegis_status_t aegis_session_trust_peer_identity(
    aegis_session_handle_t* handle,
    const uint8_t* peer_identity,
    size_t peer_identity_len
);

/* --- handshake ---
   each step stores its reply internally; fetch it with aegis_session_read_outbound. */
aegis_status_t aegis_session_create_client_hello(aegis_session_handle_t* handle);
aegis_status_t aegis_session_process_client_hello(aegis_session_handle_t* handle, const uint8_t* frame, size_t frame_len);
aegis_status_t aegis_session_process_server_hello(aegis_session_handle_t* handle, const uint8_t* frame, size_t frame_len);
aegis_status_t aegis_session_process_client_finished(aegis_session_handle_t* handle, const uint8_t* frame, size_t frame_len);

aegis_status_t aegis_session_read_outbound(
    aegis_session_handle_t* handle,
    uint8_t* out_buf,
    size_t buf_cap,
    size_t* out_len
);

bool aegis_session_is_established(const aegis_session_handle_t* handle);

aegis_status_t aegis_session_get_session_id(
    const aegis_session_handle_t* handle,
    uint8_t* out_buf,
    size_t buf_cap,
    size_t* out_len
);

/* --- record layer (whole frames in, whole frames out) --- */
aegis_status_t aegis_session_encrypt_record(
    aegis_session_handle_t* handle,
    const uint8_t* plaintext,
    size_t plaintext_len,
    const uint8_t* aad,
    size_t aad_len,
    uint8_t* out_record,
    size_t record_cap,
    size_t* out_record_len
);

aegis_status_t aegis_session_decrypt_record(
    aegis_session_handle_t* handle,
    const uint8_t* record,
    size_t record_len,
    const uint8_t* aad,
    size_t aad_len,
    uint8_t* out_plaintext,
    size_t plaintext_cap,
    size_t* out_plaintext_len
);

#ifdef __cplusplus
}
#endif

#endif // AEGIS_C_API_H
