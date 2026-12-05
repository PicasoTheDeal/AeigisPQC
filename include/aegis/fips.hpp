#pragma once
#include <string>

namespace aegis::fips {

// true when the openssl fips provider is loaded and "fips=yes" is the default property,
// i.e. every algorithm fetch (ml-kem, ml-dsa, ecdh, hkdf, hmac, aes-gcm, drbg) goes to it
[[nodiscard]] bool provider_active() noexcept;

// load the fips provider into the default library context and make it mandatory.
// idempotent and thread safe. throws std::runtime_error with setup help if it can't.
// a fips build (AEGIS_PROFILE=fips) calls this automatically before any crypto runs.
void enable();

// "fips provider <version>, <status>" for logs and the demo
[[nodiscard]] std::string status();

} // namespace aegis::fips
