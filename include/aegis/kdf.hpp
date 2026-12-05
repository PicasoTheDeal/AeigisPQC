#pragma once
#include "common.hpp"
#include <span>
#include <string_view>
#include <vector>

namespace aegis::crypto {

// view a protocol label as bytes
[[nodiscard]] inline std::span<const uint8_t> label_bytes(std::string_view label) noexcept {
    return {reinterpret_cast<const uint8_t*>(label.data()), label.size()};
}

// hkdf (rfc 5869) on top of openssl EVP_PKEY_HKDF
[[nodiscard]] secure_vector hkdf_extract(const EVP_MD* md, std::span<const uint8_t> salt, std::span<const uint8_t> ikm);
[[nodiscard]] secure_vector hkdf_expand(const EVP_MD* md, std::span<const uint8_t> prk, std::span<const uint8_t> info, size_t out_len);
[[nodiscard]] secure_vector hkdf(const EVP_MD* md, std::span<const uint8_t> salt, std::span<const uint8_t> ikm,
                                 std::span<const uint8_t> info, size_t out_len);

// one-shot digest and hmac
[[nodiscard]] std::vector<uint8_t> digest(const EVP_MD* md, std::span<const uint8_t> data);
[[nodiscard]] std::vector<uint8_t> hmac(const EVP_MD* md, std::span<const uint8_t> key, std::span<const uint8_t> data);

// constant time comparison, false on length mismatch
[[nodiscard]] bool constant_time_equal(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept;

} // namespace aegis::crypto
