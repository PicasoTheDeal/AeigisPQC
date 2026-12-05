#pragma once
#include "common.hpp"
#include <span>
#include <vector>

namespace aegis::crypto {

class ikem_engine {
public:
    virtual ~ikem_engine() = default;
    [[nodiscard]] virtual key_pair generate_keypair() = 0;
    [[nodiscard]] virtual encapsulated_secret encapsulate(std::span<const uint8_t> peer_pubkey) = 0;
    [[nodiscard]] virtual secure_vector decapsulate(std::span<const uint8_t> ciphertext, std::span<const uint8_t> secret_key) = 0;

    // exact wire sizes, used to reject malformed input before it reaches the backend
    [[nodiscard]] virtual size_t public_key_size() const noexcept = 0;
    [[nodiscard]] virtual size_t secret_key_size() const noexcept = 0;
    [[nodiscard]] virtual size_t ciphertext_size() const noexcept = 0;
};

class isignature_engine {
public:
    virtual ~isignature_engine() = default;
    [[nodiscard]] virtual key_pair generate_keypair() = 0;
    [[nodiscard]] virtual std::vector<uint8_t> sign(std::span<const uint8_t> payload, std::span<const uint8_t> secret_key) = 0;
    [[nodiscard]] virtual bool verify(std::span<const uint8_t> payload, std::span<const uint8_t> sig, std::span<const uint8_t> pubkey) = 0;

    [[nodiscard]] virtual size_t public_key_size() const noexcept = 0;
    [[nodiscard]] virtual size_t secret_key_size() const noexcept = 0;
    [[nodiscard]] virtual size_t max_signature_size() const noexcept = 0;
};

} // namespace aegis::crypto
