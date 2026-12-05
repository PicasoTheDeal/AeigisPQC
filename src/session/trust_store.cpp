#include "aegis/trust_store.hpp"
#include "aegis/kdf.hpp"
#include <stdexcept>

namespace aegis::session {

void trust_store::pin(std::span<const uint8_t> identity_pubkey) {
    if (identity_pubkey.empty()) throw std::invalid_argument("cannot pin an empty identity key");
    if (is_trusted(identity_pubkey)) return; // already pinned
    pinned_.emplace_back(identity_pubkey.begin(), identity_pubkey.end());
}

bool trust_store::is_trusted(std::span<const uint8_t> identity_pubkey) const noexcept {
    // check every entry, no early exit on a match
    bool found = false;
    for (const auto& key : pinned_) {
        found |= crypto::constant_time_equal(key, identity_pubkey);
    }
    return found;
}

std::string fingerprint(std::span<const uint8_t> identity_pubkey) {
    static constexpr char hex[] = "0123456789abcdef";
    auto hash = crypto::digest(EVP_sha256(), identity_pubkey);

    std::string out;
    out.reserve(hash.size() * 2);
    for (auto b : hash) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

} // namespace aegis::session
