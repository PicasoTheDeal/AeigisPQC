#pragma once
#include "common.hpp"
#include <span>
#include <string>
#include <vector>

namespace aegis::session {

// pinned peer identities (ml-dsa public keys). a handshake is only accepted when the
// peer's identity key is in here, the signature alone proves nothing without a trust anchor
class trust_store {
private:
    std::vector<std::vector<uint8_t>> pinned_;

public:
    void pin(std::span<const uint8_t> identity_pubkey);
    [[nodiscard]] bool is_trusted(std::span<const uint8_t> identity_pubkey) const noexcept;
    [[nodiscard]] bool empty() const noexcept { return pinned_.empty(); }
    [[nodiscard]] size_t size() const noexcept { return pinned_.size(); }
    void clear() noexcept { pinned_.clear(); }
};

// sha-256 fingerprint of an identity key as lowercase hex, for out of band comparison
[[nodiscard]] std::string fingerprint(std::span<const uint8_t> identity_pubkey);

} // namespace aegis::session
