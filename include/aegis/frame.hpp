#pragma once
#include "common.hpp"
#include <span>
#include <vector>
#include <cstdint>

namespace aegis::net {

enum class frame_type : uint8_t {
    client_hello = 0x01,     // initiator -> responder: kem public key + signed identity
    server_hello = 0x02,     // responder -> initiator: kem ciphertext + signed transcript + finished
    client_finished = 0x03,  // initiator -> responder: key confirmation
    encrypted_record = 0x04  // either direction: seq || aes-256-gcm ciphertext || tag
};

constexpr size_t frame_header_size = 7; // 2 bytes magic + 1 byte type + 4 bytes length
constexpr uint16_t frame_magic = 0x4147; // 'A' 'G'
constexpr uint32_t max_frame_payload = 16u * 1024u * 1024u; // 16 MiB hard cap (dos guard)

struct frame_view {
    frame_type type;
    std::span<const uint8_t> payload;
    size_t frame_size; // header + payload, lets stream readers advance their buffer
};

// pack payload into a binary network frame: [magic(2)][type(1)][length(4)][payload...]
[[nodiscard]] std::vector<uint8_t> pack_frame(frame_type type, std::span<const uint8_t> payload);

// zero-copy unpack: validates frame header and returns a span pointing directly into raw_bytes
[[nodiscard]] frame_view unpack_frame(std::span<const uint8_t> raw_bytes);

// same as unpack_frame but also requires the expected type and no trailing bytes
[[nodiscard]] frame_view expect_frame(std::span<const uint8_t> raw_bytes, frame_type expected);

} // namespace aegis::net
