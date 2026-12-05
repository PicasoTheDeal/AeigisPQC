#pragma once
#include "common.hpp"
#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

namespace aegis::net {

// big-endian writer for handshake message bodies
class wire_writer {
private:
    std::vector<uint8_t> buf_;

public:
    void u8(uint8_t v) { buf_.push_back(v); }

    void u32(uint32_t v) {
        for (int shift = 24; shift >= 0; shift -= 8) buf_.push_back(static_cast<uint8_t>((v >> shift) & 0xFF));
    }

    void u64(uint64_t v) {
        for (int shift = 56; shift >= 0; shift -= 8) buf_.push_back(static_cast<uint8_t>((v >> shift) & 0xFF));
    }

    // fixed length bytes (length known from the suite)
    void raw(std::span<const uint8_t> bytes) { buf_.insert(buf_.end(), bytes.begin(), bytes.end()); }

    // variable length bytes: u32 length prefix + bytes
    void var_bytes(std::span<const uint8_t> bytes) {
        u32(static_cast<uint32_t>(bytes.size()));
        raw(bytes);
    }

    [[nodiscard]] size_t size() const noexcept { return buf_.size(); }
    [[nodiscard]] const std::vector<uint8_t>& bytes() const noexcept { return buf_; }
    [[nodiscard]] std::vector<uint8_t> take() noexcept { return std::move(buf_); }
};

// bounds checked big-endian reader. every read throws on truncation, nothing reads past the span
class wire_reader {
private:
    std::span<const uint8_t> data_;
    size_t pos_ = 0;

    void need(size_t n) const {
        if (data_.size() - pos_ < n) throw std::invalid_argument("message truncated");
    }

public:
    explicit wire_reader(std::span<const uint8_t> data) noexcept : data_(data) {}

    [[nodiscard]] uint8_t u8() {
        need(1);
        return data_[pos_++];
    }

    [[nodiscard]] uint32_t u32() {
        need(4);
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v = (v << 8) | data_[pos_++];
        return v;
    }

    [[nodiscard]] uint64_t u64() {
        need(8);
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | data_[pos_++];
        return v;
    }

    [[nodiscard]] std::span<const uint8_t> raw(size_t n) {
        need(n);
        auto out = data_.subspan(pos_, n);
        pos_ += n;
        return out;
    }

    // variable length field with an upper bound chosen by the caller
    [[nodiscard]] std::span<const uint8_t> var_bytes(size_t max_len) {
        const uint32_t len = u32();
        if (len > max_len) throw std::invalid_argument("field length exceeds limit");
        return raw(len);
    }

    [[nodiscard]] size_t offset() const noexcept { return pos_; }
    [[nodiscard]] size_t remaining() const noexcept { return data_.size() - pos_; }

    void expect_end() const {
        if (pos_ != data_.size()) throw std::invalid_argument("trailing bytes in message");
    }
};

} // namespace aegis::net
