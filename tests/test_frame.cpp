#include <catch2/catch_test_macros.hpp>
#include "aegis/frame.hpp"
#include "aegis/wire.hpp"

using namespace aegis::net;

TEST_CASE("Frame pack and unpack round trip", "[net][frame]") {
    std::vector<uint8_t> payload = {0xDE, 0xAD, 0xBE, 0xEF};
    auto frame = pack_frame(frame_type::encrypted_record, payload);
    REQUIRE(frame.size() == frame_header_size + payload.size());

    auto view = unpack_frame(frame);
    REQUIRE(view.type == frame_type::encrypted_record);
    REQUIRE(view.frame_size == frame.size());
    REQUIRE(std::vector<uint8_t>(view.payload.begin(), view.payload.end()) == payload);
}

TEST_CASE("Frame parser rejects malformed input", "[net][frame]") {
    std::vector<uint8_t> payload(16, 0x11);
    auto frame = pack_frame(frame_type::client_hello, payload);

    SECTION("Short buffer") {
        std::vector<uint8_t> tiny(frame.begin(), frame.begin() + 3);
        REQUIRE_THROWS_AS(unpack_frame(tiny), std::invalid_argument);
    }

    SECTION("Bad magic") {
        frame[0] = 0x00;
        REQUIRE_THROWS_AS(unpack_frame(frame), std::invalid_argument);
    }

    SECTION("Unknown type") {
        frame[2] = 0x7F;
        REQUIRE_THROWS_AS(unpack_frame(frame), std::invalid_argument);
    }

    SECTION("Truncated payload") {
        frame.pop_back();
        REQUIRE_THROWS_AS(unpack_frame(frame), std::invalid_argument);
    }

    SECTION("Oversized length field") {
        frame[3] = 0xFF; // claims ~4 GiB
        REQUIRE_THROWS_AS(unpack_frame(frame), std::invalid_argument);
    }

    SECTION("Expect: wrong type and trailing bytes") {
        REQUIRE_THROWS_AS(expect_frame(frame, frame_type::server_hello), std::invalid_argument);
        frame.push_back(0x00);
        REQUIRE_THROWS_AS(expect_frame(frame, frame_type::client_hello), std::invalid_argument);
    }

    SECTION("Two frames back to back in one buffer") {
        auto second = pack_frame(frame_type::client_finished, payload);
        std::vector<uint8_t> stream = frame;
        stream.insert(stream.end(), second.begin(), second.end());

        auto first_view = unpack_frame(stream);
        auto second_view = unpack_frame(std::span<const uint8_t>(stream).subspan(first_view.frame_size));
        REQUIRE(second_view.type == frame_type::client_finished);
    }
}

TEST_CASE("Wire reader is bounds checked", "[net][wire]") {
    wire_writer w;
    w.u8(0x01);
    w.u32(0xA1B2C3D4);
    w.u64(0x0102030405060708ULL);
    w.var_bytes(std::vector<uint8_t>{1, 2, 3});
    auto buf = w.take();

    wire_reader r(buf);
    REQUIRE(r.u8() == 0x01);
    REQUIRE(r.u32() == 0xA1B2C3D4);
    REQUIRE(r.u64() == 0x0102030405060708ULL);
    REQUIRE(r.var_bytes(3).size() == 3);
    REQUIRE_NOTHROW(r.expect_end());
    REQUIRE_THROWS_AS(r.u8(), std::invalid_argument);

    wire_reader limited(buf);
    (void)limited.raw(13);
    REQUIRE_THROWS_AS(limited.var_bytes(2), std::invalid_argument); // length 3 > limit 2
}
