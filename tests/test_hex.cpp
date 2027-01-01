#include "test_framework.hpp"
#include "textcipher/hex.hpp"

#include <cstdint>
#include <string>
#include <vector>

using textcipher::from_hex;
using textcipher::to_hex;

TEST_CASE(hex_encodes_empty_input_as_empty_string)
{
    CHECK_EQ(to_hex(std::vector<std::uint8_t>{}), std::string(""));
    CHECK_EQ(to_hex(nullptr, 0), std::string(""));
}

TEST_CASE(hex_encodes_bytes_with_two_lower_case_digits)
{
    const std::vector<std::uint8_t> bytes{0x00, 0x0a, 0x7f, 0x80, 0xff};
    CHECK_EQ(to_hex(bytes), std::string("000a7f80ff"));
    const std::uint8_t single = 0xab;
    CHECK_EQ(to_hex(&single, 1), std::string("ab"));
}

TEST_CASE(hex_decodes_lower_upper_and_mixed_case)
{
    CHECK_EQ(*from_hex("000a7f80ff"),
             (std::vector<std::uint8_t>{0x00, 0x0a, 0x7f, 0x80, 0xff}));
    CHECK_EQ(*from_hex("DEADBEEF"),
             (std::vector<std::uint8_t>{0xde, 0xad, 0xbe, 0xef}));
    CHECK_EQ(*from_hex("DeAdBeEf"),
             (std::vector<std::uint8_t>{0xde, 0xad, 0xbe, 0xef}));
}

TEST_CASE(hex_decodes_empty_string_to_empty_vector)
{
    const auto decoded = from_hex("");
    CHECK(decoded.has_value());
    CHECK(decoded->empty());
}

TEST_CASE(hex_rejects_odd_length)
{
    std::string error;
    CHECK(!from_hex("abc", error).has_value());
    CHECK(error.find("odd") != std::string::npos);
    CHECK(!from_hex("0").has_value());
}

TEST_CASE(hex_rejects_separators_prefixes_and_whitespace)
{
    for (const char *input : {"0a 0b", "0a:0b", "0x0a", " 0a", "0a\n", "0a-0b"}) {
        std::string error;
        CHECK(!from_hex(input, error).has_value());
        CHECK(!error.empty());
    }
}

TEST_CASE(hex_reports_position_of_bad_character)
{
    std::string error;
    CHECK(!from_hex("00zz", error).has_value());
    CHECK_EQ(error, std::string("invalid hexadecimal character at offset 2"));

    error = "stale";
    CHECK(from_hex("00ff", error).has_value());
    CHECK(error.empty());
}

TEST_CASE(hex_rejects_non_ascii_input)
{
    std::string input{'\xc3', '\xa9'};
    CHECK(!from_hex(input).has_value());
}

TEST_CASE(hex_round_trips_every_byte_value)
{
    std::vector<std::uint8_t> all(256);
    for (int i = 0; i < 256; ++i) {
        all[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(i);
    }
    const auto decoded = from_hex(to_hex(all));
    CHECK(decoded.has_value());
    CHECK(*decoded == all);

    for (std::size_t length = 0; length <= all.size(); ++length) {
        const std::vector<std::uint8_t> prefix(all.begin(), all.begin() +
                                                          static_cast<std::ptrdiff_t>(length));
        const auto round_trip = from_hex(to_hex(prefix));
        CHECK(round_trip.has_value());
        CHECK(*round_trip == prefix);
    }
}
