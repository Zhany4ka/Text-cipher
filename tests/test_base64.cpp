#include "test_framework.hpp"
#include "textcipher/base64.hpp"
#include "textcipher/hex.hpp"

#include <cstdint>
#include <string>

using namespace textcipher;

namespace {

Bytes ascii(std::string_view text)
{
    return Bytes(text.begin(), text.end());
}

} // namespace

TEST_CASE(base64_matches_rfc_4648_vectors)
{
    CHECK_EQ(to_base64(ascii("")), std::string(""));
    CHECK_EQ(to_base64(ascii("f")), std::string("Zg=="));
    CHECK_EQ(to_base64(ascii("fo")), std::string("Zm8="));
    CHECK_EQ(to_base64(ascii("foo")), std::string("Zm9v"));
    CHECK_EQ(to_base64(ascii("foob")), std::string("Zm9vYg=="));
    CHECK_EQ(to_base64(ascii("fooba")), std::string("Zm9vYmE="));
    CHECK_EQ(to_base64(ascii("foobar")), std::string("Zm9vYmFy"));

    CHECK(*from_base64("") == Bytes{});
    CHECK(*from_base64("Zg==") == ascii("f"));
    CHECK(*from_base64("Zm8=") == ascii("fo"));
    CHECK(*from_base64("Zm9v") == ascii("foo"));
    CHECK(*from_base64("Zm9vYg==") == ascii("foob"));
    CHECK(*from_base64("Zm9vYmE=") == ascii("fooba"));
    CHECK(*from_base64("Zm9vYmFy") == ascii("foobar"));
}

TEST_CASE(base64_round_trips_every_byte_and_many_lengths)
{
    Bytes all(256);
    for (int i = 0; i < 256; ++i) {
        all[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(i);
    }
    CHECK(*from_base64(to_base64(all)) == all);

    for (std::size_t length = 0; length <= all.size(); ++length) {
        const Bytes prefix(all.begin(),
                           all.begin() + static_cast<std::ptrdiff_t>(length));
        CHECK(*from_base64(to_base64(prefix)) == prefix);
    }
}

TEST_CASE(base64_decoder_ignores_ascii_whitespace)
{
    CHECK(*from_base64(" Zm9v\nYmFy \r\n") == ascii("foobar"));
    CHECK(*from_base64("\t\n") == Bytes{});

    std::string error = "stale";
    const auto decoded = from_base64("Z m 9 v", error);
    CHECK(decoded.has_value());
    CHECK(*decoded == ascii("foo"));
    CHECK(error.empty());
}

TEST_CASE(base64_wrapping_produces_short_terminated_lines)
{
    Bytes data(200);
    for (std::size_t i = 0; i < data.size(); ++i) {
        data[i] = static_cast<std::uint8_t>((i * 7 + 1) & 0xff);
    }
    const std::string plain = to_base64(data);
    const std::string wrapped = to_base64(data, 64);

    CHECK(wrapped.back() == '\n');
    std::string joined;
    std::size_t line_count = 0;
    std::size_t start = 0;
    while (start < wrapped.size()) {
        const std::size_t end = wrapped.find('\n', start);
        CHECK(end != std::string::npos);
        const std::size_t length = end - start;
        CHECK(length == 64 || end + 1 == wrapped.size());
        CHECK(length % 4 == 0);
        joined += wrapped.substr(start, length);
        ++line_count;
        start = end + 1;
    }
    CHECK(line_count >= 2);
    CHECK_EQ(joined, plain);
    CHECK(*from_base64(wrapped) == data);

    CHECK(to_base64(Bytes{}).empty());
    CHECK(to_base64(Bytes{}, 64).empty());
    CHECK_EQ(to_base64(ascii("foobar"), 76), std::string("Zm9vYmFy\n"));
}

TEST_CASE(base64_wrapping_rejects_line_lengths_that_split_groups)
{
    const Bytes data = ascii("payload");
    for (std::size_t line_length : {std::size_t{1}, std::size_t{2},
                                    std::size_t{3}, std::size_t{5},
                                    std::size_t{63}, std::size_t{65}}) {
        CHECK_THROWS(to_base64(data, line_length), InvalidArgument);
    }
    CHECK_EQ(to_base64(data, 4), std::string("cGF5\nbG9h\nZA==\n"));
}

TEST_CASE(base64_decoder_rejects_malformed_input)
{
    std::string error;
    for (const char *input : {"Zg", "Zg=", "Zg===", "====", "A===", "AB=A",
                              "A=AA", "Zg==Zg==", "Zm9v!A==", "Zm9vYg="}) {
        error.clear();
        CHECK(!from_base64(input, error).has_value());
        CHECK(!error.empty());
    }
}

TEST_CASE(base64_decoder_rejects_non_canonical_trailing_bits)
{
    std::string error;
    CHECK(!from_base64("Zh==", error).has_value());
    CHECK(error.find("non-canonical") != std::string::npos);
    CHECK(error.find("offset 1") != std::string::npos);

    error.clear();
    CHECK(!from_base64("Zm9=", error).has_value());
    CHECK(error.find("non-canonical") != std::string::npos);
    CHECK(error.find("offset 2") != std::string::npos);

    // The canonical spellings remain accepted.
    CHECK(*from_base64("Zg==") == ascii("f"));
    CHECK(*from_base64("Zm8=") == ascii("fo"));
}

TEST_CASE(base64_decoder_reports_positions_in_the_original_text)
{
    std::string error;
    CHECK(!from_base64("Zm9v!A==", error).has_value());
    CHECK_EQ(error, std::string("invalid base64 character at offset 4"));

    CHECK(!from_base64(" Zm9v!A==", error).has_value());
    CHECK_EQ(error, std::string("invalid base64 character at offset 5"));

    CHECK(!from_base64("Zm9v\nZg=", error).has_value());
    CHECK(error.find("multiple of 4") != std::string::npos);

    CHECK(!from_base64("Zg==\nZg==", error).has_value());
    CHECK(error.find("padding") != std::string::npos);
}
