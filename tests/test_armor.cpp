#include "test_framework.hpp"
#include "textcipher/armor.hpp"
#include "textcipher/container.hpp"

#include <string>

using namespace textcipher;

namespace {

Bytes ascii(std::string_view text)
{
    return Bytes(text.begin(), text.end());
}

std::string to_string(const Bytes &bytes)
{
    return std::string(bytes.begin(), bytes.end());
}

SealOptions fast_options()
{
    SealOptions options;
    options.iterations = 1;
    options.salt = Bytes(container_salt_size, 0x31);
    options.nonce = Bytes(container_nonce_size, 0x32);
    return options;
}

} // namespace

TEST_CASE(armor_frames_base64_and_round_trips)
{
    Bytes payload(300);
    for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<std::uint8_t>((i * 11 + 3) & 0xff);
    }
    const Bytes container =
        encrypt_container(payload, "passphrase", fast_options());

    const Bytes armored = armor_container(container);
    const std::string text = to_string(armored);
    CHECK(text.rfind(std::string(armor_begin_marker) + "\n", 0) == 0);
    CHECK(text.size() > armor_end_marker.size());
    CHECK(text.compare(text.size() - armor_end_marker.size() - 1,
                       armor_end_marker.size(), armor_end_marker) == 0);
    CHECK(text.back() == '\n');

    std::size_t start = armor_begin_marker.size() + 1;
    while (start < text.size() &&
           text.compare(start, armor_end_marker.size(), armor_end_marker) != 0) {
        const std::size_t end = text.find('\n', start);
        const std::size_t length = end - start;
        CHECK(length <= 64);
        CHECK(length % 4 == 0);
        start = end + 1;
    }

    CHECK(looks_armored(armored));
    CHECK(dearmor_container(armored) == container);
    CHECK(decrypt_container(dearmor_container(armored), "passphrase") ==
          payload);
}

TEST_CASE(armor_is_not_confused_with_binary_containers)
{
    const Bytes container =
        encrypt_container(ascii("data"), "passphrase", fast_options());
    CHECK(!looks_armored(container));
    CHECK(!looks_armored(Bytes{}));
    CHECK(!looks_armored(ascii("-----BEGIN SOMETHING ELSE-----")));

    Bytes leading_whitespace = ascii("\n\t  ");
    const Bytes armored = armor_container(container);
    leading_whitespace.insert(leading_whitespace.end(), armored.begin(),
                              armored.end());
    CHECK(looks_armored(leading_whitespace));
    CHECK(dearmor_container(leading_whitespace) == container);
}

TEST_CASE(armor_accepts_crlf_and_blank_lines)
{
    const Bytes container =
        encrypt_container(ascii("crlf payload"), "passphrase", fast_options());
    std::string text = to_string(armor_container(container));
    std::string crlf;
    for (char c : text) {
        if (c == '\n') {
            crlf += "\r\n";
        } else {
            crlf.push_back(c);
        }
    }
    // Insert a blank line after the BEGIN marker.
    const std::size_t marker_end = armor_begin_marker.size() + 2;
    crlf.insert(marker_end, "\r\n");
    CHECK(dearmor_container(ascii(crlf)) == container);
}

TEST_CASE(armor_rejects_malformed_framing)
{
    const Bytes container =
        encrypt_container(ascii("framing"), "passphrase", fast_options());
    const std::string valid = to_string(armor_container(container));

    CHECK_THROWS(dearmor_container(ascii("not armored")), FormatError);
    CHECK_THROWS(dearmor_container(Bytes{}), FormatError);

    // Missing END marker.
    const std::string begin_line =
        std::string(armor_begin_marker) + "\n" + "AAAA\n";
    CHECK_THROWS(dearmor_container(ascii(begin_line)), FormatError);

    // Text after the BEGIN marker on the same line.
    const std::string junk_after_begin =
        std::string(armor_begin_marker) + " junk\n" + "AAAA\n" +
        std::string(armor_end_marker) + "\n";
    CHECK_THROWS(dearmor_container(ascii(junk_after_begin)), FormatError);

    // Data after the END marker.
    CHECK_THROWS(dearmor_container(ascii(valid + "extra\n")), FormatError);

    // Invalid Base64 body.
    const std::string bad_body =
        std::string(armor_begin_marker) + "\n" + "!!!!\n" +
        std::string(armor_end_marker) + "\n";
    CHECK_THROWS(dearmor_container(ascii(bad_body)), FormatError);

    // Truncated Base64 body (not a multiple of four symbols).
    const std::string short_body =
        std::string(armor_begin_marker) + "\n" + "AAAAA\n" +
        std::string(armor_end_marker) + "\n";
    CHECK_THROWS(dearmor_container(ascii(short_body)), FormatError);

    // The empty body is valid Base64 and yields an empty (thus invalid)
    // container only when decrypted, not when dearmored.
    const std::string empty_body = std::string(armor_begin_marker) + "\n" +
                                   std::string(armor_end_marker) + "\n";
    CHECK(dearmor_container(ascii(empty_body)).empty());
    CHECK_THROWS(decrypt_container(dearmor_container(ascii(empty_body)),
                                   "passphrase"),
                 FormatError);
}
