#include "textcipher/base64.hpp"

#include <string>
#include <utility>
#include <vector>

namespace textcipher {
namespace {

constexpr char kAlphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int symbol(char c)
{
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
        return c - '0' + 52;
    }
    if (c == '+') {
        return 62;
    }
    if (c == '/') {
        return 63;
    }
    return -1;
}

bool is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

} // namespace

std::string to_base64(const std::uint8_t *data, std::size_t size,
                      std::size_t line_length)
{
    if (line_length != 0 && line_length % 4 != 0) {
        throw InvalidArgument(
            "base64 line length must be a positive multiple of 4");
    }

    std::string out;
    out.reserve((size + 2) / 3 * 4 + size / 48 + 2);
    std::size_t column = 0;
    auto emit = [&](char c) {
        out.push_back(c);
        if (line_length != 0) {
            ++column;
            if (column == line_length) {
                out.push_back('\n');
                column = 0;
            }
        }
    };

    std::size_t i = 0;
    for (; i + 3 <= size; i += 3) {
        const std::uint32_t value =
            (static_cast<std::uint32_t>(data[i]) << 16) |
            (static_cast<std::uint32_t>(data[i + 1]) << 8) |
            static_cast<std::uint32_t>(data[i + 2]);
        emit(kAlphabet[(value >> 18) & 63]);
        emit(kAlphabet[(value >> 12) & 63]);
        emit(kAlphabet[(value >> 6) & 63]);
        emit(kAlphabet[value & 63]);
    }
    const std::size_t remaining = size - i;
    if (remaining == 1) {
        const std::uint32_t value = static_cast<std::uint32_t>(data[i]) << 16;
        emit(kAlphabet[(value >> 18) & 63]);
        emit(kAlphabet[(value >> 12) & 63]);
        emit('=');
        emit('=');
    } else if (remaining == 2) {
        const std::uint32_t value =
            (static_cast<std::uint32_t>(data[i]) << 16) |
            (static_cast<std::uint32_t>(data[i + 1]) << 8);
        emit(kAlphabet[(value >> 18) & 63]);
        emit(kAlphabet[(value >> 12) & 63]);
        emit(kAlphabet[(value >> 6) & 63]);
        emit('=');
    }
    if (line_length != 0 && column != 0) {
        out.push_back('\n');
    }
    return out;
}

std::string to_base64(const std::vector<std::uint8_t> &data,
                      std::size_t line_length)
{
    return to_base64(data.data(), data.size(), line_length);
}

std::optional<Bytes> from_base64(std::string_view text, std::string &error)
{
    error.clear();

    std::string compact;
    std::vector<std::size_t> positions;
    compact.reserve(text.size());
    positions.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (is_space(text[i])) {
            continue;
        }
        compact.push_back(text[i]);
        positions.push_back(i);
    }
    if (compact.empty()) {
        return Bytes{};
    }
    if (compact.size() % 4 != 0) {
        error = "base64 text must contain a multiple of 4 symbols (ignoring "
                "whitespace)";
        return std::nullopt;
    }

    std::size_t padding = 0;
    if (compact.back() == '=') {
        padding = 1;
        if (compact[compact.size() - 2] == '=') {
            padding = 2;
        }
    }
    for (std::size_t i = 0; i + padding < compact.size(); ++i) {
        if (compact[i] == '=') {
            error = "invalid base64 padding at offset " +
                    std::to_string(positions[i]);
            return std::nullopt;
        }
    }

    Bytes out;
    out.reserve(compact.size() / 4 * 3);
    for (std::size_t block = 0; block < compact.size(); block += 4) {
        int value[4] = {0, 0, 0, 0};
        for (std::size_t k = 0; k < 4; ++k) {
            const char c = compact[block + k];
            if (c == '=') {
                continue;
            }
            const int decoded = symbol(c);
            if (decoded < 0) {
                error = "invalid base64 character at offset " +
                        std::to_string(positions[block + k]);
                return std::nullopt;
            }
            value[k] = decoded;
        }

        out.push_back(
            static_cast<std::uint8_t>((value[0] << 2) | (value[1] >> 4)));
        if (compact[block + 2] == '=') {
            if ((value[1] & 0x0f) != 0) {
                error = "non-canonical base64 trailing bits at offset " +
                        std::to_string(positions[block + 1]);
                return std::nullopt;
            }
            continue;
        }
        out.push_back(static_cast<std::uint8_t>(((value[1] & 0x0f) << 4) |
                                                (value[2] >> 2)));
        if (compact[block + 3] == '=') {
            if ((value[2] & 0x03) != 0) {
                error = "non-canonical base64 trailing bits at offset " +
                        std::to_string(positions[block + 2]);
                return std::nullopt;
            }
            continue;
        }
        out.push_back(static_cast<std::uint8_t>(((value[2] & 0x03) << 6) |
                                                value[3]));
    }
    return out;
}

std::optional<Bytes> from_base64(std::string_view text)
{
    std::string ignored;
    return from_base64(text, ignored);
}

} // namespace textcipher
