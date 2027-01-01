#include "textcipher/hex.hpp"

namespace textcipher {
namespace {

int nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

} // namespace

std::string to_hex(const std::uint8_t *data, std::size_t size)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (std::size_t i = 0; i < size; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0f]);
    }
    return out;
}

std::string to_hex(const std::vector<std::uint8_t> &data)
{
    return to_hex(data.data(), data.size());
}

std::optional<std::vector<std::uint8_t>> from_hex(std::string_view text,
                                                   std::string &error)
{
    error.clear();
    if (text.size() % 2 != 0) {
        error = "odd number of hexadecimal digits";
        return std::nullopt;
    }

    std::vector<std::uint8_t> out;
    out.reserve(text.size() / 2);
    for (std::size_t i = 0; i < text.size(); i += 2) {
        const int high = nibble(text[i]);
        const int low = nibble(text[i + 1]);
        if (high < 0 || low < 0) {
            const std::size_t offset = high < 0 ? i : i + 1;
            error = "invalid hexadecimal character at offset " +
                    std::to_string(offset);
            return std::nullopt;
        }
        out.push_back(static_cast<std::uint8_t>((high << 4) | low));
    }
    return out;
}

std::optional<std::vector<std::uint8_t>> from_hex(std::string_view text)
{
    std::string ignored;
    return from_hex(text, ignored);
}

} // namespace textcipher
