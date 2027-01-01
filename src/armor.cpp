#include "textcipher/armor.hpp"

#include "textcipher/base64.hpp"

#include <string>

namespace textcipher {
namespace {

bool is_ascii_whitespace(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool is_horizontal_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r';
}

bool is_blank(std::string_view line)
{
    for (char c : line) {
        if (!is_horizontal_space(c)) {
            return false;
        }
    }
    return true;
}

// Removes and returns one line from the front of `remaining`, without the
// terminating '\n' and without a single trailing '\r'.
std::string_view take_line(std::string_view &remaining)
{
    std::string_view line;
    const std::size_t newline = remaining.find('\n');
    if (newline == std::string_view::npos) {
        line = remaining;
        remaining = {};
    } else {
        line = remaining.substr(0, newline);
        remaining.remove_prefix(newline + 1);
    }
    if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1);
    }
    return line;
}

std::string_view as_view(const Bytes &bytes)
{
    return std::string_view(reinterpret_cast<const char *>(bytes.data()),
                            bytes.size());
}

} // namespace

Bytes armor_container(const Bytes &container)
{
    std::string text;
    text.reserve(container.size() / 48 * 65 + armor_begin_marker.size() +
                 armor_end_marker.size() + 64);
    text.append(armor_begin_marker);
    text.push_back('\n');
    text += to_base64(container, 64);
    text.append(armor_end_marker);
    text.push_back('\n');
    return Bytes(text.begin(), text.end());
}

bool looks_armored(const Bytes &input)
{
    std::string_view text = as_view(input);
    std::size_t position = 0;
    while (position < text.size() && is_ascii_whitespace(text[position])) {
        ++position;
    }
    return text.size() - position >= armor_begin_marker.size() &&
           text.compare(position, armor_begin_marker.size(),
                        armor_begin_marker) == 0;
}

Bytes dearmor_container(const Bytes &armored)
{
    std::string_view text = as_view(armored);
    std::size_t position = 0;
    while (position < text.size() && is_ascii_whitespace(text[position])) {
        ++position;
    }
    text.remove_prefix(position);
    if (text.size() < armor_begin_marker.size() ||
        text.compare(0, armor_begin_marker.size(), armor_begin_marker) != 0) {
        throw FormatError("armored container: missing BEGIN marker");
    }
    text.remove_prefix(armor_begin_marker.size());

    const std::size_t first_newline = text.find('\n');
    if (first_newline == std::string_view::npos) {
        throw FormatError("armored container: missing END marker");
    }
    if (!is_blank(text.substr(0, first_newline))) {
        throw FormatError(
            "armored container: unexpected text after the BEGIN marker");
    }
    text.remove_prefix(first_newline + 1);

    std::string payload;
    bool ended = false;
    while (!text.empty()) {
        const std::string_view line = take_line(text);
        if (line == armor_end_marker) {
            ended = true;
            break;
        }
        payload.append(line.data(), line.size());
    }
    if (!ended) {
        throw FormatError("armored container: missing END marker");
    }
    while (!text.empty()) {
        if (!is_blank(take_line(text))) {
            throw FormatError(
                "armored container: unexpected data after the END marker");
        }
    }

    std::string error;
    const auto decoded = from_base64(payload, error);
    if (!decoded) {
        throw FormatError("armored container: " + error);
    }
    return *decoded;
}

} // namespace textcipher
