#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace textcipher {

// Encode bytes as lower-case hexadecimal, two characters per byte.
std::string to_hex(const std::uint8_t *data, std::size_t size);
std::string to_hex(const std::vector<std::uint8_t> &data);

// Strict decoder. Only the characters [0-9a-fA-F] are accepted, the number
// of digits must be even and no prefix, separator or whitespace is allowed.
// An empty string decodes to an empty byte vector.
//
// Returns std::nullopt for malformed input. The two-argument overload also
// stores a human-readable reason in `error` (cleared on success).
std::optional<std::vector<std::uint8_t>> from_hex(std::string_view text);
std::optional<std::vector<std::uint8_t>> from_hex(std::string_view text,
                                                   std::string &error);

} // namespace textcipher
