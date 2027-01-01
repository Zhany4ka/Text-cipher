#pragma once

#include "textcipher/types.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace textcipher {

// Standard Base64 (RFC 4648 alphabet, '=' padding).
//
// With line_length == 0 the output is a single line without a trailing
// newline. Otherwise the output is wrapped at line_length characters (which
// must be a positive multiple of 4), every line is followed by '\n', and the
// final line is terminated as well. Empty input always encodes to "".
//
// Throws InvalidArgument for a line_length that is not a multiple of 4.
std::string to_base64(const std::uint8_t *data, std::size_t size,
                      std::size_t line_length = 0);
std::string to_base64(const std::vector<std::uint8_t> &data,
                      std::size_t line_length = 0);

// Strict decoder. ASCII whitespace (space, tab, CR, LF) is ignored anywhere;
// everything else must form a standard Base64 string: the number of symbols
// must be a multiple of 4, '=' may only appear as the final one or two
// symbols, and the unused trailing bits of a padded group must be zero (so
// every accepted string has exactly one spelling). An empty or
// whitespace-only input decodes to an empty byte vector.
//
// Returns std::nullopt for malformed input. The two-argument overload stores
// a human-readable reason, including the offset in the original text, and
// clears it on success.
std::optional<Bytes> from_base64(std::string_view text);
std::optional<Bytes> from_base64(std::string_view text, std::string &error);

} // namespace textcipher
