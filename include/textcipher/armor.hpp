#pragma once

#include "textcipher/types.hpp"

#include <string_view>

namespace textcipher {

// ASCII armor for a binary container, suitable for mail, chat messages and
// version control:
//
//   -----BEGIN TEXT-CIPHER CONTAINER-----
//   <standard Base64, wrapped at 64 characters>
//   -----END TEXT-CIPHER CONTAINER-----
//
// Every line is terminated by '\n' (CRLF input is also accepted when
// decoding).
inline constexpr std::string_view armor_begin_marker =
    "-----BEGIN TEXT-CIPHER CONTAINER-----";
inline constexpr std::string_view armor_end_marker =
    "-----END TEXT-CIPHER CONTAINER-----";

// Wraps a complete container. The container itself is not changed, only
// re-encoded; decrypt_container still expects the decoded binary form.
Bytes armor_container(const Bytes &container);

// True when the input, ignoring leading ASCII whitespace, starts with the
// BEGIN marker. Used to auto-detect armored input.
bool looks_armored(const Bytes &input);

// Decodes an armored container back to its binary form. Leading whitespace,
// CRLF line endings and blank lines inside the body are accepted; anything
// other than whitespace after the END marker is rejected. Malformed framing
// or invalid Base64 raises FormatError.
Bytes dearmor_container(const Bytes &armored);

} // namespace textcipher
