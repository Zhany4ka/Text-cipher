#pragma once

#include "textcipher/types.hpp"

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace textcipher {

// Password-based key derivation with PBKDF2-HMAC-SHA256.
//
// 600,000 iterations is the OWASP recommendation for PBKDF2-HMAC-SHA256
// (2023). The upper bound exists so that a malicious container header cannot
// make decryption run an unbounded amount of work.
constexpr std::uint32_t kdf_default_iterations = 600000;
constexpr std::uint32_t kdf_max_iterations = 10000000;
constexpr std::size_t kdf_min_salt_size = 1;
constexpr std::size_t kdf_max_salt_size = 1024;
constexpr std::size_t kdf_max_key_size = 1024;

// Derives `key_length` bytes from a passphrase and salt.
//
// Throws InvalidArgument for an empty passphrase, a salt shorter than 1 or
// longer than 1024 bytes, an iteration count of 0 or above 10,000,000, or a
// key length of 0 or above 1024 bytes. Throws CryptoError if OpenSSL reports
// a failure.
Bytes derive_key(std::string_view passphrase, const Bytes &salt,
                 std::uint32_t iterations, std::size_t key_length);

} // namespace textcipher
