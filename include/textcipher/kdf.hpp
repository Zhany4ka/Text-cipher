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

// True when `iterations` is below the recommended default (600,000). The CLI
// warns about such values before encrypting; encryption still works when the
// caller explicitly asks for a lower count (for example in tests).
constexpr bool kdf_iterations_below_recommendation(std::uint32_t iterations)
{
    return iterations < kdf_default_iterations;
}

// Derives `key_length` bytes from a passphrase and salt.
//
// Throws InvalidArgument for an empty passphrase, a salt shorter than 1 or
// longer than 1024 bytes, an iteration count of 0 or above 10,000,000, or a
// key length of 0 or above 1024 bytes. Throws CryptoError if OpenSSL reports
// a failure.
Bytes derive_key(std::string_view passphrase, const Bytes &salt,
                 std::uint32_t iterations, std::size_t key_length);

} // namespace textcipher
