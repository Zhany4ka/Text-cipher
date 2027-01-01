#pragma once

#include "textcipher/types.hpp"

#include <cstddef>

namespace textcipher {

// Returns `count` bytes from OpenSSL's cryptographically secure random
// generator (RAND_bytes). A zero-length request returns an empty buffer.
//
// Throws InvalidArgument when the request does not fit RAND_bytes' int
// argument and CryptoError when the generator reports a failure.
Bytes random_bytes(std::size_t count);

} // namespace textcipher
