#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace textcipher {

// Byte buffer used for keys, nonces, plaintext and ciphertext alike.
using Bytes = std::vector<std::uint8_t>;

// Base class of every exception thrown by this library.
class Error : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// The caller passed an argument that cannot be used: wrong key, IV or nonce
// length, a ciphertext size that is not valid for the mode, or a message too
// large for the int-sized length arguments of the OpenSSL EVP API.
class InvalidArgument : public Error {
public:
    using Error::Error;
};

// An OpenSSL primitive failed for a reason other than invalid caller input.
// The message includes the OpenSSL error queue entries when available.
class CryptoError : public Error {
public:
    using Error::Error;
};

// Decryption failed an integrity or padding check. For authenticated modes
// this means the key/password is wrong or the ciphertext was modified; the
// library deliberately does not distinguish the two cases.
class AuthenticationError : public Error {
public:
    using Error::Error;
};

// A container could not be parsed: wrong magic, unsupported version or
// algorithm identifiers, inconsistent field lengths, or an out-of-range
// iteration count. Structural damage is reported as FormatError; damage that
// preserves the structure but changes authenticated bytes surfaces later as
// AuthenticationError.
class FormatError : public Error {
public:
    using Error::Error;
};

} // namespace textcipher
