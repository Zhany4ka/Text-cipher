#pragma once

// Internal helpers shared by the OpenSSL-backed modules. Not installed and
// not part of the public API.

#include "textcipher/types.hpp"

#include <memory>
#include <string>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>

namespace textcipher::detail {

using CipherContext =
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

// Empties the OpenSSL error queue and formats every entry into one line.
inline std::string drain_openssl_errors()
{
    std::string detail;
    for (unsigned long code = ERR_get_error(); code != 0;
         code = ERR_get_error()) {
        char buffer[256];
        ERR_error_string_n(code, buffer, sizeof buffer);
        if (!detail.empty()) {
            detail += "; ";
        }
        detail += buffer;
    }
    return detail;
}

[[noreturn]] inline void fail(const char *operation)
{
    const std::string detail = drain_openssl_errors();
    throw CryptoError(std::string(operation) + " failed" +
                      (detail.empty() ? "" : ": " + detail));
}

inline void require(int result, const char *operation)
{
    if (result != 1) {
        fail(operation);
    }
}

inline CipherContext make_cipher_context()
{
    CipherContext context(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!context) {
        throw CryptoError("could not allocate an OpenSSL cipher context");
    }
    return context;
}

// Zeroizes a byte buffer when the guard goes out of scope, including when an
// exception unwinds the stack. Used for derived keys and passphrases.
struct CleanseOnExit {
    explicit CleanseOnExit(Bytes &bytes) : buffer(bytes) {}
    ~CleanseOnExit()
    {
        if (!buffer.empty()) {
            OPENSSL_cleanse(buffer.data(), buffer.size());
        }
    }
    CleanseOnExit(const CleanseOnExit &) = delete;
    CleanseOnExit &operator=(const CleanseOnExit &) = delete;

    Bytes &buffer;
};

} // namespace textcipher::detail
