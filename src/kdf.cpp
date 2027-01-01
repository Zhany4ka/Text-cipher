#include "textcipher/kdf.hpp"

#include "openssl_util.hpp"

#include <climits>
#include <string>

#include <openssl/evp.h>

namespace textcipher {

Bytes derive_key(std::string_view passphrase, const Bytes &salt,
                 std::uint32_t iterations, std::size_t key_length)
{
    if (passphrase.empty()) {
        throw InvalidArgument("passphrase must not be empty");
    }
    if (passphrase.size() > static_cast<std::size_t>(INT_MAX)) {
        throw InvalidArgument("passphrase is too long for OpenSSL's PBKDF2 "
                              "int-sized length arguments");
    }
    if (salt.size() < kdf_min_salt_size || salt.size() > kdf_max_salt_size) {
        throw InvalidArgument("PBKDF2 salt must be between " +
                              std::to_string(kdf_min_salt_size) + " and " +
                              std::to_string(kdf_max_salt_size) + " bytes");
    }
    if (iterations == 0 || iterations > kdf_max_iterations) {
        throw InvalidArgument("PBKDF2 iteration count must be between 1 and " +
                              std::to_string(kdf_max_iterations));
    }
    if (key_length == 0 || key_length > kdf_max_key_size) {
        throw InvalidArgument("PBKDF2 key length must be between 1 and " +
                              std::to_string(kdf_max_key_size) + " bytes");
    }

    Bytes key(key_length);
    detail::require(
        PKCS5_PBKDF2_HMAC(passphrase.data(), static_cast<int>(passphrase.size()),
                          salt.data(), static_cast<int>(salt.size()),
                          static_cast<int>(iterations), EVP_sha256(),
                          static_cast<int>(key_length), key.data()),
        "PKCS5_PBKDF2_HMAC (PBKDF2-HMAC-SHA256)");
    return key;
}

} // namespace textcipher
