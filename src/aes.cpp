#include "textcipher/aes.hpp"

#include <climits>
#include <cstdlib>
#include <memory>
#include <string>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>

namespace textcipher {
namespace {

using CipherContext =
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

std::string drain_openssl_errors()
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

[[noreturn]] void fail(const char *operation)
{
    const std::string detail = drain_openssl_errors();
    throw CryptoError(std::string(operation) + " failed" +
                      (detail.empty() ? "" : ": " + detail));
}

void require(int result, const char *operation)
{
    if (result != 1) {
        fail(operation);
    }
}

const EVP_CIPHER *evp_cipher(BlockCipher cipher)
{
    switch (cipher) {
    case BlockCipher::aes128_cbc:
        return EVP_aes_128_cbc();
    case BlockCipher::aes256_cbc:
        return EVP_aes_256_cbc();
    }
    throw InvalidArgument("unknown block cipher");
}

CipherContext make_context()
{
    CipherContext context(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!context) {
        throw CryptoError("could not allocate an OpenSSL cipher context");
    }
    return context;
}

void check_evp_length(std::size_t length, const char *what, std::size_t extra)
{
    if (length > static_cast<std::size_t>(INT_MAX) - extra) {
        throw InvalidArgument(std::string(what) +
                              " is too large for OpenSSL's int-sized length "
                              "arguments");
    }
}

void check_cbc_parameters(BlockCipher cipher, const Bytes &key, const Bytes &iv)
{
    const std::size_t required = key_size(cipher);
    if (key.size() != required) {
        throw InvalidArgument("AES-CBC key must be " + std::to_string(required) +
                              " bytes for the selected cipher");
    }
    if (iv.size() != aes_block_size) {
        throw InvalidArgument("AES-CBC IV must be exactly " +
                              std::to_string(aes_block_size) + " bytes");
    }
}

const EVP_CIPHER *evp_gcm_cipher(AeadCipher cipher)
{
    switch (cipher) {
    case AeadCipher::aes128_gcm:
        return EVP_aes_128_gcm();
    case AeadCipher::aes256_gcm:
        return EVP_aes_256_gcm();
    }
    throw InvalidArgument("unknown AEAD cipher");
}

void check_gcm_parameters(AeadCipher cipher, const Bytes &key,
                          const Bytes &nonce)
{
    const std::size_t required = gcm_key_size(cipher);
    if (key.size() != required) {
        throw InvalidArgument("AES-GCM key must be " + std::to_string(required) +
                              " bytes for the selected cipher");
    }
    if (nonce.size() != gcm_nonce_size) {
        throw InvalidArgument("AES-GCM nonce must be exactly " +
                              std::to_string(gcm_nonce_size) + " bytes");
    }
}

} // namespace

std::size_t key_size(BlockCipher cipher)
{
    switch (cipher) {
    case BlockCipher::aes128_cbc:
        return 16;
    case BlockCipher::aes256_cbc:
        return 32;
    }
    throw InvalidArgument("unknown block cipher");
}

Bytes encrypt_cbc(BlockCipher cipher, const Bytes &key, const Bytes &iv,
                  const Bytes &plaintext)
{
    check_cbc_parameters(cipher, key, iv);
    check_evp_length(plaintext.size(), "plaintext", aes_block_size);

    auto context = make_context();
    require(EVP_EncryptInit_ex(context.get(), evp_cipher(cipher), nullptr,
                               nullptr, nullptr),
            "EVP_EncryptInit_ex (cipher)");
    require(EVP_CIPHER_CTX_set_padding(context.get(), 1),
            "EVP_CIPHER_CTX_set_padding");
    require(EVP_EncryptInit_ex(context.get(), nullptr, nullptr, key.data(),
                               iv.data()),
            "EVP_EncryptInit_ex (key and IV)");

    Bytes ciphertext(plaintext.size() + aes_block_size);
    int written = 0;
    if (!plaintext.empty()) {
        require(EVP_EncryptUpdate(context.get(), ciphertext.data(), &written,
                                  plaintext.data(),
                                  static_cast<int>(plaintext.size())),
                "EVP_EncryptUpdate");
    }
    int final_bytes = 0;
    require(EVP_EncryptFinal_ex(context.get(), ciphertext.data() + written,
                                &final_bytes),
            "EVP_EncryptFinal_ex");
    ciphertext.resize(static_cast<std::size_t>(written + final_bytes));
    return ciphertext;
}

Bytes decrypt_cbc(BlockCipher cipher, const Bytes &key, const Bytes &iv,
                  const Bytes &ciphertext)
{
    check_cbc_parameters(cipher, key, iv);
    if (ciphertext.empty() || ciphertext.size() % aes_block_size != 0) {
        throw InvalidArgument(
            "AES-CBC ciphertext must be a non-empty multiple of " +
            std::to_string(aes_block_size) + " bytes");
    }
    check_evp_length(ciphertext.size(), "ciphertext", 0);

    auto context = make_context();
    require(EVP_DecryptInit_ex(context.get(), evp_cipher(cipher), nullptr,
                               nullptr, nullptr),
            "EVP_DecryptInit_ex (cipher)");
    require(EVP_CIPHER_CTX_set_padding(context.get(), 1),
            "EVP_CIPHER_CTX_set_padding");
    require(EVP_DecryptInit_ex(context.get(), nullptr, nullptr, key.data(),
                               iv.data()),
            "EVP_DecryptInit_ex (key and IV)");

    Bytes plaintext(ciphertext.size());
    int written = 0;
    require(EVP_DecryptUpdate(context.get(), plaintext.data(), &written,
                              ciphertext.data(),
                              static_cast<int>(ciphertext.size())),
            "EVP_DecryptUpdate");
    int final_bytes = 0;
    if (EVP_DecryptFinal_ex(context.get(), plaintext.data() + written,
                            &final_bytes) != 1) {
        ERR_clear_error();
        throw AuthenticationError(
            "AES-CBC decryption failed: invalid padding (wrong key or IV, or "
            "corrupted ciphertext)");
    }
    plaintext.resize(static_cast<std::size_t>(written + final_bytes));
    return plaintext;
}

std::size_t gcm_key_size(AeadCipher cipher)
{
    switch (cipher) {
    case AeadCipher::aes128_gcm:
        return 16;
    case AeadCipher::aes256_gcm:
        return 32;
    }
    throw InvalidArgument("unknown AEAD cipher");
}

Sealed encrypt_gcm(AeadCipher cipher, const Bytes &key, const Bytes &nonce,
                   const Bytes &plaintext, const Bytes &aad)
{
    check_gcm_parameters(cipher, key, nonce);
    check_evp_length(plaintext.size(), "plaintext", 0);
    check_evp_length(aad.size(), "associated data", 0);

    auto context = make_context();
    require(EVP_EncryptInit_ex(context.get(), evp_gcm_cipher(cipher), nullptr,
                               nullptr, nullptr),
            "EVP_EncryptInit_ex (cipher)");
    require(EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN,
                                static_cast<int>(nonce.size()), nullptr),
            "EVP_CIPHER_CTX_ctrl (IV length)");
    require(EVP_EncryptInit_ex(context.get(), nullptr, nullptr, key.data(),
                               nonce.data()),
            "EVP_EncryptInit_ex (key and nonce)");

    int written = 0;
    if (!aad.empty()) {
        require(EVP_EncryptUpdate(context.get(), nullptr, &written, aad.data(),
                                  static_cast<int>(aad.size())),
                "EVP_EncryptUpdate (associated data)");
    }

    Sealed sealed;
    sealed.ciphertext.resize(plaintext.size());
    std::size_t produced = 0;
    if (!plaintext.empty()) {
        require(EVP_EncryptUpdate(context.get(), sealed.ciphertext.data(),
                                  &written, plaintext.data(),
                                  static_cast<int>(plaintext.size())),
                "EVP_EncryptUpdate (plaintext)");
        produced = static_cast<std::size_t>(written);
    }

    // GCM's final call produces no bytes, but OpenSSL still expects a valid
    // output pointer when the message is empty.
    std::uint8_t sink[aes_block_size] = {};
    std::uint8_t *const tail = sealed.ciphertext.empty()
                                   ? sink
                                   : sealed.ciphertext.data() + produced;
    int final_bytes = 0;
    require(EVP_EncryptFinal_ex(context.get(), tail, &final_bytes),
            "EVP_EncryptFinal_ex");
    if (produced + static_cast<std::size_t>(final_bytes) !=
        sealed.ciphertext.size()) {
        throw CryptoError(
            "AES-GCM encryption produced an unexpected ciphertext length");
    }
    require(EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_GET_TAG,
                                static_cast<int>(sealed.tag.size()),
                                sealed.tag.data()),
            "EVP_CIPHER_CTX_ctrl (GET_TAG)");
    return sealed;
}

Bytes decrypt_gcm(AeadCipher cipher, const Bytes &key, const Bytes &nonce,
                  const Sealed &sealed, const Bytes &aad)
{
    check_gcm_parameters(cipher, key, nonce);
    check_evp_length(sealed.ciphertext.size(), "ciphertext", 0);
    check_evp_length(aad.size(), "associated data", 0);

    auto context = make_context();
    require(EVP_DecryptInit_ex(context.get(), evp_gcm_cipher(cipher), nullptr,
                               nullptr, nullptr),
            "EVP_DecryptInit_ex (cipher)");
    require(EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN,
                                static_cast<int>(nonce.size()), nullptr),
            "EVP_CIPHER_CTX_ctrl (IV length)");
    require(EVP_DecryptInit_ex(context.get(), nullptr, nullptr, key.data(),
                               nonce.data()),
            "EVP_DecryptInit_ex (key and nonce)");

    int written = 0;
    if (!aad.empty()) {
        require(EVP_DecryptUpdate(context.get(), nullptr, &written, aad.data(),
                                  static_cast<int>(aad.size())),
                "EVP_DecryptUpdate (associated data)");
    }

    Bytes plaintext(sealed.ciphertext.size());
    std::size_t produced = 0;
    if (!sealed.ciphertext.empty()) {
        require(EVP_DecryptUpdate(context.get(), plaintext.data(), &written,
                                  sealed.ciphertext.data(),
                                  static_cast<int>(sealed.ciphertext.size())),
                "EVP_DecryptUpdate (ciphertext)");
        produced = static_cast<std::size_t>(written);
    }

    require(EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_TAG,
                                static_cast<int>(sealed.tag.size()),
                                const_cast<std::uint8_t *>(sealed.tag.data())),
            "EVP_CIPHER_CTX_ctrl (SET_TAG)");
    std::uint8_t sink[aes_block_size] = {};
    std::uint8_t *const tail =
        plaintext.empty() ? sink : plaintext.data() + produced;
    int final_bytes = 0;
    if (EVP_DecryptFinal_ex(context.get(), tail, &final_bytes) != 1) {
        ERR_clear_error();
        throw AuthenticationError(
            "AES-GCM authentication failed: wrong key or nonce, or modified "
            "ciphertext, tag or associated data");
    }
    plaintext.resize(produced + static_cast<std::size_t>(final_bytes));
    return plaintext;
}

} // namespace textcipher
