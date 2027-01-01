#include <array>
#include <cstdio>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <memory>
#include <stdexcept>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

static void requireSuccess(int result)
{
    if (result != 1) {
        throw std::runtime_error("OpenSSL operation failed.");
    }
}

static CipherContext makeContext()
{
    CipherContext context(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!context) {
        throw std::runtime_error("Could not allocate a cipher context.");
    }
    return context;
}

static int encrypt(const unsigned char *plaintext, int plaintextLength,
                   const unsigned char *key, const unsigned char *iv,
                   unsigned char *ciphertext)
{
    auto context = makeContext();
    int written = 0;
    int finalBytes = 0;
    requireSuccess(EVP_EncryptInit_ex(context.get(), EVP_aes_128_cbc(), nullptr, key, iv));
    requireSuccess(EVP_EncryptUpdate(context.get(), ciphertext, &written, plaintext, plaintextLength));
    requireSuccess(EVP_EncryptFinal_ex(context.get(), ciphertext + written, &finalBytes));
    return written + finalBytes;
}

static int decrypt(const unsigned char *ciphertext, int ciphertextLength,
                   const unsigned char *key, const unsigned char *iv,
                   unsigned char *plaintext)
{
    auto context = makeContext();
    int written = 0;
    int finalBytes = 0;
    requireSuccess(EVP_DecryptInit_ex(context.get(), EVP_aes_128_cbc(), nullptr, key, iv));
    requireSuccess(EVP_DecryptUpdate(context.get(), plaintext, &written, ciphertext, ciphertextLength));
    requireSuccess(EVP_DecryptFinal_ex(context.get(), plaintext + written, &finalBytes));
    return written + finalBytes;
}

int main()
{
    try {
        std::array<unsigned char, 16> key{};
        std::array<unsigned char, 16> iv{};
        requireSuccess(RAND_bytes(key.data(), static_cast<int>(key.size())));
        requireSuccess(RAND_bytes(iv.data(), static_cast<int>(iv.size())));

        constexpr unsigned char message[] = "hello world";
        constexpr int messageLength = sizeof message - 1;
        std::array<unsigned char, messageLength + EVP_MAX_BLOCK_LENGTH> ciphertext{};
        std::array<unsigned char, ciphertext.size() + EVP_MAX_BLOCK_LENGTH> recovered{};

        const int encryptedLength = encrypt(message, messageLength, key.data(), iv.data(), ciphertext.data());
        const int recoveredLength = decrypt(ciphertext.data(), encryptedLength, key.data(), iv.data(), recovered.data());

        std::cout << "Ciphertext:\n" << std::hex << std::setfill('0');
        for (int i = 0; i < encryptedLength; ++i) {
            std::cout << std::setw(2) << static_cast<unsigned int>(ciphertext[i]);
        }
        std::cout << "\nDecrypted Text:\n";
        std::cout.write(reinterpret_cast<const char *>(recovered.data()), recoveredLength);
        std::cout << '\n';
        return EXIT_SUCCESS;
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        ERR_print_errors_fp(stderr);
        return EXIT_FAILURE;
    }
}
