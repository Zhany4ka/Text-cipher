#include "textcipher/aes.hpp"
#include "textcipher/hex.hpp"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <stdexcept>

#include <openssl/err.h>
#include <openssl/rand.h>

static void requireSuccess(int result)
{
    if (result != 1) {
        throw std::runtime_error("OpenSSL operation failed.");
    }
}

int main()
{
    try {
        std::array<unsigned char, 16> key{};
        std::array<unsigned char, 16> iv{};
        requireSuccess(RAND_bytes(key.data(), static_cast<int>(key.size())));
        requireSuccess(RAND_bytes(iv.data(), static_cast<int>(iv.size())));

        constexpr char message[] = "hello world";
        const textcipher::Bytes plaintext(message, message + sizeof message - 1);
        const textcipher::Bytes keyBytes(key.begin(), key.end());
        const textcipher::Bytes ivBytes(iv.begin(), iv.end());

        const textcipher::Bytes ciphertext = textcipher::encrypt_cbc(
            textcipher::BlockCipher::aes128_cbc, keyBytes, ivBytes, plaintext);
        const textcipher::Bytes recovered = textcipher::decrypt_cbc(
            textcipher::BlockCipher::aes128_cbc, keyBytes, ivBytes, ciphertext);

        std::cout << "Ciphertext:\n" << textcipher::to_hex(ciphertext);
        std::cout << "\nDecrypted Text:\n";
        std::cout.write(reinterpret_cast<const char *>(recovered.data()),
                        static_cast<std::streamsize>(recovered.size()));
        std::cout << '\n';
        return EXIT_SUCCESS;
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        ERR_print_errors_fp(stderr);
        return EXIT_FAILURE;
    }
}
