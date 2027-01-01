#include "textcipher/aes.hpp"
#include "textcipher/hex.hpp"
#include "textcipher/random.hpp"

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <stdexcept>

#include <openssl/err.h>

int main()
{
    try {
        constexpr char message[] = "hello world";
        const textcipher::Bytes plaintext(message, message + sizeof message - 1);
        const textcipher::Bytes keyBytes = textcipher::random_bytes(16);
        const textcipher::Bytes ivBytes = textcipher::random_bytes(16);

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
