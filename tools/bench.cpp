// Small benchmark for the operations this library wraps. It prints timings
// for the local machine; results depend on the CPU, the compiler and the
// OpenSSL build. Run with `make bench`.

#include "textcipher/aes.hpp"
#include "textcipher/kdf.hpp"
#include "textcipher/random.hpp"

#include <chrono>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <string>

#include <openssl/crypto.h>
#include <openssl/opensslv.h>

namespace {

using Clock = std::chrono::steady_clock;

volatile std::uint64_t g_sink = 0;

double to_milliseconds(Clock::duration duration)
{
    return std::chrono::duration<double, std::milli>(duration).count();
}

void account(const textcipher::Bytes &bytes)
{
    if (bytes.empty()) {
        return;
    }
    g_sink += bytes.front();
    g_sink += bytes[bytes.size() / 2];
    g_sink += bytes.back();
}

void bench_pbkdf2()
{
    constexpr std::uint32_t iterations = 100000;
    constexpr int runs = 5;
    const textcipher::Bytes salt = textcipher::random_bytes(16);

    // Warm-up.
    account(textcipher::derive_key("benchmark passphrase", salt, iterations, 32));

    const Clock::time_point start = Clock::now();
    for (int i = 0; i < runs; ++i) {
        account(textcipher::derive_key("benchmark passphrase", salt,
                                       iterations, 32));
    }
    const double total_ms = to_milliseconds(Clock::now() - start);
    const double per_run = total_ms / runs;
    const double rate = iterations / (per_run / 1000.0) / 1e6;
    std::cout << std::fixed << std::setprecision(2)
              << "PBKDF2-HMAC-SHA256 (" << iterations << " iterations): "
              << per_run << " ms/derive, " << rate << " M iterations/s ("
              << runs << " runs)\n";
}

void bench_gcm()
{
    constexpr std::size_t size = 1024 * 1024;
    constexpr int runs = 16;
    const textcipher::Bytes key =
        textcipher::random_bytes(textcipher::gcm_key_size(
            textcipher::AeadCipher::aes256_gcm));
    const textcipher::Bytes nonce = textcipher::random_bytes(textcipher::gcm_nonce_size);
    textcipher::Bytes plaintext(size);
    for (std::size_t i = 0; i < size; ++i) {
        plaintext[i] = static_cast<std::uint8_t>(i * 31 + 7);
    }

    textcipher::Sealed sealed;
    sealed = textcipher::encrypt_gcm(textcipher::AeadCipher::aes256_gcm, key,
                                     nonce, plaintext); // warm-up
    Clock::time_point start = Clock::now();
    for (int i = 0; i < runs; ++i) {
        sealed = textcipher::encrypt_gcm(textcipher::AeadCipher::aes256_gcm,
                                         key, nonce, plaintext);
        g_sink += sealed.tag[0];
    }
    double total_ms = to_milliseconds(Clock::now() - start);
    std::cout << std::fixed << std::setprecision(2)
              << "AES-256-GCM encrypt (1 MiB x " << runs << "): " << total_ms
              << " ms, " << (runs * 1.0 / (total_ms / 1000.0)) << " MiB/s\n";

    textcipher::Bytes opened =
        textcipher::decrypt_gcm(textcipher::AeadCipher::aes256_gcm, key, nonce,
                                sealed); // warm-up
    start = Clock::now();
    for (int i = 0; i < runs; ++i) {
        opened = textcipher::decrypt_gcm(textcipher::AeadCipher::aes256_gcm,
                                         key, nonce, sealed);
        account(opened);
    }
    total_ms = to_milliseconds(Clock::now() - start);
    std::cout << "AES-256-GCM decrypt (1 MiB x " << runs << "): " << total_ms
              << " ms, " << (runs * 1.0 / (total_ms / 1000.0)) << " MiB/s\n";
}

void bench_cbc()
{
    constexpr std::size_t size = 1024 * 1024;
    constexpr int runs = 16;
    const textcipher::Bytes key =
        textcipher::random_bytes(textcipher::key_size(
            textcipher::BlockCipher::aes128_cbc));
    const textcipher::Bytes iv = textcipher::random_bytes(textcipher::aes_block_size);
    textcipher::Bytes plaintext(size);
    for (std::size_t i = 0; i < size; ++i) {
        plaintext[i] = static_cast<std::uint8_t>(i * 17 + 3);
    }

    textcipher::Bytes ciphertext = textcipher::encrypt_cbc(
        textcipher::BlockCipher::aes128_cbc, key, iv, plaintext); // warm-up
    Clock::time_point start = Clock::now();
    for (int i = 0; i < runs; ++i) {
        ciphertext = textcipher::encrypt_cbc(textcipher::BlockCipher::aes128_cbc,
                                             key, iv, plaintext);
        account(ciphertext);
    }
    double total_ms = to_milliseconds(Clock::now() - start);
    std::cout << "AES-128-CBC encrypt (1 MiB x " << runs << "): " << total_ms
              << " ms, " << (runs * 1.0 / (total_ms / 1000.0)) << " MiB/s\n";

    textcipher::Bytes opened = textcipher::decrypt_cbc(
        textcipher::BlockCipher::aes128_cbc, key, iv, ciphertext); // warm-up
    start = Clock::now();
    for (int i = 0; i < runs; ++i) {
        opened = textcipher::decrypt_cbc(textcipher::BlockCipher::aes128_cbc,
                                         key, iv, ciphertext);
        account(opened);
    }
    total_ms = to_milliseconds(Clock::now() - start);
    std::cout << "AES-128-CBC decrypt (1 MiB x " << runs << "): " << total_ms
              << " ms, " << (runs * 1.0 / (total_ms / 1000.0)) << " MiB/s\n";
}

} // namespace

int main()
{
    std::cout << "Text-cipher benchmark, runtime " << OpenSSL_version(OPENSSL_VERSION)
              << "\n";
    bench_pbkdf2();
    bench_gcm();
    bench_cbc();
    std::cout << "checksum: " << std::hex << g_sink << "\n";
    return 0;
}
