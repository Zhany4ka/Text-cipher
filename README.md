# Text Cipher

A small C++17 example using the OpenSSL EVP API. It encrypts a sample string and decrypts it in the same process. Each run generates a fresh key and IV, so the ciphertext changes.

## Build and run

Install a C++ compiler and the OpenSSL development package.

```sh
c++ -std=c++17 -Wall -Wextra Main.cpp -o text-cipher -lcrypto
./text-cipher
```

The program prints ciphertext in hex, then prints `hello world` as the recovered text. A failed OpenSSL operation reports an error and returns a nonzero status.

This example illustrates AES-CBC with a fixed sample message. Use an authenticated mode such as AES-GCM for applications that need to verify ciphertext.
