# Text Cipher

A small C++17 toolkit for symmetric encryption with OpenSSL's EVP API. It
started as a single-file AES-128-CBC demonstration and has grown into a
library, a command-line tool and a documented encrypted file format.

The project is meant for learning and for small local tools. It uses OpenSSL
for every cryptographic primitive and implements only the surrounding
plumbing: argument validation, password-based key derivation, an authenticated
container format, encoding helpers and tests.

## What is here

| Path | Contents |
|------|----------|
| `include/textcipher/` | public headers |
| `src/` | library implementation |
| `Main.cpp` | the original demo: encrypts and decrypts `hello world` with a random AES-128-CBC key and IV |
| `tools/cli.cpp` | the `text-cipher-cli` command-line tool |
| `tests/` | C++ unit tests and Python end-to-end tests for the CLI |
| `FORMAT.md` | byte-level specification of the TCIF container format |
| `SECURITY.md` | threat model, limitations and reporting guidance |
| `Makefile` | build and test rules |

### Library modules

| Header | Purpose |
|--------|---------|
| `textcipher/types.hpp` | `Bytes` alias and the exception hierarchy (`Error`, `InvalidArgument`, `AuthenticationError`, `FormatError`, `CryptoError`) |
| `textcipher/hex.hpp` | lower-case hex encoding and strict decoding |
| `textcipher/base64.hpp` | RFC 4648 Base64 with optional line wrapping and strict decoding |
| `textcipher/random.hpp` | `random_bytes()` backed by `RAND_bytes()` |
| `textcipher/aes.hpp` | AES-128/256-CBC with PKCS#7 padding and AES-128/256-GCM with a 12-byte nonce and 16-byte tag |
| `textcipher/kdf.hpp` | PBKDF2-HMAC-SHA256 with documented bounds |
| `textcipher/container.hpp` | TCIF container encryption, decryption and `inspect_container()` |
| `textcipher/armor.hpp` | BEGIN/END ASCII armor for containers |

## Security notes

- **Prefer AES-GCM.** `encrypt_gcm()`/`decrypt_gcm()` and the container
  format are authenticated: modified ciphertext, tag, nonce, associated data
  or header is rejected. AES-CBC in `aes.hpp` is provided for study and for
  interoperability; it detects bad padding but not tampering, as the test
  `cbc_without_integrity_protection_is_malleable` demonstrates.
- **Never reuse a GCM nonce with the same key.** The container draws a fresh
  random 12-byte nonce and 16-byte salt for every encryption. Nonce reuse
  reveals the XOR of plaintexts (`gcm_nonce_reuse_exposes_the_xor_of_two_plaintexts`).
- **Passphrases go through PBKDF2-HMAC-SHA256**, 600,000 iterations by
  default. This slows down guessing; it does not make a weak passphrase
  strong. The iteration count stored in a container is authenticated, and a
  malicious header cannot request more than 10,000,000 iterations.
- **Passphrase transport.** The CLI accepts the passphrase through an
  environment variable or a file. Environment variables are visible to other
  processes of the same user on many systems, and command-line arguments would
  be visible to every user, so the CLI deliberately has no `--passphrase`
  option. Prefer `--passphrase-file` with a file readable only by you.
- **No claim of side-channel resistance or formal audit.** The code delegates
  to OpenSSL, but the wrapper, the format and the tests have not been
  independently reviewed.
- **Bounded memory.** Containers are processed in memory. A file larger than
  available memory cannot be encrypted, and inputs whose length does not fit
  OpenSSL's `int`-sized length arguments are rejected with `InvalidArgument`.
- The derived key and the CLI's passphrase buffer are zeroized with
  `OPENSSL_cleanse` on return and on exceptions. Copies made elsewhere (for
  example by a shell or an editor) are outside the library's control.

See [SECURITY.md](SECURITY.md) for the full threat model.

## Requirements

- A C++17 compiler and standard library.
- OpenSSL 1.1.1 or newer with the EVP, PBKDF2, RAND and crypto headers
  (`libcrypto` only; `libssl` is not needed).
- Python 3.8 or newer for the CLI end-to-end tests (the library itself does
  not need Python).

## Build

```sh
make            # text-cipher (demo) and text-cipher-cli
make demo       # only the demo
make cli        # only the CLI
make test       # C++ unit tests and Python CLI tests
make clean
```

The build uses `c++` and `-lcrypto` by default. Override the variables to use
a different toolchain or a non-system OpenSSL:

```sh
make CXX=cc \
     CPPFLAGS=-I/opt/openssl/include \
     LDLIBS='-L/opt/openssl/lib -lcrypto' \
     PYTHON=python3 \
     test
```

On Windows the Makefile adds the `.exe` suffix and uses `python` by default.
With Zig, for example:

```sh
make CXX='zig c++' \
     CPPFLAGS=-I<openssl-include> \
     LDLIBS=<path-to-libcrypto> \
     test
```

## Command-line usage

```sh
# Encrypt a file; the passphrase is read from an environment variable.
TEXT_CIPHER_PASSPHRASE='example passphrase' \
    ./text-cipher-cli encrypt --passphrase-env TEXT_CIPHER_PASSPHRASE \
    -i report.txt -o report.tcif

# Decrypt it again.
TEXT_CIPHER_PASSPHRASE='example passphrase' \
    ./text-cipher-cli decrypt --passphrase-env TEXT_CIPHER_PASSPHRASE \
    -i report.tcif -o report.out.txt

# Passphrase from the first line of a file (trailing LF or CRLF is stripped).
./text-cipher-cli encrypt --passphrase-file ~/.config/text-cipher/pass.txt \
    -i report.txt -o report.tcif
./text-cipher-cli decrypt --passphrase-file ~/.config/text-cipher/pass.txt \
    -i report.tcif -o report.out.txt

# stdin/stdout are used when -i/-o are omitted or are "-".
echo 'short message' | ./text-cipher-cli encrypt --iterations 600000 \
    --passphrase-env TEXT_CIPHER_PASSPHRASE > message.tcif

# ASCII armor for mail or chat.
./text-cipher-cli encrypt --armor --passphrase-file pass.txt \
    -i report.txt -o report.asc
./text-cipher-cli decrypt --passphrase-file pass.txt \
    -i report.asc -o report.out.txt      # armor is detected automatically

# Print the public header fields without the passphrase.
./text-cipher-cli inspect -i report.tcif

# Run the built-in known-answer checks.
./text-cipher-cli selftest
./text-cipher-cli version
./text-cipher-cli --help
```

`encrypt` options:

| Option | Meaning |
|--------|---------|
| `-i, --input PATH` | input file, default stdin (`-` also means stdin) |
| `-o, --output PATH` | output file, default stdout (`-` also means stdout) |
| `-p, --passphrase-env VAR` | read the passphrase from environment variable `VAR` |
| `--passphrase-file PATH` | read the passphrase from the first line of `PATH` |
| `--iterations N` | PBKDF2 iteration count, 1..10,000,000, default 600,000; counts below the recommended default print a warning |
| `--armor` | write ASCII-armored output |
| `-f, --force` | allow overwriting an existing output file |

`decrypt`, `inspect`, `selftest`, `version` and `help` share the input,
passphrase and force options where they apply. Exactly one passphrase source
is required for `encrypt` and `decrypt`; `inspect`, `selftest`, `version` and
`help` need none.

### Exit status

| Status | Meaning |
|-------:|---------|
| 0 | success |
| 1 | usage error: unknown command or option, missing value, missing/invalid passphrase source, output file exists without `--force` |
| 2 | I/O error: cannot read input or passphrase file, cannot write output |
| 3 | authentication failure: wrong passphrase or modified data |
| 4 | malformed container or armor |
| 5 | other library failure (for example an OpenSSL error) |

Output files are written to a temporary file next to the destination and
renamed into place only after the operation succeeds. A failed decryption
therefore leaves an existing destination untouched and leaves no partial
plaintext behind.

`--iterations` is accepted only by `encrypt`; `decrypt` always uses the count
stored in the container. `--armor` is accepted only by `encrypt`; `decrypt`
and `inspect` detect armored input automatically.

## Library example

```cpp
#include "textcipher/container.hpp"
#include "textcipher/aes.hpp"
#include "textcipher/hex.hpp"
#include "textcipher/random.hpp"

#include <iostream>

int main()
{
    const textcipher::Bytes message{'h', 'e', 'l', 'l', 'o'};

    // Authenticated container with a passphrase.
    const textcipher::Bytes container =
        textcipher::encrypt_container(message, "example passphrase");
    const textcipher::Bytes recovered =
        textcipher::decrypt_container(container, "example passphrase");

    // Raw AES-256-GCM with caller-supplied key and nonce.
    const textcipher::Bytes key = textcipher::random_bytes(32);
    const textcipher::Bytes nonce = textcipher::random_bytes(12);
    const textcipher::Sealed sealed = textcipher::encrypt_gcm(
        textcipher::AeadCipher::aes256_gcm, key, nonce, message, {});
    const textcipher::Bytes opened = textcipher::decrypt_gcm(
        textcipher::AeadCipher::aes256_gcm, key, nonce, sealed, {});

    std::cout << textcipher::to_hex(container) << '\n';
    std::cout << textcipher::to_hex(sealed.tag.data(), sealed.tag.size()) << '\n';
    return recovered == message && opened == message ? 0 : 1;
}
```

The container format and its two independently generated reference vectors are
specified in [FORMAT.md](FORMAT.md).

## Tests

```sh
make test
```

runs:

1. the C++ unit test binary, which self-registers test cases and prints
   `ok <name>` for each passing test and a `PASS: N passed, M failed` summary.
   It covers hex/Base64 codecs, NIST SP 800-38A AES-CBC vectors, the GCM
   specification vectors and NIST CAVP AES-GCM vectors, RFC 7914 PBKDF2
   vectors, container layout and error handling, tamper detection, tag and
   header mutations, truncations, random containers, property-based round
   trips and consistency with an independent reference implementation;
2. `tests/test_cli.py`, which drives the built CLI through binary
   subprocesses: round trips through stdin/stdout and files, passphrase
   sources, armor, `inspect`, overwrite and atomic-output behaviour, exit
   codes, malformed inputs and `selftest`.

## Verification notes

The library and CLI in this repository were built on Windows with Zig
0.15.2's C++ front end (libc++, C++17, `-Wall -Wextra -Wpedantic`) linking
OpenSSL 3.5.7's `libcrypto` through the OpenSSL 1.1.1-compatible public
headers. The C++ unit tests and the Python CLI tests pass in that
configuration. Only the stable EVP, PBKDF2, RAND, error and version APIs
present since OpenSSL 1.1.1 are used, so other 1.1.1+ builds are expected to
work; they were not run here. The Makefile has no Windows-specific commands
except the `.exe` suffix and the choice of `python`.

This project has not been audited. For production systems, prefer a
maintained, reviewed library or tool for the task at hand.
