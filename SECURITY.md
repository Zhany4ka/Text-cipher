# Security policy and threat model

## Scope

This repository is a small C++17 wrapper around OpenSSL's EVP API plus a
documented container format (TCIF v1) and a command-line tool. It is intended
for learning, experiments and small local workflows. It has not been
independently audited.

The format version described here is version 1. Older unreleased states of
the repository do not have a compatibility or security commitment.

## Reporting a problem

Open a GitHub issue with a minimal reproduction and the affected commit. If
the repository offers private vulnerability reporting, prefer that for
anything sensitive. Never include real passphrases, private keys, real
ciphertexts or personal data in an issue; use synthetic values such as
`example.com`, `Alice`, `Bob` and obviously fake passphrases.

There is no guaranteed response time and no bug bounty.

## What the container protects

- **Confidentiality** of the plaintext against someone who can read the
  container but does not know the passphrase.
- **Integrity and authenticity** of the plaintext *and* the complete 44-byte
  header. The header is authenticated as GCM associated data, so the salt,
  nonce, iteration count, algorithm identifiers and field lengths cannot be
  changed without causing an authentication failure.
- **Detection of a wrong passphrase**: decryption returns `AuthenticationError`
  and no plaintext.

## What it does not protect

- **Passphrase strength.** PBKDF2 only slows guessing. A weak passphrase can
  be brute-forced offline from a container. There is no password quality
  check.
- **Metadata.** The container reveals the iteration count, salt, nonce,
  ciphertext length and therefore the exact plaintext length; it does not
  hide file metadata.
- **Compromise of the endpoints.** Malware, a debugger, swap, crash dumps,
  shell history or another process with access to the process memory can
  observe the passphrase or plaintext. Zeroization of the derived key and the
  CLI passphrase buffer is best effort.
- **Environment variables.** The CLI's `--passphrase-env` reads a value that
  remains in the process environment; on many systems it can be read by other
  processes of the same user. Prefer `--passphrase-file` with restrictive
  permissions, and note that a passphrase passed as a command-line argument
  would be visible to all users, which is why there is no such option.
- **Temporary files.** Atomic file output creates a temporary file next to
  the destination (with a random suffix) and renames it after success. While
  the operation runs, the complete output exists in that directory. With
  `--force` on Windows the existing destination is removed before the rename,
  because `rename()` there does not replace existing files; a crash in that
  small window can lose the old file.
- **CBC mode.** `encrypt_cbc()`/`decrypt_cbc()` provide no integrity. A test
  demonstrates that flipping a ciphertext bit changes the plaintext without
  any error. Do not use CBC for new data; the container format uses only
  AES-256-GCM.
- **Nonce reuse.** GCM nonce reuse with the same key breaks confidentiality
  and authenticity. The container generates fresh random salts and nonces for
  every encryption. Raw `encrypt_gcm()` callers are responsible for nonce
  uniqueness; the tests show that reusing a nonce reveals the XOR of two
  plaintexts. `SealOptions` overrides exist only for reproducible tests.
- **Side channels.** No claim of constant-time behaviour beyond what OpenSSL
  provides. Table-driven AES is avoided by using OpenSSL's AES-GCM
  implementation, but timing of parsing, KDF iteration counts and I/O can
  still leak information.
- **Streaming and huge files.** A whole container is held in memory. Inputs
  whose length exceeds OpenSSL's `int`-sized length arguments are rejected
  instead of truncated. There is no streaming API.
- **Other primitives.** The project does not provide signing, asymmetric
  encryption, key exchange, secure deletion, or key storage/HSM integration.
- **Algorithm agility.** TCIF v1 has exactly one KDF (PBKDF2-HMAC-SHA256) and
  one AEAD (AES-256-GCM). Unknown identifiers are rejected rather than
  downgraded.

## Design choices relevant to security

- AES-256-GCM with a 12-byte nonce and a 16-byte tag; the header is
  authenticated as associated data.
- PBKDF2-HMAC-SHA256 with a 16-byte random salt per encryption, a default of
  600,000 iterations (OWASP's 2023 recommendation), a minimum of 1 (for test
  vectors) and a maximum of 10,000,000. The CLI warns below the recommended
  600,000.
- The parser validates magic, version, algorithm identifiers, flags, field
  lengths, the reserved byte and the iteration range before deriving a key.
  Structural damage raises `FormatError`; damage that keeps the structure
  valid but changes authenticated bytes raises `AuthenticationError`.
- Decryption returns plaintext only after the GCM tag is verified. The CLI
  writes output only after the library call succeeded, and file output is
  atomic with respect to failure.
- The derived key and the CLI passphrase buffer are zeroized with
  `OPENSSL_cleanse` on normal return and on exceptions.
- The CLI never accepts the passphrase as an argument.

## Tests that exercise security-relevant behaviour

The unit tests and CLI tests include:

- NIST SP 800-38A AES-CBC vectors and the GCM specification vectors plus NIST
  CAVP AES-GCM vectors for AES-128 and AES-256;
- RFC 7914 PBKDF2-HMAC-SHA256 vectors and additional values cross-checked with
  Python's `hashlib.pbkdf2_hmac`;
- every single-bit flip of a GCM tag, modified ciphertext bytes, modified
  associated data, nonce changes and truncation or extension of the
  ciphertext;
- every single-bit change in the 44-byte container header, every truncation
  length, appended bytes and 300 deterministic random buffers that carry a
  valid magic: only `FormatError` or `AuthenticationError` may be raised;
- a container generated by an independent Python implementation, compared
  byte-for-byte;
- wrong passphrases, a failed decryption keeping an existing output file
  untouched, and armor framing errors;
- the documented CBC malleability and GCM nonce-reuse properties.

## Dependencies

The only cryptographic dependency is OpenSSL's `libcrypto` (EVP, PBKDF2,
RAND, error and crypto APIs present since OpenSSL 1.1.1). Use a maintained,
up-to-date OpenSSL build and monitor its security advisories.
