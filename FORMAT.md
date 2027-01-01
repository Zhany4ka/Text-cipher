# TCIF container format, version 1

This document describes the binary format produced by
`textcipher::encrypt_container()` and read by
`textcipher::decrypt_container()`. Everything a decryptor needs in order to
derive the key is stored in the container; no other parameters are required.

## Goals

- A single self-describing format for encrypted files and messages.
- Key derivation from a passphrase (PBKDF2-HMAC-SHA256) with a random salt.
- Authenticated encryption (AES-256-GCM) that protects the ciphertext and the
  header fields, including the parameters used for key derivation.
- Strict parsing: unsupported or inconsistent headers are rejected before any
  key derivation work is done.

## Conventions

- All multi-byte integers are unsigned and stored **big-endian**.
- Offsets are in bytes from the start of the container.
- `n` is the plaintext length in bytes (0 or more).

## Container layout

| Offset | Size | Field | Value / meaning |
|-------:|-----:|-------|-----------------|
| 0  | 4  | magic | ASCII `TCIF` (`54 43 49 46`) |
| 4  | 1  | version | `1` |
| 5  | 1  | kdf_id | `1` = PBKDF2-HMAC-SHA256 |
| 6  | 1  | aead_id | `1` = AES-256-GCM |
| 7  | 1  | flags | must be `0` |
| 8  | 4  | iterations | PBKDF2 iteration count, 1 .. 10,000,000 |
| 12 | 1  | salt_length | must be `16` |
| 13 | 1  | nonce_length | must be `12` |
| 14 | 1  | tag_length | must be `16` |
| 15 | 1  | reserved | must be `0` |
| 16 | 16 | salt | random, fresh for every encryption |
| 32 | 12 | nonce | random, fresh for every encryption |
| 44 | n  | ciphertext | AES-256-GCM ciphertext, same length as the plaintext |
| 44+n | 16 | tag | AES-256-GCM authentication tag |

The header is 44 bytes, the tag is 16 bytes, so the smallest valid container
is **60 bytes** (empty plaintext). The total size is always
`44 + plaintext_length + 16` bytes.

There is no file-length field and no padding: the ciphertext length is the
container length minus the fixed header and tag, and GCM keeps ciphertext
length equal to plaintext length.

## Key derivation

```
key = PBKDF2-HMAC-SHA256(password  = UTF-8 bytes of the passphrase,
                         salt      = header[16..32),
                         iterations = header[8..12) as uint32 big-endian,
                         dkLen     = 32)
```

The default iteration count used by the library and the CLI is **600,000**
(OWASP's 2023 recommendation for PBKDF2-HMAC-SHA256). The lower bound is 1 so
that test vectors can use small counts; the CLI prints a warning for counts
below the recommended 600,000. The upper bound of 10,000,000 limits how much
work a hostile container can request.

The derived 32-byte key is zeroized (`OPENSSL_cleanse`) when the operation
returns or throws.

## Authenticated encryption

```
nonce      = header[32..44)
aad        = header[0..44)                  (the complete header)
ciphertext, tag = AES-256-GCM-Encrypt(key, nonce, plaintext, aad)
```

- The nonce is 12 bytes and must be unique for every message encrypted under
  the same key. `encrypt_container()` generates a fresh random salt and
  nonce for every call; `SealOptions` can pin them only for reproducible
  tests and vectors.
- The complete 44-byte header is passed as associated data, so modifying the
  salt, nonce, iteration count, identifiers or any other header byte is
  detected during decryption.
- The 16-byte tag is stored at the end of the container, after the
  ciphertext.

## Decryption procedure

1. Reject containers shorter than 60 bytes.
2. Check the magic, version, KDF and AEAD identifiers, flags, field lengths
   and the reserved byte. Any mismatch raises `FormatError`.
3. Read the iteration count and reject 0 or values above 10,000,000
   (`FormatError`).
4. Split the remaining bytes into ciphertext and the final 16-byte tag.
5. Derive the key with PBKDF2-HMAC-SHA256 using the salt and iteration count
   from the header.
6. Decrypt with AES-256-GCM, using the 44 header bytes as associated data,
   and verify the tag. A mismatch raises `AuthenticationError`; the library
   does not distinguish a wrong passphrase from modified data.
7. Only after successful verification is the plaintext returned.

## Error taxonomy

| Condition | Library exception | CLI exit status |
|-----------|-------------------|-----------------:|
| Structural damage, unsupported identifiers, out-of-range iterations | `FormatError` | 4 |
| Wrong passphrase or modified authenticated bytes | `AuthenticationError` | 3 |
| Invalid caller argument (empty passphrase, bad salt/nonce override, too many iterations when encrypting) | `InvalidArgument` | 1 |
| OpenSSL primitive failure | `CryptoError` | 5 |
| I/O failure | — | 2 |

## ASCII armor

An optional transport encoding wraps the binary container in Base64:

```
-----BEGIN TEXT-CIPHER CONTAINER-----
<standard Base64 alphabet, 64 characters per line>
-----END TEXT-CIPHER CONTAINER-----
```

Every line, including the last, ends with `\n` (LF); decoders also accept
CRLF and blank lines. The Base64 text must be a multiple of four symbols,
padding `=` may only appear in the final one or two positions, and the unused
trailing bits of a padded group must be zero. Decoders reject any non-blank
text after the END marker. Armor does not change the binary container.

## Example

The following 100-byte container was produced independently of this library
(Python `hashlib.pbkdf2_hmac` and `cryptography`'s `AESGCM`) with:

| Parameter | Value |
|-----------|-------|
| passphrase | `example-passphrase` (test value only) |
| salt | `000102030405060708090a0b0c0d0e0f` |
| nonce | `a0a1a2a3a4a5a6a7a8a9aaab` |
| iterations | `1000` |
| plaintext | `Text-cipher container format v1 example\n` (40 bytes) |

Derived key:

```
5e7757f02a3e766aa7d379a61fe4b0d805d7bf3135e29347e1054fe20e91ff9f
```

Header (44 bytes):

```
5443494601010100000003e8100c1000000102030405060708090a0b0c0d0e0f
a0a1a2a3a4a5a6a7a8a9aaab
```

Ciphertext (40 bytes):

```
7a2971ed4304e2e1fbbbb1902e1652eda6be29ff53d61a59304962c34f70744f
4b1180fe23931dd5
```

Tag (16 bytes):

```
9ef244b1a849fcefdf017507afba2f2d
```

Complete container (100 bytes):

```
5443494601010100000003e8100c1000000102030405060708090a0b0c0d0e0f
a0a1a2a3a4a5a6a7a8a9aaab
7a2971ed4304e2e1fbbbb1902e1652eda6be29ff53d61a59304962c34f70744f
4b1180fe23931dd5
9ef244b1a849fcefdf017507afba2f2d
```

With an empty plaintext and the same parameters the container is 60 bytes:

```
5443494601010100000003e8100c1000000102030405060708090a0b0c0d0e0f
a0a1a2a3a4a5a6a7a8a9aaab
1580fc3c0a69d1a00f808788a9c3be9f
```

Both vectors are asserted byte-for-byte in `tests/test_container.cpp`
(`container_matches_independent_reference_vectors`).

## Non-goals and limitations

- No streaming format: the whole container is held in memory by the library.
- No compression, no file names, no timestamps, no key identifiers and no
  multi-recipient support.
- A passphrase cannot be recovered; a wrong passphrase and a damaged
  ciphertext look the same to the caller.
- The format does not attempt to hide the iteration count, salt, nonce or
  ciphertext length.
