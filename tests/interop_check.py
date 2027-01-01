#!/usr/bin/env python3
"""Cross-check the CLI and the TCIF container against an independent stack.

Usage: python3 tests/interop_check.py [PATH_TO_CLI]

The script uses Python's hashlib.pbkdf2_hmac for the key derivation and the
third-party 'cryptography' package for AES-256-GCM. It then checks that:

  * a container produced by the CLI decrypts with the Python implementation,
  * a container produced by the Python implementation decrypts with the CLI.

If 'cryptography' is not installed the script prints SKIP and exits 0, so it
can be run on systems without optional dependencies. 'make interop' runs it.
"""

import hashlib
import os
import pathlib
import struct
import subprocess
import sys

ENV_VAR = "TEXT_CIPHER_INTEROP_PASSPHRASE"
PASSPHRASE = b"example-passphrase"
SALT = bytes(range(16))
NONCE = bytes(range(0xA0, 0xAC))
ITERATIONS = 1000
HEADER_SIZE = 44
TAG_SIZE = 16


def build_header(iterations, salt, nonce):
    header = b"TCIF" + bytes([1, 1, 1, 0]) + struct.pack(">I", iterations)
    header += bytes([16, 12, 16, 0]) + salt + nonce
    assert len(header) == HEADER_SIZE
    return header


def derive_key(salt, iterations):
    return hashlib.pbkdf2_hmac("sha256", PASSPHRASE, salt, iterations, 32)


def run_cli(cli, args, input_bytes):
    env = os.environ.copy()
    env[ENV_VAR] = PASSPHRASE.decode()
    result = subprocess.run(
        [cli, *args],
        input=input_bytes,
        capture_output=True,
        env=env,
        check=False,
    )
    if result.returncode != 0:
        raise AssertionError(
            f"CLI {' '.join(args)} failed with {result.returncode}: "
            f"{result.stderr.decode('utf-8', 'replace')}"
        )
    return result.stdout


def main():
    if len(sys.argv) > 1:
        cli = sys.argv[1]
    else:
        cli = str(
            pathlib.Path(__file__).resolve().parent.parent
            / ("text-cipher-cli.exe" if os.name == "nt" else "text-cipher-cli")
        )
    if not pathlib.Path(cli).exists():
        print(f"CLI executable not found: {cli}", file=sys.stderr)
        return 2

    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        print("SKIP: the 'cryptography' package is not installed")
        return 0

    # Direction 1: CLI encrypts, Python decrypts.
    payload = bytes(range(256)) + b"interoperability payload"
    container = run_cli(
        cli,
        ["encrypt", "--passphrase-env", ENV_VAR, "--iterations", "1000"],
        payload,
    )
    assert container[:4] == b"TCIF"
    assert container[4:8] == bytes([1, 1, 1, 0])
    iterations = int.from_bytes(container[8:12], "big")
    salt = container[16:32]
    nonce = container[32:44]
    ciphertext = container[HEADER_SIZE:-TAG_SIZE]
    tag = container[-TAG_SIZE:]
    assert iterations == 1000, iterations
    key = derive_key(salt, iterations)
    aead = AESGCM(key)
    recovered = aead.decrypt(nonce, ciphertext + tag, container[:HEADER_SIZE])
    assert recovered == payload

    # A single flipped tag byte must be rejected by the Python implementation
    # just as it is by the CLI.
    broken = bytearray(container)
    broken[-1] ^= 0x01
    try:
        aead.decrypt(nonce, bytes(broken[HEADER_SIZE:-TAG_SIZE]) + bytes(broken[-TAG_SIZE:]), container[:HEADER_SIZE])
    except InvalidTag:
        pass
    else:
        raise AssertionError("tampered tag was accepted by the Python implementation")

    # Direction 2: Python encrypts, the CLI decrypts.
    header = build_header(ITERATIONS, SALT, NONCE)
    key = derive_key(SALT, ITERATIONS)
    sealed = AESGCM(key).encrypt(NONCE, payload, header)
    python_container = header + sealed
    decrypted = run_cli(cli, ["decrypt", "--passphrase-env", ENV_VAR], python_container)
    assert decrypted == payload

    # The same independently built container decrypts for the empty message.
    empty_container = header + AESGCM(key).encrypt(NONCE, b"", header)
    assert len(empty_container) == HEADER_SIZE + TAG_SIZE
    assert run_cli(cli, ["decrypt", "--passphrase-env", ENV_VAR], empty_container) == b""

    # inspect agrees with Python's reading of the header.
    fields = run_cli(cli, ["inspect"], python_container).decode().splitlines()
    assert "iterations: 1000" in fields
    assert f"salt: {SALT.hex()}" in fields
    assert f"nonce: {NONCE.hex()}" in fields

    print("PASS: CLI and Python/AESGCM interop in both directions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
