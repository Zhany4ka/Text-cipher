#!/usr/bin/env python3
"""End-to-end tests for the text-cipher-cli executable.

Usage: python3 tests/test_cli.py [PATH_TO_CLI]

The tests only need Python's standard library; the CLI is driven through
subprocesses and binary stdin/stdout pipes.
"""

import os
import pathlib
import subprocess
import sys
import tempfile
import traceback

ENV_VAR = "TEXT_CIPHER_TEST_PASSPHRASE"
PASSPHRASE = "correct horse battery staple"
PASS_ARGS = ["--passphrase-env", ENV_VAR]
HEADER_SIZE = 44
TAG_SIZE = 16
MIN_CONTAINER_SIZE = HEADER_SIZE + TAG_SIZE


def run(cli, args, *, input_bytes=None, passphrase=PASSPHRASE, env_override=None):
    env = os.environ.copy()
    env.pop(ENV_VAR, None)
    if passphrase is not None:
        env[ENV_VAR] = passphrase
    if env_override:
        env.update(env_override)
    return subprocess.run(
        [cli, *args],
        input=input_bytes,
        capture_output=True,
        env=env,
        check=False,
    )


def encrypt_bytes(cli, payload, *, iterations=5, extra=()):
    result = run(
        cli,
        ["encrypt", *PASS_ARGS, "--iterations", str(iterations), *extra],
        input_bytes=payload,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")
    return result.stdout


def check_header(container, *, iterations):
    assert container[:4] == b"TCIF", f"bad magic {container[:4]!r}"
    assert container[4] == 1, "version"
    assert container[5] == 1, "KDF id"
    assert container[6] == 1, "AEAD id"
    assert container[7] == 0, "flags"
    assert int.from_bytes(container[8:12], "big") == iterations, "iterations"
    assert container[12] == 16, "salt length"
    assert container[13] == 12, "nonce length"
    assert container[14] == 16, "tag length"
    assert container[15] == 0, "reserved"


def test_roundtrip_binary_through_stdin_and_stdout(cli):
    payload = bytes(range(256)) * 3
    encrypted = run(
        cli,
        ["encrypt", *PASS_ARGS, "--iterations", "10"],
        input_bytes=payload,
    )
    assert encrypted.returncode == 0, encrypted.stderr
    assert encrypted.stdout[:4] == b"TCIF"
    assert len(encrypted.stdout) == HEADER_SIZE + len(payload) + TAG_SIZE
    # A low iteration count produces a warning on stderr, never on stdout.
    assert b"warning" in encrypted.stderr.lower()
    check_header(encrypted.stdout, iterations=10)

    decrypted = run(cli, ["decrypt", *PASS_ARGS], input_bytes=encrypted.stdout)
    assert decrypted.returncode == 0, decrypted.stderr
    assert decrypted.stdout == payload
    assert decrypted.stderr == b""


def test_roundtrip_through_files(cli):
    payload = os.urandom(0) + b"file payload\x00\xff" * 7
    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        plain_path = root / "plain.bin"
        container_path = root / "data.tcif"
        recovered_path = root / "recovered.bin"
        plain_path.write_bytes(payload)

        encrypted = run(
            cli,
            [
                "encrypt",
                *PASS_ARGS,
                "--iterations",
                "4",
                "--input",
                str(plain_path),
                "--output",
                str(container_path),
            ],
        )
        assert encrypted.returncode == 0, encrypted.stderr
        assert encrypted.stdout == b"", "encrypt must not write data to stdout"
        assert container_path.read_bytes()[:4] == b"TCIF"

        decrypted = run(
            cli,
            [
                "decrypt",
                *PASS_ARGS,
                "-i",
                str(container_path),
                "-o",
                str(recovered_path),
            ],
        )
        assert decrypted.returncode == 0, decrypted.stderr
        assert decrypted.stdout == b""
        assert recovered_path.read_bytes() == payload


def test_empty_plaintext_roundtrip(cli):
    container = encrypt_bytes(cli, b"", iterations=3)
    assert len(container) == MIN_CONTAINER_SIZE
    result = run(cli, ["decrypt", *PASS_ARGS], input_bytes=container)
    assert result.returncode == 0, result.stderr
    assert result.stdout == b""


def test_passphrase_file_and_crlf_handling(cli):
    payload = b"passphrase file payload"
    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        lf_file = root / "passphrase.txt"
        crlf_file = root / "passphrase-crlf.txt"
        lf_file.write_bytes((PASSPHRASE + "\n").encode())
        crlf_file.write_bytes((PASSPHRASE + "\r\n").encode())

        encrypted = run(
            cli,
            [
                "encrypt",
                "--passphrase-file",
                str(lf_file),
                "--iterations",
                "3",
            ],
            input_bytes=payload,
            passphrase=None,
        )
        assert encrypted.returncode == 0, encrypted.stderr

        # The CRLF file yields the same passphrase (one trailing CR is
        # stripped), and the environment form works with it too.
        by_file = run(
            cli,
            ["decrypt", "--passphrase-file", str(crlf_file)],
            input_bytes=encrypted.stdout,
            passphrase=None,
        )
        assert by_file.returncode == 0, by_file.stderr
        assert by_file.stdout == payload

        by_env = run(
            cli, ["decrypt", *PASS_ARGS], input_bytes=encrypted.stdout
        )
        assert by_env.returncode == 0, by_env.stderr
        assert by_env.stdout == payload


def test_wrong_passphrase_fails_closed(cli):
    container = encrypt_bytes(cli, b"top secret", iterations=3)
    result = run(
        cli, ["decrypt", *PASS_ARGS], input_bytes=container, passphrase="wrong"
    )
    assert result.returncode == 3, (result.returncode, result.stderr)
    assert result.stdout == b"", "no plaintext may be written on failure"
    assert b"authentication" in result.stderr.lower()


def test_tampering_is_detected(cli):
    container = encrypt_bytes(cli, b"top secret payload", iterations=3)
    targets = {
        "ciphertext": 44,
        "last ciphertext byte": 44 + len(b"top secret payload") - 1,
        "tag": len(container) - 1,
        "salt": 16,
        "nonce": 32,
    }
    for name, index in targets.items():
        tampered = bytearray(container)
        tampered[index] ^= 0x01
        result = run(
            cli, ["decrypt", *PASS_ARGS], input_bytes=bytes(tampered)
        )
        assert result.returncode == 3, (name, result.returncode, result.stderr)
        assert result.stdout == b"", name

    # Changing the iteration count keeps the header structurally valid, so
    # this is an authentication failure (different derived key), not a format
    # error.
    tampered = bytearray(container)
    tampered[11] = 4
    result = run(cli, ["decrypt", *PASS_ARGS], input_bytes=bytes(tampered))
    assert result.returncode == 3, result.stderr

    # Appending a byte shifts the tag and must fail authentication.
    result = run(
        cli, ["decrypt", *PASS_ARGS], input_bytes=container + b"\x00"
    )
    assert result.returncode == 3, result.stderr
    assert result.stdout == b""


def test_malformed_containers_exit_with_format_error(cli):
    container = bytearray(encrypt_bytes(cli, b"payload", iterations=3))
    cases = []
    bad = bytearray(container)
    bad[0] = ord("X")
    cases.append(("magic", bytes(bad)))
    bad = bytearray(container)
    bad[4] = 2
    cases.append(("version", bytes(bad)))
    bad = bytearray(container)
    bad[5] = 9
    cases.append(("kdf id", bytes(bad)))
    bad = bytearray(container)
    bad[6] = 9
    cases.append(("aead id", bytes(bad)))
    bad = bytearray(container)
    bad[7] = 1
    cases.append(("flags", bytes(bad)))
    bad = bytearray(container)
    bad[12] = 15
    cases.append(("salt length", bytes(bad)))
    bad = bytearray(container)
    bad[15] = 1
    cases.append(("reserved", bytes(bad)))
    bad = bytearray(container)
    bad[8:12] = b"\x00\x00\x00\x00"
    cases.append(("zero iterations", bytes(bad)))
    bad = bytearray(container)
    bad[8:12] = (10_000_001).to_bytes(4, "big")
    cases.append(("too many iterations", bytes(bad)))
    cases.append(("empty input", b""))
    cases.append(("short input", bytes(container[:59])))
    cases.append(("four-byte magic only", b"TCIF"))

    for name, payload in cases:
        result = run(cli, ["decrypt", *PASS_ARGS], input_bytes=payload)
        assert result.returncode == 4, (name, result.returncode, result.stderr)
        assert result.stdout == b"", name
        assert result.stderr != b"", name


def test_passphrase_source_must_be_present_and_unique(cli):
    container = encrypt_bytes(cli, b"x", iterations=3)

    missing = run(cli, ["decrypt"], input_bytes=container, passphrase=None)
    assert missing.returncode == 1, missing.returncode
    assert b"passphrase" in missing.stderr.lower()

    unset = run(
        cli,
        ["decrypt", "--passphrase-env", "TEXT_CIPHER_DOES_NOT_EXIST_ANYWHERE"],
        input_bytes=container,
        passphrase=None,
    )
    assert unset.returncode == 1, unset.returncode

    empty = run(cli, ["decrypt", *PASS_ARGS], input_bytes=container, passphrase="")
    assert empty.returncode == 1, empty.returncode

    with tempfile.TemporaryDirectory() as directory:
        passphrase_file = pathlib.Path(directory) / "pass.txt"
        passphrase_file.write_text(PASSPHRASE + "\n", encoding="utf-8")
        both = run(
            cli,
            [
                "decrypt",
                *PASS_ARGS,
                "--passphrase-file",
                str(passphrase_file),
            ],
            input_bytes=container,
        )
        assert both.returncode == 1, both.returncode


def test_option_validation(cli):
    payload = b"data"
    for iterations in ["0", "10000001", "-1", "abc", ""]:
        result = run(
            cli,
            ["encrypt", *PASS_ARGS, "--iterations", iterations],
            input_bytes=payload,
        )
        assert result.returncode == 1, (iterations, result.returncode, result.stderr)
        assert result.stdout == b""

    result = run(
        cli,
        ["encrypt", *PASS_ARGS, "--iterations"],
        input_bytes=payload,
    )
    assert result.returncode == 1, result.returncode

    result = run(cli, ["decrypt", *PASS_ARGS, "--iterations", "5"], input_bytes=b"")
    assert result.returncode == 1, result.returncode

    result = run(cli, ["encrypt", *PASS_ARGS, "--bogus"], input_bytes=payload)
    assert result.returncode == 1, result.returncode

    result = run(cli, ["frobnicate", *PASS_ARGS], input_bytes=payload)
    assert result.returncode == 1, result.returncode

    result = run(cli, ["encrypt", *PASS_ARGS, "unexpected"], input_bytes=payload)
    assert result.returncode == 1, result.returncode

    result = run(cli, ["encrypt", *PASS_ARGS, "-i"], input_bytes=payload)
    assert result.returncode == 1, result.returncode


def test_help_version_and_selftest(cli):
    for argument in ["--help", "-h", "help"]:
        result = run(cli, [argument], passphrase=None)
        assert result.returncode == 0, (argument, result.returncode)
        assert b"Usage:" in result.stdout
        assert b"Exit codes:" in result.stdout

    for argument in ["version", "--version", "-V"]:
        result = run(cli, [argument], passphrase=None)
        assert result.returncode == 0, argument
        assert result.stdout.startswith(b"text-cipher ")

    result = run(cli, ["selftest"], passphrase=None)
    assert result.returncode == 0, result.stderr
    assert b"checks passed" in result.stdout
    assert b"failed" not in result.stdout


def test_missing_input_file_is_an_io_error(cli):
    with tempfile.TemporaryDirectory() as directory:
        missing = pathlib.Path(directory) / "does-not-exist.bin"
        result = run(
            cli,
            ["encrypt", *PASS_ARGS, "--iterations", "3", "-i", str(missing)],
        )
        assert result.returncode == 2, (result.returncode, result.stderr)
        assert b"cannot open input file" in result.stderr

        result = run(
            cli,
            [
                "encrypt",
                "--iterations",
                "3",
                "--passphrase-file",
                str(missing),
            ],
            input_bytes=b"x",
            passphrase=None,
        )
        assert result.returncode == 2, (result.returncode, result.stderr)

        empty_passphrase_file = pathlib.Path(directory) / "empty.txt"
        empty_passphrase_file.write_bytes(b"")
        result = run(
            cli,
            [
                "encrypt",
                "--passphrase-file",
                str(empty_passphrase_file),
                "--iterations",
                "3",
            ],
            input_bytes=b"x",
            passphrase=None,
        )
        assert result.returncode == 1, (result.returncode, result.stderr)


def test_iterations_are_stored_and_decrypt_uses_them(cli):
    container = encrypt_bytes(cli, b"iteration check", iterations=7)
    check_header(container, iterations=7)
    # No --iterations flag here: the header value must be used.
    result = run(cli, ["decrypt", *PASS_ARGS], input_bytes=container)
    assert result.returncode == 0, result.stderr
    assert result.stdout == b"iteration check"


def test_iteration_warning_tracks_the_recommended_default(cli):
    below = run(
        cli,
        ["encrypt", *PASS_ARGS, "--iterations", "599999"],
        input_bytes=b"x",
    )
    assert below.returncode == 0, below.stderr
    assert b"warning" in below.stderr.lower()
    assert b"600000" in below.stderr

    at_default = run(cli, ["encrypt", *PASS_ARGS], input_bytes=b"x")
    assert at_default.returncode == 0, at_default.stderr
    assert b"warning" not in at_default.stderr.lower()


def test_existing_output_requires_force(cli):
    payload = b"new content"
    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        output = root / "existing.bin"
        output.write_bytes(b"pre-existing content")

        refused = run(
            cli,
            [
                "encrypt",
                *PASS_ARGS,
                "--iterations",
                "3",
                "-o",
                str(output),
            ],
            input_bytes=payload,
        )
        assert refused.returncode == 1, (refused.returncode, refused.stderr)
        assert b"already exists" in refused.stderr
        assert b"--force" in refused.stderr
        assert output.read_bytes() == b"pre-existing content"

        forced = run(
            cli,
            [
                "encrypt",
                *PASS_ARGS,
                "--iterations",
                "3",
                "--force",
                "-o",
                str(output),
            ],
            input_bytes=payload,
        )
        assert forced.returncode == 0, forced.stderr
        container = output.read_bytes()
        assert container[:4] == b"TCIF"

        # decrypt without --force must also refuse to replace an existing file
        recovered = root / "recovered.bin"
        recovered.write_bytes(b"keep me")
        refused_decrypt = run(
            cli,
            ["decrypt", *PASS_ARGS, "-i", str(output), "-o", str(recovered)],
        )
        assert refused_decrypt.returncode == 1, refused_decrypt.stderr
        assert recovered.read_bytes() == b"keep me"

        # stdout output is never subject to the overwrite check
        to_stdout = run(cli, ["decrypt", *PASS_ARGS], input_bytes=container)
        assert to_stdout.returncode == 0, to_stdout.stderr
        assert to_stdout.stdout == payload


def test_failed_operation_leaves_existing_output_untouched(cli):
    container = encrypt_bytes(cli, b"secret payload", iterations=3)
    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        output = root / "output.bin"
        output.write_bytes(b"original content")

        failed = run(
            cli,
            [
                "decrypt",
                *PASS_ARGS,
                "--force",
                "-o",
                str(output),
            ],
            input_bytes=container,
            passphrase="wrong",
        )
        assert failed.returncode == 3, (failed.returncode, failed.stderr)
        assert output.read_bytes() == b"original content"
        assert [path.name for path in root.iterdir()] == ["output.bin"]

        succeeded = run(
            cli,
            [
                "decrypt",
                *PASS_ARGS,
                "--force",
                "-o",
                str(output),
            ],
            input_bytes=container,
        )
        assert succeeded.returncode == 0, succeeded.stderr
        assert output.read_bytes() == b"secret payload"
        assert [path.name for path in root.iterdir()] == ["output.bin"]

        # A brand-new file appears without --force and without leftovers.
        fresh = root / "fresh.tcif"
        created = run(
            cli,
            [
                "encrypt",
                *PASS_ARGS,
                "--iterations",
                "3",
                "-o",
                str(fresh),
            ],
            input_bytes=b"fresh",
        )
        assert created.returncode == 0, created.stderr
        assert fresh.read_bytes()[:4] == b"TCIF"
        assert sorted(path.name for path in root.iterdir()) == [
            "fresh.tcif",
            "output.bin",
        ]


def test_armored_output_round_trips_and_autodetects(cli):
    payload = bytes(range(96)) + b"armored payload"
    encrypted = run(
        cli,
        ["encrypt", *PASS_ARGS, "--iterations", "3", "--armor"],
        input_bytes=payload,
    )
    assert encrypted.returncode == 0, encrypted.stderr
    text = encrypted.stdout
    begin = b"-----BEGIN TEXT-CIPHER CONTAINER-----"
    end = b"-----END TEXT-CIPHER CONTAINER-----"
    assert text.startswith(begin + b"\n")
    assert text.endswith(end + b"\n")
    assert b"\x00" not in text

    body_text = text[len(begin) + 1 : -(len(end) + 1)]
    assert body_text.endswith(b"\n")
    body = body_text[:-1].split(b"\n")
    assert len(body) >= 2
    for line in body[:-1]:
        assert len(line) == 64, len(line)
    assert 0 < len(body[-1]) <= 64
    for line in body:
        assert len(line) % 4 == 0

    decrypted = run(cli, ["decrypt", *PASS_ARGS], input_bytes=text)
    assert decrypted.returncode == 0, decrypted.stderr
    assert decrypted.stdout == payload

    # CRLF line endings and leading whitespace are accepted.
    crlf = b"\n  " + text.replace(b"\n", b"\r\n")
    from_crlf = run(cli, ["decrypt", *PASS_ARGS], input_bytes=crlf)
    assert from_crlf.returncode == 0, from_crlf.stderr
    assert from_crlf.stdout == payload

    # Missing END marker is a format error.
    missing_end = text.replace(end, b"")
    result = run(cli, ["decrypt", *PASS_ARGS], input_bytes=missing_end)
    assert result.returncode == 4, (result.returncode, result.stderr)
    assert result.stdout == b""

    # Invalid Base64 in the body is a format error.
    lines = text.split(b"\n")
    lines[1] = b"!" + lines[1][1:]
    result = run(cli, ["decrypt", *PASS_ARGS], input_bytes=b"\n".join(lines))
    assert result.returncode == 4, (result.returncode, result.stderr)
    assert result.stdout == b""

    # Changing a Base64 character changes the decoded container, which must
    # then fail either structural or authentication checks.
    lines = text.split(b"\n")
    replacement = b"A" if lines[1][:1] != b"A" else b"B"
    lines[1] = replacement + lines[1][1:]
    result = run(cli, ["decrypt", *PASS_ARGS], input_bytes=b"\n".join(lines))
    assert result.returncode in (3, 4), (result.returncode, result.stderr)
    assert result.stdout == b""

    # --armor is an encrypt-only option.
    result = run(cli, ["decrypt", *PASS_ARGS, "--armor"], input_bytes=text)
    assert result.returncode == 1, result.returncode


def test_inspect_prints_public_header_without_a_passphrase(cli):
    payload = b"inspect me" * 3
    encrypted = run(
        cli,
        ["encrypt", *PASS_ARGS, "--iterations", "9"],
        input_bytes=payload,
    )
    assert encrypted.returncode == 0, encrypted.stderr
    container = encrypted.stdout
    salt_hex = container[16:32].hex()
    nonce_hex = container[32:44].hex()

    inspected = run(cli, ["inspect"], input_bytes=container, passphrase=None)
    assert inspected.returncode == 0, inspected.stderr
    lines = inspected.stdout.decode().splitlines()
    assert lines[0] == "format: TCIF version 1"
    assert "kdf: PBKDF2-HMAC-SHA256" in lines
    assert "aead: AES-256-GCM" in lines
    assert "iterations: 9" in lines
    assert f"salt: {salt_hex}" in lines
    assert f"nonce: {nonce_hex}" in lines
    assert f"ciphertext: {len(payload)} bytes" in lines
    assert "tag: 16 bytes" in lines

    # Armored input is recognised and dearmored before inspection.
    armored = run(
        cli,
        ["encrypt", *PASS_ARGS, "--iterations", "9", "--armor"],
        input_bytes=payload,
    )
    assert armored.returncode == 0, armored.stderr
    inspected_armor = run(
        cli, ["inspect"], input_bytes=armored.stdout, passphrase=None
    )
    assert inspected_armor.returncode == 0, inspected_armor.stderr
    # The armored form is a second, independently salted encryption, so its
    # fields are checked individually rather than against the first output.
    armor_lines = inspected_armor.stdout.decode().splitlines()
    assert armor_lines[0] == "format: TCIF version 1"
    assert "iterations: 9" in armor_lines
    assert f"ciphertext: {len(payload)} bytes" in armor_lines
    assert "tag: 16 bytes" in armor_lines
    assert len([line for line in armor_lines if line.startswith("salt: ")][0]) == len("salt: ") + 32
    assert len([line for line in armor_lines if line.startswith("nonce: ")][0]) == len("nonce: ") + 24

    # Only encrypt accepts the encryption-only options.
    assert run(
        cli, ["inspect", "--iterations", "5"], input_bytes=container, passphrase=None
    ).returncode == 1
    assert run(
        cli, ["inspect", "--armor"], input_bytes=container, passphrase=None
    ).returncode == 1

    # Structural damage is a format error; I/O problems are reported as such.
    bad = bytearray(container)
    bad[0] = ord("X")
    result = run(cli, ["inspect"], input_bytes=bytes(bad), passphrase=None)
    assert result.returncode == 4, (result.returncode, result.stderr)
    assert result.stdout == b""

    with tempfile.TemporaryDirectory() as directory:
        missing = pathlib.Path(directory) / "missing.tcif"
        result = run(
            cli, ["inspect", "-i", str(missing)], passphrase=None
        )
        assert result.returncode == 2, (result.returncode, result.stderr)


def test_default_iterations_and_randomised_containers(cli):
    payload = b"default options"
    first = run(cli, ["encrypt", *PASS_ARGS], input_bytes=payload)
    assert first.returncode == 0, first.stderr
    check_header(first.stdout, iterations=600_000)
    assert b"warning" not in first.stderr.lower()

    second = run(cli, ["encrypt", *PASS_ARGS], input_bytes=payload)
    assert second.returncode == 0, second.stderr
    assert first.stdout != second.stdout, "fresh salt and nonce per encryption"
    assert first.stdout[16:32] != second.stdout[16:32], "salt must differ"
    assert first.stdout[32:44] != second.stdout[32:44], "nonce must differ"

    result = run(cli, ["decrypt", *PASS_ARGS], input_bytes=first.stdout)
    assert result.returncode == 0, result.stderr
    assert result.stdout == payload


TESTS = [
    value
    for name, value in sorted(globals().items())
    if name.startswith("test_") and callable(value)
]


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

    failed = 0
    for test in TESTS:
        try:
            test(cli)
            print(f"ok   {test.__name__}")
        except Exception:  # noqa: BLE001 - report every failure, keep going
            failed += 1
            print(f"FAIL {test.__name__}")
            traceback.print_exc()
    print(f"{'PASS' if failed == 0 else 'FAIL'}: {len(TESTS) - failed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
