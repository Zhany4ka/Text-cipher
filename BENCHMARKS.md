# Benchmarks

`make bench` builds `tools/bench.cpp` with the same flags as the library
(`-O2` by default) and prints timings for the operations this project wraps.
The benchmark does a warm-up run, then measures:

- PBKDF2-HMAC-SHA256 with 100,000 iterations and a 32-byte key (five runs);
- AES-256-GCM encryption and decryption of a 1 MiB buffer (16 runs each);
- AES-128-CBC encryption and decryption of a 1 MiB buffer (16 runs each).

A checksum of the outputs is printed so that the measured work cannot be
optimised away. The OpenSSL runtime version is printed as well.

## Sample run

One run on the development machine (x86-64 Windows, Zig 0.15.2 C++ front end,
`-O2`, OpenSSL 3.5.7 runtime):

```
Text-cipher benchmark, runtime OpenSSL 3.5.7 9 Jun 2026
PBKDF2-HMAC-SHA256 (100000 iterations): 73.91 ms/derive, 1.35 M iterations/s (5 runs)
AES-256-GCM encrypt (1 MiB x 16): 12.70 ms, 1259.84 MiB/s
AES-256-GCM decrypt (1 MiB x 16): 14.48 ms, 1104.61 MiB/s
AES-128-CBC encrypt (1 MiB x 16): 39.05 ms, 409.76 MiB/s
AES-128-CBC decrypt (1 MiB x 16): 13.22 ms, 1210.14 MiB/s
checksum: 49aa
```

These numbers are illustrative only. They depend on the CPU and its AES
acceleration, the compiler, the optimisation level and the OpenSSL build. Run
the benchmark on your own target before drawing conclusions.

## How to read the numbers

- Key derivation dominates the cost of encrypting a small file. With
  1.35 million iterations per second, the default 600,000 iterations cost
  roughly 0.44 seconds per encryption or decryption on that machine. That
  is intentional: the work is what slows down offline guessing of the
  passphrase. The CLI's low-iteration warning exists because lowering the
  count weakens that protection.
- Once the key exists, AES-GCM processes about a gigabyte per second on the
  same machine, so the 16-byte ciphertext overhead and the authentication
  tag are cheap relative to the key derivation.
- CBC is included for comparison only; it is not authenticated and is not
  used by the container format.
