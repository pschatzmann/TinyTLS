# Testing and fuzzing

## Dependencies

The library itself has no dependencies. The tests need:

| Dependency | Version | Used for |
|------------|---------|----------|
| C++ compiler (GCC or Clang) | C++11 | building the tests |
| CMake, including CTest | 3.14 or later | build and test runner |
| Build tool (Make or Ninja) | any | called by CMake |
| `openssl` command | 3.0 or later | reference TLS 1.3 server, test certificates and signatures |
| POSIX system with `sh` | | the end-to-end tests use `fork()` and BSD sockets |

Only the command line tool of OpenSSL is needed, not its development headers. No
test framework has to be installed; `tests/test_main.h` contains a small one.

**Debian, Ubuntu, Raspberry Pi OS**

```bash
sudo apt update
sudo apt install build-essential cmake openssl
```

**Fedora**

```bash
sudo dnf install gcc-c++ make cmake openssl
```

**Arch Linux**

```bash
sudo pacman -S --needed base-devel cmake openssl
```

**macOS** (with [Homebrew](https://brew.sh))

```bash
xcode-select --install
brew install cmake openssl@3
export PATH="$(brew --prefix openssl@3)/bin:$PATH"
```

The `export` is required, because macOS ships LibreSSL as `openssl`. Run it in the
same shell before you configure and run the tests.

**Windows.** Use [WSL](https://learn.microsoft.com/windows/wsl/install)
(`wsl --install`) and follow the Ubuntu instructions inside it.

Check the versions:

```bash
c++ --version && cmake --version && openssl version
```

If `openssl` is missing, CMake prints a warning and builds only the known-answer
tests. If you install it later, configure again in a new build directory.

Optional tools:

| Tool | Used for | Debian/Ubuntu | Fedora | macOS |
|------|----------|---------------|--------|-------|
| Sanitizer runtimes | [sanitizer builds](#fuzzing) | included with GCC | `sudo dnf install libasan libubsan` | included with Clang |
| Python 3 | `tests/tools/make_tables.py`, which prints the SHA-512 and Ed25519 tables | `sudo apt install python3` | `sudo dnf install python3` | `brew install python` |
| Doxygen | API reference | `sudo apt install doxygen` | `sudo dnf install doxygen` | `brew install doxygen` |

## Build and run the tests

CMake creates the test PKI (an ECDSA and an RSA chain, Ed25519 keys and signed
messages) at configure time.

```bash
cmake -S . -B build
cmake --build build -j4
ctest --test-dir build -j4 --output-on-failure
```

`ctest --test-dir` needs CMake 3.20. With an older version, run `ctest` inside the
`build` directory.

| CTest entry | Content |
|-------------|---------|
| `unit_crypto` | known-answer tests of the hashes and ciphers, tests of the entropy sources |
| `curve25519` | X25519, Ed25519 and field arithmetic: RFC vectors, invalid input, comparison with OpenSSL |
| `x509` | certificate parsing and chain validation |
| `tls13_openssl` | TLS connections to `openssl s_server` |
| `fuzz_parsers` | short fuzzer run |

Set `-DTINYTLS_BUILD_TESTS=OFF` to skip the tests.

## Fuzzing

`tests/fuzz/` contains a mutation fuzzer, `tinytls_fuzz`. It starts from the test
PKI and from random bytes, and it applies random mutations. The run is
deterministic for a given seed. The targets are:

| Target | What it fuzzes |
|--------|----------------|
| `certificate` | `Certificate::parse` and the accessors |
| `public_key` | `PublicKey::parse` and signature verification |
| `store` | `CertificateStore::add` (PEM and DER) and chain verification |
| `base64` | the PEM body decoder |
| `der_reader` | DER element iteration |
| `rsa` | RSA PKCS#1 v1.5 and PSS verification |
| `ecdsa` | ECDSA P-256 verification |
| `tls_handshake` | a real `Session` against a scripted server: ServerHello, encrypted flight, certificate chain, CertificateVerify and Finished |

Run it directly, or as the `fuzz_parsers` CTest entry:

```bash
build/tests/tinytls_fuzz [iterations] [seed] [target]
```

For memory and undefined-behaviour checks, build with sanitizers:

```bash
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=undefined -g"
cmake --build build-asan
build-asan/tests/tinytls_fuzz 20000 1
```

Logs from test runs belong in `tests/logs/`, which is git-ignored.
