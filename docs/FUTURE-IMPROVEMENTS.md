# Future improvements

Ideas for the next versions of TinyTLS, ordered by their value for users. Nothing here is
promised or scheduled. The current limits are described in the
[Security](https://github.com/pschatzmann/TinyTLS/wiki/Security) page of the wiki.

Effort: **S** is a contained change, **M** touches several components, **L** is a new
component that needs its own review and test vectors.

| # | Improvement | Benefit | Effort |
|---|-------------|---------|--------|
| 1 | [Tests on real boards](#1-tests-on-real-boards) | confidence in every release | M |
| 2 | [More public root certificates](#2-more-public-root-certificates) | validation of most public servers | S to L |
| 3 | [Tests in GitHub Actions](#3-tests-in-github-actions) | errors are found before a release | S |
| 4 | [HelloRetryRequest in the client](#4-helloretryrequest-in-the-client) | more servers can be reached | S |
| 5 | [Less memory for each connection](#5-less-memory-for-each-connection) | small boards, several connections | M |
| 6 | [Several clients at once](#6-several-clients-at-once) | usable web servers | M |
| 7 | [Session resumption](#7-session-resumption) | faster reconnects | L |
| 8 | [Faster cryptography](#8-faster-cryptography) | speed, constant-time AES | M |
| 9 | [Client certificates](#9-client-certificates) | MQTT and device authentication | M |
| 10 | [ALPN](#10-alpn) | protocols that require it | S |

## 1. Tests on real boards

The library is tested on the desktop and compiled for many boards, but it has not been run on
hardware. To check on at least one ESP32, ESP8266, RP2040, RP2350 and STM32:

- The `TLSClientValidated` and `TLSServer` examples, including stack use and free heap.
- The use of PSRAM on ESP32 and RP2350, also for global objects.
- The entropy source of each platform, and `JitterTest` on boards without a generator.
- Handshake time and throughput, to be published in the wiki.

## 2. More public root certificates

With the default settings, `CertificateStore` can load only 20 of the 112 root certificates in the
CA bundle of a Linux desktop. What the 112 use:

| Key | Signature hash | Roots | Status |
|-----|----------------|-------|--------|
| RSA 2048, P-256 | SHA-256 | 20 | supported |
| RSA 4096 | SHA-256 | 29 | needs larger numbers: set `TINYTLS_MPI_MAX_LIMBS` to 130 |
| RSA 4096 | SHA-384, SHA-512 | 24 | needs the hash, and larger numbers |
| P-384 | SHA-256, SHA-384 | 35 | needs the curve |
| P-521, or SHA-1 | | 4 | low priority |

Possible steps:

1. **Do not require a supported signature for a trust anchor.** A root is trusted because the
   application added it, so its own signature is not needed. Only its key must be supported.
2. **RSA 4096 by default,** if the additional memory is acceptable.
3. **SHA-384 and SHA-512 for RSA.** SHA-512 is already there for Ed25519, and SHA-384 is the same
   function with other start values.
4. **ECDSA on P-384.** It verifies public data only and does not have to be constant-time. It is
   the largest step, and it is also needed for intermediate certificates of public CAs.

## 3. Tests in GitHub Actions

The only workflow builds the documentation. Add workflows that:

- build and run the tests on Linux and macOS, with GCC and Clang,
- run the tests and the fuzzer with AddressSanitizer and UBSan,
- compile the examples for the main boards with `arduino-cli`,
- check with `tools/set_version.py` that all version numbers are equal.

## 4. HelloRetryRequest in the client

The server can send a HelloRetryRequest, but the client stops with `Error::Unsupported` when it
receives one. X25519 is the only key exchange of the client, so a retry can only help in special
cases, such as servers that send a cookie. To reach servers without X25519, the client also needs the
P-256 key exchange. It must be constant-time, and can build on the code of `EcdsaP256Signer`.

## 5. Less memory for each connection

The buffers have the size that a connection needs, and they are freed after the handshake and by
`stop()`. What is left:

- **Trust store:** `CertificateStore` reserves 12 KB for the certificates, also if it holds only one. It could
  allocate the size of each certificate.
- **Free the receive buffer of an idle connection.** After a record of 16 KB it stays that large until the
  connection ends.
- **Report every lack of memory as an error.** The large buffers do, but the small work buffers of the
  cryptography (up to 1 KB) still call `abort()`.

## 6. Several clients at once

`SecureServer` handles one client at a time, and `accept()` blocks during the handshake. An idle client
delays all others.

- **A handshake that does not block:** `ServerSession` can already continue later
  (`WantRead`, `WantWrite`), but `TinyTLSServer` does not offer this to the application.
- **A server with a fixed number of connections,** built on top of it.

This depends on [less memory for each connection](#5-less-memory-for-each-connection).

## 7. Session resumption

Every connection needs a full handshake with a signature and a key exchange. Resumption with
pre-shared keys (RFC 8446 section 2.2) avoids the certificates and the signature, which are the
slowest parts for a client with an RSA or ECDSA chain. Keep the key exchange for forward secrecy, and
leave out 0-RTT data, because an attacker can replay it.

## 8. Faster cryptography

- **AES hardware** of the ESP32 and some STM32, as one class for each platform. This also avoids the
  lookup tables of the software version, whose timing can depend on the key.
- **GHASH with tables** in place of the present bit by bit version. Tables must not leak the key
  through the cache on boards that have one.
- **An automated constant-time check** of X25519, Ed25519 signing and `EcdsaP256Signer`, for example
  with Valgrind. So far this was checked by reading the code.

## 9. Client certificates

Some MQTT brokers and cloud services identify devices by a certificate. `PrivateKey` and `ServerIdentity`
already contain what a client needs to sign. Missing are the answer to a CertificateRequest and, for
servers, the request itself and the validation of the client's chain.

## 10. ALPN

Some services require the application protocol in the handshake, for example MQTT on port 443, or
HTTP/2. The client sends a list of names, and the server selects one.

## Smaller items

- Loading trust anchors on demand from flash or a file system, in place of copies in RAM.
- Name constraints in CA certificates. Certificates that mark them as critical are refused today.
- Revocation through OCSP stapling.
- Encrypted private keys, or keys in a secure element, behind a common signer interface.

## Not planned

- **TLS 1.2 and older.** They need many more algorithms and have known weaknesses.
- **RSA server keys.** Constant-time RSA signing is large and slow on small boards. P-256 works with all
  current browsers.
