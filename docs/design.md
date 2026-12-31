# Design and layout

## Layout

```
src/TinyTLS.h             umbrella header
src/tinytls/              one header per component
examples/TLSClient/       HTTPS GET example (SecureClient)
examples/CryptoBenchmark/ speed of X25519 and Ed25519 on a board
examples/JitterTest/      checks the timing jitter of a board
tests/                    known-answer, X.509, TLS and fuzz tests
docs/                     this documentation
Doxyfile                  Doxygen configuration
```

## Principles

- **Header-only, C++11.** The library types live in the `tinytls` namespace.
  `TinyTLS`, `ClientTransport` and `SecureClient` are the only names outside it.
- **Classes, no static methods.** Each component is an object with instance
  methods. Main classes: `Sha256`, `Sha512`, `Hmac`, `Hkdf`, `Aes`, `Gcm`, `ChaCha20`,
  `Poly1305`, `ChaCha20Poly1305`, `Field25519`, `X25519`, `Ed25519`, `Entropy`, `JitterEntropySource`, `Drbg`, `BigInt`,
  `Montgomery`, `EcdsaP256`, `RsaPublicKey`, `DerReader`, `Base64`, `PublicKey`,
  `Certificate`, `CertificateStore`, `ChainVerifier`, `Transport`, `Session`.
- **Large buffers on the heap**, small objects on the stack (see [Platforms](platforms.md)).
- **Platform code in classes.** Each platform has its own class, and a `typedef`
  under `#if` gives the active one a common name (`PlatformEntropySource` in
  `entropy_platform.h`). Function bodies contain no platform `#if`.
- **Configuration macros** keep the `TINYTLS_` prefix, because they are global.

## API reference

Each class is documented in its header. Generate the reference with Doxygen:

```bash
doxygen Doxyfile      # output in docs/html
```
