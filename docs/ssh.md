# Building blocks for SSH

TinyTLS contains the cryptography of a modern SSH connection. It does not contain
the SSH protocol (packets, key exchange messages, authentication, channels); that
belongs in a separate library on top of these classes.

| SSH algorithm | Class |
|---------------|-------|
| `curve25519-sha256` | `X25519`, `Sha256` |
| `ssh-ed25519` host and user keys | `Ed25519` |
| `chacha20-poly1305@openssh.com` | `ChaCha20`, `Poly1305` |
| Random numbers | `Entropy`, `Drbg` |
| Network connection | `Transport` |

Include only the headers you need, for example `tinytls/ed25519.h`. The buffers of
about 50 KB belong to the TLS `Session` and are not allocated then.

## Host key

Store the 32-byte seed. The public key is derived from it.

```cpp
#include <tinytls/drbg.h>
#include <tinytls/ed25519.h>

tinytls::Entropy entropy;
tinytls::Drbg drbg;
tinytls::Ed25519 host_key;

bool createHostKey(uint8_t seed[32]) {
  // On ESP32, start Wi-Fi first: its generator needs the radio.
  if (!drbg.seed(entropy) || !drbg.random(seed, 32)) return false;
  host_key.setKey(seed);
  return true;
}
```

A board without a hardware generator needs an entropy source of its own, see
"Entropy" in [Platforms](platforms.md).

Never continue after a failed `seed()` or `random()`: the buffer then contains no
random data. `host_key.sign(hash, 32, signature)` signs the exchange hash.

## Key exchange

`X25519::scalarmult()` returns false if the shared secret is zero. The connection
must then be closed. SSH encodes the shared secret as an `mpint`: strip leading
zero bytes, and prepend a zero byte if the top bit is set.

## Packet encryption

`ChaCha20Poly1305` implements the TLS construction and cannot be used. SSH uses two
ChaCha20 keys from the 64-byte key: the first 32 bytes (K_2) encrypt the payload,
the last 32 bytes (K_1) encrypt the packet length.

1. Build the 12-byte nonce: 4 zero bytes, then the packet sequence number as a
   64-bit big-endian number.
2. Encrypt the 4 length bytes with K_1 and block counter 0.
3. Take the first 32 keystream bytes of K_2 with counter 0 as the Poly1305 key.
4. Encrypt the rest of the packet with K_2, starting at counter 1.
5. Compute the Poly1305 tag over the encrypted length and the encrypted packet.

When receiving, check the tag in constant time before decrypting the packet.

## Cost

Run the `CryptoBenchmark` example on your board to see what a login costs. See
[Platforms](platforms.md) for stack use.
