/*
 * TinyTLS example: measures the public-key operations of an SSH or TLS handshake.
 *
 * An SSH server needs one X25519 key pair, one X25519 shared secret and one Ed25519
 * signature per login, plus one Ed25519 verification if the user logs in with a key.
 */
#include <TinyTLS.h>

using namespace tinytls;

Entropy entropy;
Drbg drbg;

template <typename F>
uint32_t report(const char *name, F operation) {
  uint32_t start = micros();
  bool ok = operation();
  uint32_t us = micros() - start;
  Serial.print(name);
  Serial.print(ok ? ": " : " FAILED: ");
  Serial.print(us / 1000.0f);
  Serial.println(" ms");
  delay(1);  // feed the watchdog
  return us;
}

void setup() {
  Serial.begin(115200);
  delay(3000);

  if (!drbg.seed(entropy)) {
    Serial.println("No hardware random generator: register a source with entropy.addSource()");
    return;
  }

  uint8_t seed[32], priv[32], host_key[32], pub[32], shared[32], hash[32], sig[64];
  if (!drbg.random(seed, sizeof(seed)) || !drbg.random(priv, sizeof(priv)) ||
      !drbg.random(hash, sizeof(hash))) {
    return;
  }

  X25519 x25519;
  Ed25519 ed25519;
  report("Ed25519 load key", [&]() { ed25519.setKey(seed); return ed25519.publicKey(host_key); });
  uint32_t login = report("X25519 key pair", [&]() { return x25519.publicKey(priv, pub); });
  login += report("X25519 shared secret", [&]() { return x25519.scalarmult(shared, priv, pub); });
  login += report("Ed25519 sign", [&]() { return ed25519.sign(hash, sizeof(hash), sig); });
  login += report("Ed25519 verify", [&]() { return ed25519.verify(host_key, hash, sizeof(hash), sig); });
  Serial.print("SSH login with a user key: ");
  Serial.print(login / 1000.0f);
  Serial.println(" ms");
}

void loop() {}
