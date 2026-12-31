/**
 * @file x25519.h
 * X25519 Diffie-Hellman key agreement (RFC 7748).
 */
#pragma once

#include <string.h>
#include "config.h"
#include "field25519.h"
#include "wipe.h"

namespace tinytls {

/**
 * @brief X25519 Diffie-Hellman key agreement on Curve25519 (RFC 7748).
 *
 * The Montgomery ladder works on the u-coordinate only. publicKey() computes the
 * public key for a 32-byte private scalar, and scalarmult() computes the shared
 * secret with a peer's public key. Both return false for an all-zero result,
 * which a low-order peer key produces. The caller must reject that case.
 *
 * Scalars are clamped as the RFC requires, so any 32 random bytes are a valid private key.
 * The class does not allocate memory.
 *
 * @code
 * X25519 x;
 * uint8_t pub[32], shared[32];
 * x.publicKey(priv, pub);
 * if (!x.scalarmult(shared, priv, peer_pub)) { // low-order peer key }
 * @endcode
 */
class X25519 {
 public:
  static constexpr size_t KeySize = 32;  ///< Key and point size in bytes.

  /**
   * Computes q = n * p. Returns false when the result is the all-zero point,
   * which indicates a low-order input that must be rejected.
   */
  bool scalarmult(uint8_t q[32], const uint8_t n[32], const uint8_t p[32]) {
    struct {
      uint8_t z[32];
      Field25519::Element x, a, b, c, d, e, f;
    } w;
    memcpy(w.z, n, 32);
    w.z[31] = (uint8_t)((w.z[31] & 127) | 64);
    w.z[0] &= 248;

    fe_.unpack(w.x, p);
    fe_.set(w.a, 1);
    w.b = w.x;
    fe_.set(w.c, 0);
    fe_.set(w.d, 1);

    for (int i = 254; i >= 0; --i) {
      int r = (w.z[i >> 3] >> (i & 7)) & 1;
      fe_.swap(w.a, w.b, r);
      fe_.swap(w.c, w.d, r);
      fe_.add(w.e, w.a, w.c);
      fe_.sub(w.a, w.a, w.c);
      fe_.add(w.c, w.b, w.d);
      fe_.sub(w.b, w.b, w.d);
      fe_.sqr(w.d, w.e);
      fe_.sqr(w.f, w.a);
      fe_.mul(w.a, w.c, w.a);
      fe_.mul(w.c, w.b, w.e);
      fe_.add(w.e, w.a, w.c);
      fe_.sub(w.a, w.a, w.c);
      fe_.sqr(w.b, w.a);
      fe_.sub(w.c, w.d, w.f);
      fe_.mulA24(w.a, w.c);
      fe_.add(w.a, w.a, w.d);
      fe_.mul(w.c, w.c, w.a);
      fe_.mul(w.a, w.d, w.f);
      fe_.mul(w.d, w.b, w.x);
      fe_.sqr(w.b, w.e);
      fe_.swap(w.a, w.b, r);
      fe_.swap(w.c, w.d, r);
    }
    fe_.invert(w.c, w.c);
    fe_.mul(w.a, w.a, w.c);
    fe_.pack(q, w.a);

    uint8_t acc = 0;
    for (int i = 0; i < 32; i++) acc |= q[i];
    secureWipe(&w, sizeof(w));
    return acc != 0;
  }

  /** Computes the public key pub = priv * 9 from a 32-byte private scalar. */
  bool publicKey(const uint8_t priv[32], uint8_t pub[32]) {
    static const uint8_t base[32] = {9};
    return scalarmult(pub, priv, base);
  }

 private:
  Field25519 fe_;
};

}  // namespace tinytls
