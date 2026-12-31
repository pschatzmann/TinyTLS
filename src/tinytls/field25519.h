/**
 * @file field25519.h
 * Arithmetic modulo 2^255 - 19, shared by X25519 and Ed25519.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include "wipe.h"

namespace tinytls {

/**
 * @brief Arithmetic in the field of integers modulo 2^255 - 19.
 *
 * An element has 16 signed limbs in radix 2^16. mul(), sqr() and mulA24() return
 * limbs of about 16 bits. add() and sub() do not carry, so their results grow by
 * one bit; up to three of them may be chained before the next multiplication.
 *
 * The running time and the memory access pattern do not depend on the values.
 * That assumes a multiply instruction with constant timing, which the Cortex-M3
 * does not have for 64-bit products.
 *
 * All outputs may alias the inputs.
 */
class Field25519 {
 public:
  /** A field element. */
  struct Element {
    int32_t v[16];  ///< Limbs in radix 2^16, least significant first.
  };

  /** Sets o to a small non-negative number (below 2^16). */
  void set(Element &o, int32_t value) const {
    o.v[0] = value;
    for (int i = 1; i < 16; i++) o.v[i] = 0;
  }

  /** o = a + b, without carrying. */
  void add(Element &o, const Element &a, const Element &b) const {
    for (int i = 0; i < 16; i++) o.v[i] = a.v[i] + b.v[i];
  }

  /** o = a - b, without carrying. */
  void sub(Element &o, const Element &a, const Element &b) const {
    for (int i = 0; i < 16; i++) o.v[i] = a.v[i] - b.v[i];
  }

  /** o = a * b. */
  void mul(Element &o, const Element &a, const Element &b) const {
    int32_t r[16];
    int64_t carry = 0;
    for (int k = 0; k < 16; k++) {
      int64_t low = 0, high = 0;  // columns k and k + 16; 2^256 = 38 (mod p)
      for (int i = 0; i <= k; i++) low += (int64_t)a.v[i] * b.v[k - i];
      for (int i = k + 1; i < 16; i++) high += (int64_t)a.v[i] * b.v[k + 16 - i];
      carry += low + 38 * high;
      r[k] = (int32_t)(carry & 0xffff);
      carry >>= 16;
    }
    fold(o, r, carry);
  }

  /** o = a * a. Faster than mul(), because equal products are computed once. */
  void sqr(Element &o, const Element &a) const {
    int32_t r[16];
    int64_t carry = 0;
    for (int k = 0; k < 16; k++) {
      int64_t low = 0, high = 0;
      for (int i = 0, j = k; i < j; i++, j--) low += (int64_t)a.v[i] * a.v[j];
      for (int i = k + 1, j = 15; i < j; i++, j--) high += (int64_t)a.v[i] * a.v[j];
      low *= 2;
      high *= 2;
      if ((k & 1) == 0) {
        low += (int64_t)a.v[k / 2] * a.v[k / 2];
        high += (int64_t)a.v[k / 2 + 8] * a.v[k / 2 + 8];
      }
      carry += low + 38 * high;
      r[k] = (int32_t)(carry & 0xffff);
      carry >>= 16;
    }
    fold(o, r, carry);
  }

  /** o = a * 121665, the constant of the X25519 ladder. */
  void mulA24(Element &o, const Element &a) const {
    int32_t r[16];
    int64_t carry = 0;
    for (int k = 0; k < 16; k++) {
      carry += (int64_t)a.v[k] * 121665;
      r[k] = (int32_t)(carry & 0xffff);
      carry >>= 16;
    }
    fold(o, r, carry);
  }

  /** o = 1 / a. The result is 0 for a = 0. */
  void invert(Element &o, const Element &a) const {
    Element a11, t;
    pow250(t, a11, a);
    for (int i = 0; i < 5; i++) sqr(t, t);
    mul(o, t, a11);  // a^(2^255 - 21)
    secureWipe(&a11, sizeof(a11));
    secureWipe(&t, sizeof(t));
  }

  /** o = a^((p - 5) / 8), used for square roots. */
  void pow22523(Element &o, const Element &a) const {
    Element a11, t;
    pow250(t, a11, a);
    sqr(t, t);
    sqr(t, t);
    mul(o, t, a);  // a^(2^252 - 3)
  }

  /** Swaps p and q if bit is 1. bit must be 0 or 1. */
  void swap(Element &p, Element &q, int bit) const {
    int32_t mask = -(int32_t)bit;
    for (int i = 0; i < 16; i++) {
      int32_t t = mask & (p.v[i] ^ q.v[i]);
      p.v[i] ^= t;
      q.v[i] ^= t;
    }
  }

  /** Reads 32 little-endian bytes. The top bit is ignored. */
  void unpack(Element &o, const uint8_t n[32]) const {
    for (int i = 0; i < 16; i++) o.v[i] = n[2 * i] | ((int32_t)n[2 * i + 1] << 8);
    o.v[15] &= 0x7fff;
  }

  /** Writes the fully reduced value as 32 little-endian bytes. */
  void pack(uint8_t o[32], const Element &a) const {
    Element t = a, m;
    for (int pass = 0; pass < 3; pass++) {
      int32_t carry = 0;
      for (int i = 0; i < 16; i++) {
        carry += t.v[i];
        t.v[i] = carry & 0xffff;
        carry >>= 16;
      }
      t.v[0] += 38 * carry;
    }
    // The value is now below 2^256 = 2p + 38: subtract p up to two times.
    for (int pass = 0; pass < 2; pass++) {
      int32_t borrow = 0;
      for (int i = 0; i < 16; i++) {
        borrow += t.v[i] - (i == 0 ? 0xffed : i == 15 ? 0x7fff : 0xffff);
        m.v[i] = borrow & 0xffff;
        borrow >>= 16;
      }
      swap(t, m, 1 + borrow);  // borrow is -1 when t < p
    }
    for (int i = 0; i < 16; i++) {
      o[2 * i] = (uint8_t)t.v[i];
      o[2 * i + 1] = (uint8_t)(t.v[i] >> 8);
    }
    secureWipe(&t, sizeof(t));
    secureWipe(&m, sizeof(m));
  }

 private:
  /** Adds carry * 2^256 to the limbs r and writes the carried result to o. */
  void fold(Element &o, const int32_t r[16], int64_t carry) const {
    carry *= 38;
    for (int k = 0; k < 16; k++) {
      carry += r[k];
      o.v[k] = (int32_t)(carry & 0xffff);
      carry >>= 16;
    }
    o.v[0] += (int32_t)(38 * carry);
  }

  /** Computes o = a^(2^250 - 1) and a11 = a^11. */
  void pow250(Element &o, Element &a11, const Element &a) const {
    Element t, u;
    sqr(t, a);                     // 2
    sqr(u, t);
    sqr(u, u);                     // 8
    mul(u, u, a);                  // 9
    mul(a11, u, t);                // 11
    sqr(t, a11);                   // 22
    mul(o, t, u);                  // 2^5 - 1
    extend(o, o, 5, t);            // 2^10 - 1
    u = o;
    extend(o, u, 10, t);           // 2^20 - 1
    extend(o, o, 20, t);           // 2^40 - 1
    extendBy(o, u, 10, t);         // 2^50 - 1
    u = o;
    extend(o, u, 50, t);           // 2^100 - 1
    extend(o, o, 100, t);          // 2^200 - 1
    extendBy(o, u, 50, t);         // 2^250 - 1
    secureWipe(&t, sizeof(t));
    secureWipe(&u, sizeof(u));
  }

  /** o = a^(2^n) * a. */
  void extend(Element &o, const Element &a, int n, Element &t) const {
    t = a;
    for (int i = 0; i < n; i++) sqr(t, t);
    mul(o, t, a);
  }

  /** o = o^(2^n) * b. */
  void extendBy(Element &o, const Element &b, int n, Element &t) const {
    t = o;
    for (int i = 0; i < n; i++) sqr(t, t);
    mul(o, t, b);
  }
};

}  // namespace tinytls
