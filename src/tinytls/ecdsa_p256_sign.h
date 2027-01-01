/**
 * @file ecdsa_p256_sign.h
 * Constant-time ECDSA signing on NIST P-256 (FIPS 186-4, RFC 6979).
 */
#pragma once

#include <string.h>
#include "config.h"
#include "hkdf.h"
#include "wipe.h"

namespace tinytls {

/**
 * @brief Constant-time arithmetic modulo an odd 256-bit number.
 *
 * Products use Montgomery form (a * 2^256 mod m). Inputs and outputs are below the
 * modulus. No branch or memory access depends on the values. The class does not
 * allocate memory; all outputs may alias the inputs.
 */
class Modulus256 {
 public:
  /** A number with little-endian 32-bit limbs. */
  struct Element {
    uint32_t v[8];  ///< Limbs, least significant first.
  };

  /** Creates the arithmetic for a modulus; rr is 2^512 mod m and inverse is -1/m mod 2^32. */
  Modulus256(const Element &m, const Element &rr, uint32_t inverse)
      : m_(m), rr_(rr), inverse_(inverse) {}

  /** o = a * b / 2^256. */
  void mul(Element &o, const Element &a, const Element &b) const {
    uint32_t t[10] = {0};
    for (int i = 0; i < 8; i++) {
      uint64_t c = 0;
      for (int j = 0; j < 8; j++) {
        c += (uint64_t)a.v[j] * b.v[i] + t[j];
        t[j] = (uint32_t)c;
        c >>= 32;
      }
      c += t[8];
      t[8] = (uint32_t)c;
      t[9] = (uint32_t)(c >> 32);
      uint32_t q = t[0] * inverse_;
      c = ((uint64_t)q * m_.v[0] + t[0]) >> 32;
      for (int j = 1; j < 8; j++) {
        c += (uint64_t)q * m_.v[j] + t[j];
        t[j - 1] = (uint32_t)c;
        c >>= 32;
      }
      c += t[8];
      t[7] = (uint32_t)c;
      t[8] = t[9] + (uint32_t)(c >> 32);
    }
    subtractOnce(o, t, t[8]);
    secureWipe(t, sizeof(t));
  }

  /** o = a + b. */
  void add(Element &o, const Element &a, const Element &b) const {
    uint32_t t[8];
    uint64_t c = 0;
    for (int i = 0; i < 8; i++) {
      c += (uint64_t)a.v[i] + b.v[i];
      t[i] = (uint32_t)c;
      c >>= 32;
    }
    subtractOnce(o, t, (uint32_t)c);
  }

  /** o = a - b. */
  void sub(Element &o, const Element &a, const Element &b) const {
    uint32_t t[8], borrow = 0;
    for (int i = 0; i < 8; i++) {
      uint64_t d = (uint64_t)a.v[i] - b.v[i] - borrow;
      t[i] = (uint32_t)d;
      borrow = (uint32_t)(d >> 32) & 1;
    }
    uint64_t c = 0;
    for (int i = 0; i < 8; i++) {
      c += (uint64_t)t[i] + (m_.v[i] & (0u - borrow));
      o.v[i] = (uint32_t)c;
      c >>= 32;
    }
  }

  /** Converts a number below the modulus to Montgomery form. */
  void enter(Element &o, const Element &a) const { mul(o, a, rr_); }

  /** Converts from Montgomery form. */
  void leave(Element &o, const Element &a) const {
    Element one = {{1}};
    mul(o, a, one);
  }

  /** o = 1 / a for a prime modulus, in Montgomery form. The exponent m - 2 is public. */
  void invert(Element &o, const Element &a) const {
    Element e = m_, r, base = a;
    e.v[0] -= 2;  // the lowest limb of both P-256 moduli is larger than 2
    Element one = {{1}};
    enter(r, one);
    for (int i = 255; i >= 0; i--) {
      mul(r, r, r);
      if ((e.v[i / 32] >> (i % 32)) & 1) mul(r, r, base);
    }
    o = r;
    secureWipe(&r, sizeof(r));
    secureWipe(&base, sizeof(base));
  }

  /** Subtracts the modulus once if a number below 2m is not below m. */
  void reduceOnce(Element &a) const { subtractOnce(a, a.v, 0); }

  /** True if a < m. The result is public. */
  bool isReduced(const Element &a) const {
    uint32_t borrow = 0;
    for (int i = 0; i < 8; i++) borrow = (uint32_t)(((uint64_t)a.v[i] - m_.v[i] - borrow) >> 32) & 1;
    return borrow != 0;
  }

  /** True if a is zero. The result is public. */
  bool isZero(const Element &a) const {
    uint32_t acc = 0;
    for (int i = 0; i < 8; i++) acc |= a.v[i];
    return acc == 0;
  }

  /** Reads 32 big-endian bytes, without reduction. */
  void read(Element &o, const uint8_t in[32]) const {
    for (int i = 0; i < 8; i++) {
      const uint8_t *p = in + 28 - 4 * i;
      o.v[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
    }
  }

  /** Writes 32 big-endian bytes. */
  void write(uint8_t out[32], const Element &a) const {
    for (int i = 0; i < 32; i++) out[31 - i] = (uint8_t)(a.v[i / 4] >> (8 * (i % 4)));
  }

 private:
  /** o = t - m if the number (high, t) is at least m, otherwise o = t. */
  void subtractOnce(Element &o, const uint32_t t[8], uint32_t high) const {
    uint32_t d[8], borrow = 0;
    for (int i = 0; i < 8; i++) {
      uint64_t x = (uint64_t)t[i] - m_.v[i] - borrow;
      d[i] = (uint32_t)x;
      borrow = (uint32_t)(x >> 32) & 1;
    }
    uint32_t keep = 0u - (borrow & (high ^ 1));  // all ones when the number is below m
    for (int i = 0; i < 8; i++) o.v[i] = (t[i] & keep) | (d[i] & ~keep);
  }

  Element m_, rr_;
  uint32_t inverse_;
};

/**
 * @brief ECDSA signing on NIST P-256 with SHA-256 digests.
 *
 * The nonce is derived from the key and the digest (RFC 6979), so a weak random
 * generator cannot reveal the key. Branches and memory accesses do not depend on
 * the key or the nonce. That assumes a multiply instruction with constant timing,
 * which the Cortex-M3 does not have. The class does not allocate memory.
 *
 * Use EcdsaP256 to verify signatures.
 *
 * @code
 * EcdsaP256Signer signer;
 * uint8_t r[32], s[32];
 * if (signer.setKey(d) && signer.sign(digest, r, s)) { // ... }
 * @endcode
 */
class EcdsaP256Signer {
 public:
  /** Creates a signer without a key. */
  EcdsaP256Signer()
      : p_({{0xffffffff, 0xffffffff, 0xffffffff, 0x00000000,
             0x00000000, 0x00000000, 0x00000001, 0xffffffff}},
           {{0x00000003, 0x00000000, 0xffffffff, 0xfffffffb,
             0xfffffffe, 0xffffffff, 0xfffffffd, 0x00000004}}, 0x00000001),
        n_({{0xfc632551, 0xf3b9cac2, 0xa7179e84, 0xbce6faad,
             0xffffffff, 0xffffffff, 0x00000000, 0xffffffff}},
           {{0xbe79eea2, 0x83244c95, 0x49bd6fa6, 0x4699799c,
             0x2b6bec59, 0x2845b239, 0xf3d95620, 0x66e12d94}}, 0xee00bc4f),
        has_key_(false) {
    clear();
  }

  /** Wipes the key. */
  ~EcdsaP256Signer() { clear(); }

  EcdsaP256Signer(const EcdsaP256Signer &) = delete;
  EcdsaP256Signer &operator=(const EcdsaP256Signer &) = delete;

  /** Loads the private scalar (32 bytes, big-endian). Returns false if it is out of range. */
  bool setKey(const uint8_t d[32]) {
    clear();
    Element e;
    n_.read(e, d);
    has_key_ = n_.isReduced(e) && !n_.isZero(e);
    if (has_key_) memcpy(d_, d, sizeof(d_));
    secureWipe(&e, sizeof(e));
    return has_key_;
  }

  /** Wipes the key. */
  void clear() {
    secureWipe(d_, sizeof(d_));
    has_key_ = false;
  }

  /** Computes the public key (32 bytes each, big-endian). Returns false without a key. */
  bool publicKey(uint8_t x[32], uint8_t y[32]) const {
    if (!has_key_) return false;
    Element d, ax, ay;
    n_.read(d, d_);
    multiplyBase(d, ax, ay);
    p_.write(x, ax);
    p_.write(y, ay);
    secureWipe(&d, sizeof(d));
    return true;
  }

  /** Signs a SHA-256 digest. Writes r and s (32 bytes each, big-endian). Returns false without a key. */
  bool sign(const uint8_t digest[32], uint8_t r[32], uint8_t s[32]) const {
    if (!has_key_) return false;
    Element e, d, k, rx, ry, t;
    n_.read(d, d_);
    n_.read(e, digest);
    n_.reduceOnce(e);

    // RFC 6979 section 3.2: an HMAC generator keyed with the private key and the digest.
    uint8_t key[32], v[32], h1[32];
    n_.write(h1, e);
    memset(key, 0, sizeof(key));
    memset(v, 1, sizeof(v));
    nonceUpdate(key, v, 0, h1);
    nonceUpdate(key, v, 1, h1);
    Hmac mac;
    for (;;) {
      mac.compute(key, 32, v, 32, v);
      n_.read(k, v);
      if (n_.isReduced(k) && !n_.isZero(k)) {
        multiplyBase(k, rx, ry);
        n_.reduceOnce(rx);  // x < p < 2n
        // s = (e + r d) / k
        n_.enter(t, rx);
        n_.mul(t, t, d);
        n_.add(t, t, e);
        n_.enter(k, k);
        n_.invert(k, k);
        n_.mul(t, t, k);
        if (!n_.isZero(rx) && !n_.isZero(t)) break;
      }
      nonceUpdate(key, v, 0, nullptr);
    }
    n_.write(r, rx);
    n_.write(s, t);
    secureWipe(&d, sizeof(d));
    secureWipe(&k, sizeof(k));
    secureWipe(key, sizeof(key));
    secureWipe(v, sizeof(v));
    return true;
  }

 private:
  typedef Modulus256::Element Element;

  /** Point in homogeneous coordinates x = X/Z, y = Y/Z, in Montgomery form. */
  struct Point {
    Element x, y, z;
  };

  /** key = HMAC(key, v | tag | d | h1), v = HMAC(key, v). Without h1, d is left out too. */
  void nonceUpdate(uint8_t key[32], uint8_t v[32], uint8_t tag, const uint8_t *h1) const {
    Hmac mac(key, 32);
    mac.update(v, 32);
    mac.update(&tag, 1);
    if (h1 != nullptr) {
      mac.update(d_, 32);
      mac.update(h1, 32);
    }
    mac.finish(key);
    mac.compute(key, 32, v, 32, v);
  }

  /**
   * p = p + q with the complete formula for a = -3 (Renes, Costello and Batina 2015,
   * algorithm 4). It is correct for all inputs, including equal points and infinity.
   */
  void add(Point &p, const Point &q) const {
    static const Element b = {{0x29c4bddf, 0xd89cdf62, 0x78843090, 0xacf005cd,
                        0xf7212ed6, 0xe5a220ab, 0x04874834, 0xdc30061d}};
    Element t0, t1, t2, t3, t4, x3, y3, z3;
    p_.mul(t0, p.x, q.x);
    p_.mul(t1, p.y, q.y);
    p_.mul(t2, p.z, q.z);
    p_.add(t3, p.x, p.y);
    p_.add(t4, q.x, q.y);
    p_.mul(t3, t3, t4);
    p_.add(t4, t0, t1);
    p_.sub(t3, t3, t4);
    p_.add(t4, p.y, p.z);
    p_.add(x3, q.y, q.z);
    p_.mul(t4, t4, x3);
    p_.add(x3, t1, t2);
    p_.sub(t4, t4, x3);
    p_.add(x3, p.x, p.z);
    p_.add(y3, q.x, q.z);
    p_.mul(x3, x3, y3);
    p_.add(y3, t0, t2);
    p_.sub(y3, x3, y3);
    p_.mul(z3, b, t2);
    p_.sub(x3, y3, z3);
    p_.add(z3, x3, x3);
    p_.add(x3, x3, z3);
    p_.sub(z3, t1, x3);
    p_.add(x3, t1, x3);
    p_.mul(y3, b, y3);
    p_.add(t1, t2, t2);
    p_.add(t2, t1, t2);
    p_.sub(y3, y3, t2);
    p_.sub(y3, y3, t0);
    p_.add(t1, y3, y3);
    p_.add(y3, t1, y3);
    p_.add(t1, t0, t0);
    p_.add(t0, t1, t0);
    p_.sub(t0, t0, t2);
    p_.mul(t1, t4, y3);
    p_.mul(t2, t0, y3);
    p_.mul(y3, x3, z3);
    p_.add(p.y, y3, t2);
    p_.mul(x3, t3, x3);
    p_.sub(p.x, x3, t1);
    p_.mul(z3, t4, z3);
    p_.mul(t1, t3, t0);
    p_.add(p.z, z3, t1);
  }

  /**
   * Loads table entry digit = d0 + 2 d1 + 4 d2 + 8 d3, the point
   * (d0 + d1 2^64 + d2 2^128 + d3 2^192) G. Reads the whole table.
   */
  void lookup(Point &out, uint32_t digit) const {
    // Printed by tests/tools/make_tables.py.
    static const uint32_t comb[16][2][8] = {
        {{0x00000000, 0x00000000, 0x00000000, 0x00000000,
          0x00000000, 0x00000000, 0x00000000, 0x00000000},
         {0x00000001, 0x00000000, 0x00000000, 0xffffffff,
          0xffffffff, 0xffffffff, 0xfffffffe, 0x00000000}},
        {{0x18a9143c, 0x79e730d4, 0x5fedb601, 0x75ba95fc,
          0x77622510, 0x79fb732b, 0xa53755c6, 0x18905f76},
         {0xce95560a, 0xddf25357, 0xba19e45c, 0x8b4ab8e4,
          0xdd21f325, 0xd2e88688, 0x25885d85, 0x8571ff18}},
        {{0x16a0d2bb, 0x4f922fc5, 0x1a623499, 0x0d5cc16c,
          0x57c62c8b, 0x9241cf3a, 0xfd1b667f, 0x2f5e6961},
         {0xf5a01797, 0x5c15c70b, 0x60956192, 0x3d20b44d,
          0x071fdb52, 0x04911b37, 0x8d6f0f7b, 0xf648f916}},
        {{0xe137bbbc, 0x9e566847, 0x8a6a0bec, 0xe434469e,
          0x79d73463, 0xb1c42761, 0x133d0015, 0x5abe0285},
         {0xc04c7dab, 0x92aa837c, 0x43260c07, 0x573d9f4c,
          0x78e6cc37, 0x0c931562, 0x6b6f7383, 0x94bb725b}},
        {{0xbfe20925, 0x62a8c244, 0x8fdce867, 0x91c19ac3,
          0xdd387063, 0x5a96a5d5, 0x21d324f6, 0x61d587d4},
         {0xa37173ea, 0xe87673a2, 0x53778b65, 0x23848008,
          0x05bab43e, 0x10f8441e, 0x4621efbe, 0xfa11fe12}},
        {{0x2cb19ffd, 0x1c891f2b, 0xb1923c23, 0x01ba8d5b,
          0x8ac5ca8e, 0xb6d03d67, 0x1f13bedc, 0x586eb04c},
         {0x27e8ed09, 0x0c35c6e5, 0x1819ede2, 0x1e81a33c,
          0x56c652fa, 0x278fd6c0, 0x70864f11, 0x19d5ac08}},
        {{0xd2b533d5, 0x62577734, 0xa1bdddc0, 0x673b8af6,
          0xa79ec293, 0x577e7c9a, 0xc3b266b1, 0xbb6de651},
         {0xb65259b3, 0xe7e9303a, 0xd03a7480, 0xd6a0afd3,
          0x9b3cfc27, 0xc5ac83d1, 0x5d18b99b, 0x60b4619a}},
        {{0x1ae5aa1c, 0xbd6a38e1, 0x49e73658, 0xb8b7652b,
          0xee5f87ed, 0x0b130014, 0xaeebffcd, 0x9d0f27b2},
         {0x7a730a55, 0xca924631, 0xddbbc83a, 0x9c955b2f,
          0xac019a71, 0x07c1dfe0, 0x356ec48d, 0x244a566d}},
        {{0xf4f8b16a, 0x56f8410e, 0xc47b266a, 0x97241afe,
          0x6d9c87c1, 0x0a406b8e, 0xcd42ab1b, 0x803f3e02},
         {0x04dbec69, 0x7f0309a8, 0x3bbad05f, 0xa83b85f7,
          0xad8e197f, 0xc6097273, 0x5067adc1, 0xc097440e}},
        {{0xc379ab34, 0x846a56f2, 0x841df8d1, 0xa8ee068b,
          0x176c68ef, 0x20314459, 0x915f1f30, 0xf1af32d5},
         {0x5d75bd50, 0x99c37531, 0xf72f67bc, 0x837cffba,
          0x48d7723f, 0x0613a418, 0xe2d41c8b, 0x23d0f130}},
        {{0xd5be5a2b, 0xed93e225, 0x5934f3c6, 0x6fe79983,
          0x22626ffc, 0x43140926, 0x7990216a, 0x50bbb4d9},
         {0xe57ec63e, 0x378191c6, 0x181dcdb2, 0x65422c40,
          0x0236e0f6, 0x41a8099b, 0x01fe49c3, 0x2b100118}},
        {{0x9b391593, 0xfc68b5c5, 0x598270fc, 0xc385f5a2,
          0xd19adcbb, 0x7144f3aa, 0x83fbae0c, 0xdd558999},
         {0x74b82ff4, 0x93b88b8e, 0x71e734c9, 0xd2e03c40,
          0x43c0322a, 0x9a7a9eaf, 0x149d6041, 0xe6e4c551}},
        {{0x80ec21fe, 0x5fe14bfe, 0xc255be82, 0xf6ce116a,
          0x2f4a5d67, 0x98bc5a07, 0xdb7e63af, 0xfad27148},
         {0x29ab05b3, 0x90c0b6ac, 0x4e251ae6, 0x37a9a83c,
          0xc2aade7d, 0x0a7dc875, 0x9f0e1a84, 0x77387de3}},
        {{0xa56c0dd7, 0x1e9ecc49, 0x46086c74, 0xa5cffcd8,
          0xf505aece, 0x8f7a1408, 0xbef0c47e, 0xb37b85c0},
         {0xcc0e6a8f, 0x3596b6e4, 0x6b388f23, 0xfd6d4bbf,
          0xc39cef4e, 0xaba453fa, 0xf9f628d5, 0x9c135ac8}},
        {{0x95c8f8be, 0x0a1c7294, 0x3bf362bf, 0x2961c480,
          0xdf63d4ac, 0x9e418403, 0x91ece900, 0xc109f9cb},
         {0x58945705, 0xc2d095d0, 0xddeb85c0, 0xb9083d96,
          0x7a40449b, 0x84692b8d, 0x2eee1ee1, 0x9bc3344f}},
        {{0x42913074, 0x0d5ae356, 0x48a542b1, 0x55491b27,
          0xb310732a, 0x469ca665, 0x5f1a4cc1, 0x29591d52},
         {0xb84f983f, 0xe76f5b6b, 0x9f5f84e1, 0xbe7eef41,
          0x80baa189, 0x1200d496, 0x18ef332c, 0x6376551f}},
    };
    memset(&out, 0, sizeof(out));
    for (uint32_t i = 0; i < 16; i++) {
      uint32_t mask = 0u - (((i ^ digit) - 1) >> 31);  // all ones when i == digit
      for (int n = 0; n < 8; n++) {
        out.x.v[n] |= mask & comb[i][0][n];
        out.y.v[n] |= mask & comb[i][1][n];
      }
    }
    // z = 1, or 0 for digit 0, the point at infinity (0 : 1 : 0). comb[0][1] holds a one.
    uint32_t mask = ((digit - 1) >> 31) - 1;
    for (int n = 0; n < 8; n++) out.z.v[n] = mask & comb[0][1][n];
  }

  /** Affine coordinates of k * G, in the normal domain. */
  void multiplyBase(const Element &k, Element &x, Element &y) const {
    Point p, q;
    lookup(p, 0);
    for (int i = 63; i >= 0; i--) {
      add(p, p);
      uint32_t digit = 0;
      for (int j = 0; j < 4; j++) digit |= ((k.v[2 * j + i / 32] >> (i % 32)) & 1) << j;
      lookup(q, digit);
      add(p, q);
    }
    p_.invert(q.z, p.z);
    p_.mul(x, p.x, q.z);
    p_.mul(y, p.y, q.z);
    p_.leave(x, x);
    p_.leave(y, y);
    secureWipe(&p, sizeof(p));
    secureWipe(&q, sizeof(q));
  }

  Modulus256 p_;  ///< Arithmetic in the field of the curve.
  Modulus256 n_;  ///< Arithmetic modulo the group order.
  uint8_t d_[32];
  bool has_key_;
};

}  // namespace tinytls
