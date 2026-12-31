/**
 * @file ed25519.h
 * Ed25519 signatures (RFC 8032).
 */
#pragma once

#include <string.h>
#include "config.h"
#include "field25519.h"
#include "sha512.h"
#include "wipe.h"

namespace tinytls {

/**
 * @brief Ed25519 signatures (RFC 8032, the pure variant without a context).
 *
 * To sign, load the 32-byte secret seed with setKey(), then call sign(). The seed
 * must come from a strong random source; the seed is what an application stores.
 * To verify, call verify(); no key needs to be loaded for that.
 *
 * Signing always uses the public key that setKey() derived from the seed. An
 * interface that accepts the public key as an argument would leak the private
 * key if a wrong one were passed.
 *
 * Key generation and signing do not branch or index memory by secret data (see
 * Field25519 for the assumption on the multiply instruction). Verification works
 * on public data and is not constant-time. The class does not allocate memory. It
 * wipes the key when it is destroyed.
 *
 * @code
 * uint8_t seed[32], pub[32], sig[64];
 * drbg.random(seed, sizeof(seed));   // check the result!
 * Ed25519 ed;
 * ed.setKey(seed);
 * ed.publicKey(pub);
 * ed.sign(msg, msg_len, sig);
 * bool valid = ed.verify(pub, msg, msg_len, sig);
 * @endcode
 */
class Ed25519 {
 public:
  static constexpr size_t SeedSize = 32;       ///< Secret seed size in bytes.
  static constexpr size_t PublicKeySize = 32;  ///< Public key size in bytes.
  static constexpr size_t SignatureSize = 64;  ///< Signature size in bytes.

  /** Creates an object without a key. */
  Ed25519() : has_key_(false) { clear(); }

  /** Wipes the key. */
  ~Ed25519() { clear(); }

  Ed25519(const Ed25519 &) = delete;
  Ed25519 &operator=(const Ed25519 &) = delete;

  /** Loads the secret seed and derives the signing key and the public key. */
  void setKey(const uint8_t seed[SeedSize]) {
    Sha512 h;
    h.update(seed, SeedSize);
    h.finish(key_);
    key_[0] &= 248;
    key_[31] = (uint8_t)((key_[31] & 127) | 64);
    scalarmultBase(public_, key_);
    has_key_ = true;
  }

  /** Wipes the loaded key. */
  void clear() {
    secureWipe(key_, sizeof(key_));
    secureWipe(public_, sizeof(public_));
    has_key_ = false;
  }

  /** Copies the public key of the loaded seed. Returns false if no key is loaded. */
  bool publicKey(uint8_t pub[PublicKeySize]) const {
    if (!has_key_) return false;
    memcpy(pub, public_, PublicKeySize);
    return true;
  }

  /** Signs a message. Returns false if no key is loaded. sig must not overlap msg. */
  bool sign(const uint8_t *msg, size_t len, uint8_t sig[SignatureSize]) const {
    if (!has_key_) return false;
    uint8_t r[32], k[32];
    {
      Sha512 h;
      h.update(key_ + 32, 32);
      h.update(msg, len);
      finishScalar(h, r);
    }
    scalarmultBase(sig, r);
    challenge(sig, public_, msg, len, k);

    int64_t x[64];  // S = r + k * a (mod L)
    for (int i = 0; i < 64; i++) x[i] = i < 32 ? r[i] : 0;
    for (int i = 0; i < 32; i++) {
      for (int j = 0; j < 32; j++) x[i + j] += (int32_t)k[i] * key_[j];
    }
    reduce(sig + 32, x);
    secureWipe(x, sizeof(x));
    secureWipe(r, sizeof(r));
    return true;
  }

  /**
   * Verifies a signature. Returns false if it does not match, or if the public
   * key or the signature is not in canonical form.
   */
  bool verify(const uint8_t pub[PublicKeySize], const uint8_t *msg, size_t len,
              const uint8_t sig[SignatureSize]) const {
    const uint8_t *s = sig + 32;
    if (!belowOrder(s)) return false;
    Point p;
    if (!unpackNegative(p, pub)) return false;
    Cached a;
    fe_.add(a.y_plus_x, p.y, p.x);
    fe_.sub(a.y_minus_x, p.y, p.x);
    fe_.mul(a.t2d, p.t, constant(CurveTwoD));
    uint8_t k[32];
    challenge(sig, pub, msg, len, k);

    // R = s * B - k * A. The doublings are shared; the comb needs only the last 64.
    identity(p);
    for (int i = 252; i >= 0; i--) {  // k < L < 2^253
      bool add_a = ((k[i >> 3] >> (i & 7)) & 1) != 0;
      bool add_b = i < 64;
      dbl(p, add_a || add_b);
      if (add_a) add(p, a, add_b);
      if (add_b) {
        Cached b;
        lookup(b, combDigit(s, i));
        add(p, b, false);
      }
    }
    uint8_t r[32];
    pack(r, p);
    return memcmp(r, sig, 32) == 0;
  }

 private:
  typedef Field25519::Element Element;

  /** Point in extended coordinates: x = X/Z, y = Y/Z, T = XY/Z. */
  struct Point {
    Element x, y, z, t;
  };

  /** Point with Z = 1, prepared for addition: y + x, y - x and 2dxy. */
  struct Cached {
    Element y_plus_x, y_minus_x, t2d;
  };

  enum Constant { CurveD, CurveTwoD, SqrtMinusOne };

  // The tables below are printed by tests/tools/make_tables.py.
  const Element &constant(Constant which) const {
    static const Element values[3] = {
        {{0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
          0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203}},
        {{0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
          0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406}},
        {{0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
          0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83}}};
    return values[which];
  }

  static constexpr int CombSize = 16;

  /**
   * Loads table entry digit = d0 + 2 d1 + 4 d2 + 8 d3, the point
   * (d0 + d1 2^64 + d2 2^128 + d3 2^192) B. Reads the whole table, so the memory
   * access pattern does not depend on the digit.
   */
  void lookup(Cached &out, uint32_t digit) const {
    static const uint16_t comb[CombSize][3][16] = {
        {{0x0001, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000},
         {0x0001, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000},
         {0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000}},
        {{0x3b85, 0xf58c, 0x93c6, 0x2fbc, 0x0e19, 0xfb8c, 0x2dc6, 0xcf93,
          0x42c2, 0x643d, 0x4898, 0x270b, 0xba65, 0x33d4, 0x9d3a, 0x07cf},
         {0x913e, 0xd740, 0x3905, 0x9d10, 0xbeb3, 0xd140, 0x9f05, 0xfd39,
          0x8a09, 0x688f, 0x8434, 0xa5c1, 0x1267, 0x98f8, 0x2f92, 0x44fd},
         {0xaa68, 0x877a, 0x1205, 0xabc9, 0xc49e, 0xccaa, 0xe823, 0x26d9,
          0x598c, 0xdd43, 0x7dcb, 0x5a1b, 0x65a8, 0x9f0c, 0x7b68, 0x6f11}},
        {{0xf515, 0x77d1, 0x65e7, 0xcd2a, 0x60f1, 0x8faa, 0x9187, 0x5489,
          0x06e5, 0xdabc, 0x3bbc, 0xb1b7, 0xc9fb, 0xa97c, 0x78cb, 0x6548},
         {0xb0fe, 0x8df6, 0x8ec7, 0x5113, 0xf51b, 0xe575, 0xda89, 0x5397,
          0xf1b9, 0x717a, 0x7a1d, 0x0920, 0xd650, 0x2b20, 0xfdba, 0x2102},
         {0xe6a1, 0x055c, 0xe405, 0x969e, 0xad29, 0x1251, 0xa768, 0x36bc,
          0xa415, 0xaa7d, 0xf517, 0x3a1a, 0xb2ba, 0x29ec, 0x25db, 0x0ad7}},
        {{0x59e8, 0x601e, 0xc585, 0x0055, 0x0e60, 0x6648, 0x342b, 0x8793,
          0xe44c, 0xfe45, 0xaad0, 0x3e14, 0xcf2b, 0x4813, 0xd8e6, 0x26ea},
         {0x62a4, 0x9c84, 0xb8b6, 0xcb75, 0x1cd7, 0x67d3, 0x6fc5, 0x2dd8,
          0x42f6, 0x8813, 0x72ec, 0xcd19, 0x2f2f, 0x0fc1, 0xb597, 0x0975},
         {0xa743, 0xda5b, 0x2303, 0x63cf, 0xba6e, 0x52f1, 0x9d81, 0x04bf,
          0x67da, 0xaa73, 0x90d0, 0x3337, 0xc5ea, 0x9df6, 0x7047, 0x5346}},
        {{0x8ea2, 0xacad, 0x04bf, 0x583b, 0xe884, 0x148b, 0x43e8, 0x29b7,
          0xc5db, 0x0810, 0x583b, 0x2b1e, 0xbbaa, 0x8eb3, 0x49e5, 0x2b54},
         {0xbe47, 0xeb3d, 0x7562, 0x5f3a, 0xa0b8, 0x8ebd, 0x3854, 0xf7ea,
          0x7299, 0x4574, 0xe531, 0x00c3, 0xd551, 0x1627, 0xe9e7, 0x1304},
         {0x9cfe, 0x6adc, 0x14d2, 0x7898, 0xdd0b, 0x8b48, 0xab3f, 0x3c1b,
          0xc60a, 0xf979, 0xe1ff, 0xda0f, 0xd693, 0x7c2d, 0xde2d, 0x4468}},
        {{0x6748, 0xe3bc, 0x278d, 0x2118, 0x0ef7, 0xd0b2, 0xfd60, 0xe71f,
          0xb198, 0xc67b, 0xbe51, 0xf551, 0x3d4d, 0xd054, 0x3664, 0x26a1},
         {0x39ee, 0x13a3, 0x2d3b, 0x2952, 0x9529, 0x6cd8, 0x2550, 0x8552,
          0xf0f1, 0xacf4, 0x3ad4, 0xdfea, 0x742e, 0x7942, 0x6bba, 0x49d7},
         {0xe61d, 0x8d56, 0x4233, 0x14fa, 0x299a, 0xc351, 0x3946, 0x191d,
          0xb185, 0xa7ad, 0x576d, 0x247d, 0xedc2, 0xa8fc, 0xafe3, 0x4e1f}},
        {{0x044c, 0x236a, 0x053d, 0x15e7, 0x87e3, 0x3b8d, 0xbcb1, 0x3cdd,
          0xa828, 0xd321, 0x60d2, 0x5199, 0xbba4, 0x0fc5, 0x9a0f, 0x4e55},
         {0x701c, 0x9c12, 0xe876, 0xfe00, 0x3b5f, 0x039c, 0xdc0a, 0x95dc,
          0xeb1b, 0x0c02, 0x454b, 0xc169, 0x530c, 0x5f87, 0x21d3, 0x7270},
         {0x241e, 0x27df, 0x0407, 0xa571, 0x0d36, 0xb290, 0xefaa, 0xdf45,
          0x9ade, 0x60a6, 0xdb5c, 0xfe6e, 0xc01d, 0x07bb, 0xb730, 0x64fc}},
        {{0x90ca, 0x6fd3, 0x58cc, 0x38ef, 0x98fc, 0x171a, 0x6575, 0xef78,
          0xd65f, 0xc442, 0xb78f, 0x8850, 0x86ef, 0x6fd0, 0xc66d, 0x6f34},
         {0xdc04, 0x3898, 0xcbb4, 0x93f3, 0xb727, 0x4307, 0xffb2, 0x0791,
          0x981d, 0xce34, 0x8096, 0xd7bd, 0x9f6d, 0x8b84, 0x8b8e, 0x0b59},
         {0xf689, 0x0cc2, 0xc18a, 0x11cf, 0xce2a, 0xb529, 0x4607, 0x8111,
          0x5940, 0xc00b, 0xc046, 0x0a9b, 0x66c8, 0xb1ac, 0x28b0, 0x4121}},
        {{0x1ac0, 0xc80c, 0xcc9d, 0xa66d, 0xa436, 0x1b38, 0x5cf4, 0x97a0,
          0xd7c6, 0x95db, 0xf3be, 0xa7eb, 0x7dab, 0x8d7e, 0xb8f6, 0x7da0},
         {0x75a6, 0x3856, 0x2014, 0xef78, 0xa9e8, 0xaafd, 0x9f30, 0xa264,
          0xa8cb, 0x5cdf, 0xeb50, 0x4cd1, 0xc0b3, 0x1d4d, 0x5aba, 0x4611},
         {0xda76, 0xc3b5, 0x1953, 0xd40f, 0x9e9b, 0x2111, 0x6f73, 0x1dac,
          0x5960, 0xfeb2, 0x6021, 0x03cc, 0x4b4b, 0x8367, 0x887e, 0x5a5f}},
        {{0xc1f4, 0x0ca2, 0x6018, 0x0a8d, 0xdf40, 0xcc68, 0xb0db, 0x815e,
          0x4e99, 0xb82f, 0x7a47, 0xd7e6, 0x15c0, 0x607f, 0x2890, 0x45a0},
         {0xf184, 0xfd41, 0x66d1, 0xfef3, 0xe11e, 0x01cf, 0x4a11, 0x8b69,
          0xa74d, 0x0150, 0xe15e, 0x4b39, 0x51ba, 0x6ad3, 0xf03d, 0x4013},
         {0x65cc, 0x6ee0, 0x82dc, 0xbd02, 0xe646, 0x224a, 0x94fd, 0x36b9,
          0xe874, 0xfebc, 0x9ad8, 0x534e, 0x6e4f, 0xd9f0, 0x55c1, 0x4822}},
        {{0xf800, 0x71ce, 0xeacf, 0x3c03, 0xfebb, 0xca8a, 0x7544, 0x9036,
          0xc477, 0x6a29, 0xea28, 0x383f, 0x5462, 0xbc65, 0x93b0, 0x4e85},
         {0x638c, 0xa3e5, 0x114a, 0x12de, 0xf20d, 0x29c4, 0x4aa9, 0xba2a,
          0x13a3, 0x7b8b, 0xd29d, 0x56b0, 0x7944, 0x7b9b, 0x1a49, 0x6bb9},
         {0xd206, 0xc5e7, 0xe646, 0x2a49, 0xc445, 0x9263, 0xf9cd, 0xb13e,
          0x529e, 0xedab, 0x6ce8, 0x50ab, 0xe39b, 0xb0eb, 0x7d79, 0x20cf}},
        {{0x5c48, 0x8ae7, 0x8f4e, 0xcbd2, 0x0b60, 0x4400, 0x0291, 0x3cde,
          0x2170, 0x98bc, 0xb9c8, 0x373b, 0x0886, 0x9f57, 0x8853, 0x7c11},
         {0x7dca, 0xf0fe, 0x939d, 0x7db4, 0x51ce, 0xcba9, 0xb90f, 0xf50e,
          0x1d1d, 0x357e, 0xe61c, 0x098b, 0x469d, 0x8899, 0x6237, 0x0235},
         {0x4c03, 0xe15a, 0xeffa, 0x20f6, 0x8e05, 0x3c77, 0x0a94, 0x2f47,
          0xde67, 0xfc99, 0x0a03, 0x79f5, 0x1483, 0xd106, 0x0188, 0x38d2}},
        {{0x15df, 0x0e63, 0x11ad, 0x23e8, 0xb290, 0xe2ae, 0x0d05, 0x0b65,
          0x586c, 0xa75d, 0x0f59, 0xb7ba, 0x4dee, 0x5e1f, 0xedd4, 0x043e},
         {0x3217, 0xc707, 0x47f2, 0xf6c1, 0xd20c, 0xf3af, 0xb919, 0xc651,
          0xf802, 0x7041, 0xdbfd, 0x258f, 0x073e, 0x4f45, 0x4fa9, 0x173c},
         {0xf9c4, 0x928d, 0xea60, 0x3d71, 0x562d, 0x3373, 0x7806, 0x5b7e,
          0x52b2, 0xa295, 0x514c, 0xd9b0, 0xc472, 0x993c, 0x7024, 0x1e2a}},
        {{0x811f, 0xd45c, 0x0fbc, 0x601a, 0x0803, 0x92ec, 0xbc7d, 0x24b7,
          0x407f, 0x17d2, 0xe62b, 0xa0ca, 0x5b26, 0x0622, 0x43ee, 0x5fcb},
         {0xfba4, 0x3509, 0x09b9, 0x3105, 0x1b75, 0x0563, 0xb376, 0x0d8d,
          0x1c87, 0x5240, 0xccba, 0x97de, 0xe773, 0x11b2, 0x49f4, 0x0446},
         {0x215f, 0x9598, 0x24ad, 0x0c0d, 0x628c, 0xcc36, 0x9026, 0x1b7f,
          0xdcea, 0x7016, 0x2f55, 0x338e, 0xe58f, 0x5cc0, 0x1bfa, 0x0c8a}},
        {{0x104c, 0x681d, 0x03b5, 0x8de7, 0xcb45, 0x1263, 0x7a59, 0x3d2f,
          0x6c63, 0x1ce5, 0x0c17, 0xae71, 0xe6ca, 0xfcc3, 0x7c7e, 0x6b85},
         {0x01c0, 0x8b28, 0x56b4, 0x79d2, 0x0fc4, 0x3c40, 0xbeac, 0x7e9f,
          0xba41, 0x4733, 0xab1d, 0xa751, 0x8aca, 0xdd41, 0x2bf5, 0x09de},
         {0x687f, 0xeff0, 0x0ff3, 0x3bf1, 0x7ba2, 0xf1e3, 0xea34, 0x5eba,
          0x034d, 0x1d66, 0x6126, 0xe49e, 0x42ca, 0xc3b2, 0x6e2a, 0x5b46}},
        {{0xb842, 0x47fb, 0xeb67, 0x137e, 0x1a8b, 0x6081, 0x5c75, 0x79df,
          0xc89a, 0x71f8, 0xa76f, 0x5a2b, 0xffc2, 0x3bc8, 0x2a56, 0x0995},
         {0xf83c, 0xdc7e, 0xcb4b, 0xa2a8, 0xc226, 0x5f93, 0xc6fa, 0x96b5,
          0xe3a5, 0x0664, 0xeb1b, 0xd4eb, 0xcf2f, 0xe5c6, 0x4adc, 0x409b},
         {0x50c4, 0x8343, 0x3db9, 0x44d5, 0x05b4, 0xa5f5, 0x9305, 0x8929,
          0xff2f, 0x5949, 0xfaa2, 0xfb22, 0x7d64, 0x0465, 0x68a7, 0x69b9}},
    };
    Element *part[3] = {&out.y_plus_x, &out.y_minus_x, &out.t2d};
    for (int j = 0; j < 3; j++) fe_.set(*part[j], 0);
    for (uint32_t i = 0; i < CombSize; i++) {
      int32_t mask = -(int32_t)(((i ^ digit) - 1) >> 31);  // all ones when i == digit
      for (int j = 0; j < 3; j++) {
        for (int n = 0; n < 16; n++) part[j]->v[n] |= mask & comb[i][j][n];
      }
    }
  }

  /** Bits i, i + 64, i + 128 and i + 192 of a scalar. */
  uint32_t combDigit(const uint8_t s[32], int i) const {
    uint32_t digit = 0;
    for (int j = 0; j < 4; j++) digit |= (uint32_t)((s[8 * j + (i >> 3)] >> (i & 7)) & 1) << j;
    return digit;
  }

  void identity(Point &p) const {
    fe_.set(p.x, 0);
    fe_.set(p.y, 1);
    fe_.set(p.z, 1);
    fe_.set(p.t, 0);
  }

  /** p = 2p. The result has a valid t only if need_t is set; the input t is not used. */
  void dbl(Point &p, bool need_t) const {
    Element e, g, h;
    fe_.add(e, p.x, p.y);
    fe_.sqr(e, e);
    fe_.sqr(p.x, p.x);
    fe_.sqr(p.y, p.y);
    fe_.sqr(p.z, p.z);
    fe_.add(p.z, p.z, p.z);
    fe_.add(h, p.x, p.y);
    fe_.sub(e, h, e);
    fe_.sub(g, p.x, p.y);
    fe_.add(p.z, p.z, g);  // f
    finish(p, e, p.z, g, h, need_t);
    secureWipe(&e, sizeof(e));
  }

  /** p = p + q. Needs a valid p.t. Complete: also correct for equal points and the identity. */
  void add(Point &p, const Cached &q, bool need_t) const {
    Element e, f, g, h;
    fe_.sub(e, p.y, p.x);
    fe_.mul(e, e, q.y_minus_x);
    fe_.add(h, p.y, p.x);
    fe_.mul(h, h, q.y_plus_x);
    fe_.mul(p.t, p.t, q.t2d);
    fe_.add(p.z, p.z, p.z);
    fe_.sub(f, p.z, p.t);
    fe_.add(g, p.z, p.t);
    p.x = e;
    fe_.sub(e, h, p.x);
    fe_.add(h, h, p.x);
    finish(p, e, f, g, h, need_t);
  }

  /** Common last step: X = EF, Y = GH, Z = FG, T = EH. f may be p.z. */
  void finish(Point &p, const Element &e, const Element &f, const Element &g, const Element &h,
              bool need_t) const {
    fe_.mul(p.x, e, f);
    fe_.mul(p.y, g, h);
    if (need_t) fe_.mul(p.t, e, h);
    fe_.mul(p.z, f, g);
  }

  /** Writes the encoding of s * B. */
  void scalarmultBase(uint8_t out[32], const uint8_t s[32]) const {
    Point p;
    Cached q;
    identity(p);
    for (int i = 63; i >= 0; i--) {
      dbl(p, true);
      lookup(q, combDigit(s, i));
      add(p, q, false);
    }
    pack(out, p);
    secureWipe(&p, sizeof(p));
    secureWipe(&q, sizeof(q));
  }

  /** Encodes a point: y, with the lowest bit of x in the top bit. */
  void pack(uint8_t out[32], const Point &p) const {
    Element zi, t;
    uint8_t x[32];
    fe_.invert(zi, p.z);
    fe_.mul(t, p.x, zi);
    fe_.pack(x, t);
    fe_.mul(t, p.y, zi);
    fe_.pack(out, t);
    out[31] ^= (uint8_t)((x[0] & 1) << 7);
    secureWipe(&zi, sizeof(zi));
  }

  /** Decodes -A from the encoding of A. Returns false if it is not a canonical encoding of a point. */
  bool unpackNegative(Point &p, const uint8_t in[32]) const {
    Element u, v, t, check;
    uint8_t bytes[32], other[32];
    fe_.unpack(p.y, in);
    fe_.pack(bytes, p.y);
    bytes[31] |= in[31] & 0x80;
    if (memcmp(bytes, in, 32) != 0) return false;  // y >= p

    // x^2 = u / v = (y^2 - 1) / (d y^2 + 1); candidate x = u v^3 (u v^7)^((p - 5) / 8)
    fe_.set(p.z, 1);
    fe_.sqr(u, p.y);
    fe_.mul(v, u, constant(CurveD));
    fe_.sub(u, u, p.z);
    fe_.add(v, v, p.z);
    fe_.sqr(t, v);
    fe_.mul(t, t, v);
    fe_.mul(p.x, t, u);  // u v^3
    fe_.sqr(t, t);
    fe_.mul(t, t, v);
    fe_.mul(t, t, u);  // u v^7
    fe_.pow22523(t, t);
    fe_.mul(p.x, p.x, t);

    fe_.pack(bytes, u);
    fe_.sqr(check, p.x);
    fe_.mul(check, check, v);
    fe_.pack(other, check);
    if (memcmp(bytes, other, 32) != 0) {
      fe_.mul(p.x, p.x, constant(SqrtMinusOne));
      fe_.sqr(check, p.x);
      fe_.mul(check, check, v);
      fe_.pack(other, check);
      if (memcmp(bytes, other, 32) != 0) return false;  // not on the curve
    }

    int sign = in[31] >> 7;
    fe_.pack(bytes, p.x);
    uint8_t acc = 0;
    for (int i = 0; i < 32; i++) acc |= bytes[i];
    if (acc == 0 && sign) return false;  // -0 is not canonical
    if ((bytes[0] & 1) == sign) {
      fe_.set(t, 0);
      fe_.sub(p.x, t, p.x);
    }
    fe_.mul(p.t, p.x, p.y);
    return true;
  }

  /** k = SHA-512(R | A | msg) mod L. */
  void challenge(const uint8_t r[32], const uint8_t pub[32], const uint8_t *msg, size_t len,
                 uint8_t k[32]) const {
    Sha512 h;
    h.update(r, 32);
    h.update(pub, 32);
    h.update(msg, len);
    finishScalar(h, k);
  }

  /** Completes a hash and reduces the digest modulo L. */
  void finishScalar(Sha512 &h, uint8_t out[32]) const {
    uint8_t digest[64];
    int64_t x[64];
    h.finish(digest);
    for (int i = 0; i < 64; i++) x[i] = digest[i];
    reduce(out, x);
    secureWipe(digest, sizeof(digest));
    secureWipe(x, sizeof(x));
  }

  /** The group order L = 2^252 + 27742317777372353535851937790883648493. */
  const uint8_t *order() const {
    static const uint8_t l[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
                                  0xa2, 0xde, 0xf9, 0xde, 0x14, 0,    0,    0,    0,    0,    0,
                                  0,    0,    0,    0,    0,    0,    0,    0,    0,    0x10};
    return l;
  }

  /** True if s < L. s is public. */
  bool belowOrder(const uint8_t s[32]) const {
    const uint8_t *l = order();
    for (int i = 31; i >= 0; i--) {
      if (s[i] != l[i]) return s[i] < l[i];
    }
    return false;
  }

  /** Reduces x, a number with 64 limbs in radix 2^8, modulo L. Overwrites x. */
  void reduce(uint8_t out[32], int64_t x[64]) const {
    const uint8_t *l = order();
    int64_t carry;
    for (int i = 63; i >= 32; i--) {
      carry = 0;
      int j;
      for (j = i - 32; j < i - 12; j++) {
        x[j] += carry - 16 * x[i] * l[j - (i - 32)];
        carry = (x[j] + 128) >> 8;
        x[j] -= carry * 256;
      }
      x[j] += carry;
      x[i] = 0;
    }
    carry = 0;
    int64_t top = x[31] >> 4;
    for (int j = 0; j < 32; j++) {
      x[j] += carry - top * l[j];
      carry = x[j] >> 8;
      x[j] &= 255;
    }
    for (int j = 0; j < 32; j++) x[j] -= carry * l[j];
    for (int j = 0; j < 32; j++) {
      x[j + 1] += x[j] >> 8;
      out[j] = (uint8_t)(x[j] & 255);
    }
  }

  Field25519 fe_;
  uint8_t key_[64];     ///< Clamped scalar, followed by the nonce prefix.
  uint8_t public_[32];  ///< Public key of the loaded seed.
  bool has_key_;
};

}  // namespace tinytls
