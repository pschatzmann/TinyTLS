// Tests for SHA-512, Ed25519, the shared field arithmetic and secure wiping.
// Vectors: FIPS 180-4, RFC 8032 section 7.1, RFC 7748 section 5.2.
#include "test_main.h"
#include "TinyTLS.h"

#include <fstream>
#include <iterator>

using namespace tinytls;
using namespace tinytls_test;

namespace {

std::string sha512_hex(const std::string &msg) {
  uint8_t out[64];
  Sha512 h;
  h.digest((const uint8_t *)msg.data(), msg.size(), out);
  return hex(out, 64);
}

struct Vector {
  const char *seed, *pub, *msg, *sig;
};

const Vector kRfc8032[] = {
    {"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd"
     "25bf5f0595bbe24655141438e7a100b"},
    {"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c3"
     "87b2eaeb4302aeeb00d291612bb0c00"},
    {"c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594"
     "a7c15e9716ed28dc027beceea1ec40a"},
};

/** Adds the group order to the scalar half of a signature. */
void addOrder(uint8_t *s) {
  auto l = unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
  int carry = 0;
  for (int i = 0; i < 32; i++) {
    carry += s[i] + l[i];
    s[i] = (uint8_t)carry;
    carry >>= 8;
  }
}

}  // namespace

TT_TEST(sha512_known_answers) {
  TT_CHECK(sha512_hex("abc") ==
           "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
           "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
  TT_CHECK(sha512_hex("") ==
           "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
           "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
  TT_CHECK(sha512_hex("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
                      "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu") ==
           "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
           "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909");
}

TT_TEST(sha512_incremental_matches_oneshot) {
  std::string msg(1000, 'x');
  for (size_t i = 0; i < msg.size(); i++) msg[i] = (char)(i * 7);
  for (size_t len = 0; len < 400; len++) {
    uint8_t inc[64];
    Sha512 h;
    size_t pos = 0, step = 1;
    while (pos < len) {
      size_t n = step < len - pos ? step : len - pos;
      h.update((const uint8_t *)msg.data() + pos, n);
      pos += n;
      step = step % 97 + 1;
    }
    h.finish(inc);
    TT_CHECK(hex(inc, 64) == sha512_hex(msg.substr(0, len)));
  }
}

TT_TEST(ed25519_rfc8032_vectors) {
  for (const Vector &v : kRfc8032) {
    auto seed = unhex(v.seed), msg = unhex(v.msg);
    uint8_t pub[32], sig[64];
    Ed25519 ed;
    TT_CHECK(!ed.publicKey(pub));
    TT_CHECK(!ed.sign(msg.data(), msg.size(), sig));  // no key yet
    ed.setKey(seed.data());
    TT_CHECK(ed.publicKey(pub));
    TT_CHECK_EQ_HEX(pub, 32, v.pub);
    TT_CHECK(ed.sign(msg.data(), msg.size(), sig));
    TT_CHECK_EQ_HEX(sig, 64, v.sig);
    TT_CHECK(Ed25519().verify(pub, msg.data(), msg.size(), sig));
    ed.clear();
    TT_CHECK(!ed.sign(msg.data(), msg.size(), sig));
  }
}

TT_TEST(ed25519_rejects_modified_input) {
  auto pub = unhex(kRfc8032[2].pub), msg = unhex(kRfc8032[2].msg), sig = unhex(kRfc8032[2].sig);
  Ed25519 ed;
  TT_CHECK(ed.verify(pub.data(), msg.data(), msg.size(), sig.data()));
  for (size_t bit = 0; bit < 512; bit += 5) {
    auto bad = sig;
    bad[bit / 8] ^= (uint8_t)(1 << (bit % 8));
    TT_CHECK(!ed.verify(pub.data(), msg.data(), msg.size(), bad.data()));
  }
  for (size_t bit = 0; bit < 256; bit += 5) {
    auto bad = pub;
    bad[bit / 8] ^= (uint8_t)(1 << (bit % 8));
    TT_CHECK(!ed.verify(bad.data(), msg.data(), msg.size(), sig.data()));
  }
  msg[1] ^= 1;
  TT_CHECK(!ed.verify(pub.data(), msg.data(), msg.size(), sig.data()));
}

TT_TEST(ed25519_rejects_non_canonical_encodings) {
  // S + L satisfies the same equation. Accepting it would make signatures malleable.
  auto pub = unhex(kRfc8032[1].pub), msg = unhex(kRfc8032[1].msg), sig = unhex(kRfc8032[1].sig);
  Ed25519 ed;
  addOrder(sig.data() + 32);
  TT_CHECK(!ed.verify(pub.data(), msg.data(), msg.size(), sig.data()));

  // With A = identity, R = identity and S = 0 the equation holds for every message,
  // so these cases show that the encoding itself is checked.
  std::vector<uint8_t> id(32, 0), zero(64, 0);
  id[0] = zero[0] = 1;
  TT_CHECK(ed.verify(id.data(), msg.data(), msg.size(), zero.data()));
  auto minus_zero = id;
  minus_zero[31] = 0x80;  // x = 0 with the sign bit set
  TT_CHECK(!ed.verify(minus_zero.data(), msg.data(), msg.size(), zero.data()));
  auto p_plus_1 = unhex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
  TT_CHECK(!ed.verify(p_plus_1.data(), msg.data(), msg.size(), zero.data()));
}

TT_TEST(field25519_reduces_edge_values) {
  Field25519 f;
  Field25519::Element a, b;
  uint8_t out[32];
  const std::string zero(64, '0');
  auto p = unhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
  f.unpack(a, p.data());
  f.pack(out, a);
  TT_CHECK(hex(out, 32) == zero);  // p = 0
  f.add(a, a, a);
  f.pack(out, a);
  TT_CHECK(hex(out, 32) == zero);  // 2p = 0
  f.set(a, 0);
  f.set(b, 1);
  f.sub(a, a, b);
  f.pack(out, a);
  TT_CHECK_EQ_HEX(out, 32, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");  // -1
  f.sqr(a, a);
  f.pack(out, a);
  TT_CHECK(out[0] == 1 && hex(out + 1, 31) == zero.substr(2));  // (-1)^2 = 1
}

TT_TEST(x25519_rfc7748_iterated) {
  uint8_t k[32] = {9}, u[32] = {9}, r[32];
  X25519 x;
  for (int i = 0; i < 1000; i++) {
    x.scalarmult(r, k, u);
    memcpy(u, k, 32);
    memcpy(k, r, 32);
  }
  TT_CHECK_EQ_HEX(k, 32, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
}

TT_TEST(x25519_rejects_low_order_points) {
  uint8_t priv[32], out[32], zero[32] = {0}, one[32] = {1};
  memset(priv, 0x42, sizeof(priv));
  X25519 x;
  TT_CHECK(!x.scalarmult(out, priv, zero));
  TT_CHECK(!x.scalarmult(out, priv, one));
}

TT_TEST(entropy_source_without_data_does_not_count) {
  struct Empty : EntropySource {
    int calls = 0;
    bool poll(uint8_t *, size_t, size_t *olen) override {
      calls++;
      *olen = 0;
      return true;
    }
  } empty;
  Entropy entropy;
  TT_CHECK(entropy.addSource(&empty));
  uint8_t out[48];
  TT_CHECK(entropy.getBytes(out, sizeof(out)));  // the platform source still delivers
  TT_CHECK(empty.calls == 1);
}

#ifdef TINYTLS_TEST_PKI
TT_TEST(ed25519_matches_openssl) {
  auto load = [](const std::string &name) {
    std::ifstream f(std::string(TINYTLS_TEST_PKI) + "/" + name, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)), {});
  };
  int compared = 0;
  for (int n : {0, 1, 32, 47, 48, 63, 64, 111, 112, 200, 1023}) {
    std::string base = "ed_" + std::to_string(n);
    auto key = load(base + ".key"), pub = load(base + ".pub"), msg = load(base + ".msg"),
         sig = load(base + ".sig");
    if (sig.empty()) continue;  // some openssl versions cannot sign this input
    // PKCS#8 and SubjectPublicKeyInfo end with the 32 raw key bytes.
    TT_CHECK(key.size() == 48 && pub.size() == 44 && sig.size() == 64 && msg.size() == (size_t)n);
    if (key.size() != 48 || pub.size() != 44 || sig.size() != 64) continue;
    Ed25519 ed;
    uint8_t own_pub[32], own_sig[64];
    ed.setKey(key.data() + 16);
    TT_CHECK(ed.publicKey(own_pub) && memcmp(own_pub, pub.data() + 12, 32) == 0);
    TT_CHECK(ed.sign(msg.data(), msg.size(), own_sig) && memcmp(own_sig, sig.data(), 64) == 0);
    TT_CHECK(ed.verify(pub.data() + 12, msg.data(), msg.size(), sig.data()));
    compared++;
  }
  TT_CHECK(compared >= 8);
}
#endif
