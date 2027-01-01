/**
 * @file private_key.h
 * Private key and certificate chain of a TLS server.
 */
#pragma once

#include <string.h>
#include <memory>
#include "config.h"
#include "ecdsa_p256_sign.h"
#include "ed25519.h"
#include "heap.h"
#include "sha256.h"
#include "wipe.h"
#include "x509.h"

namespace tinytls {

/**
 * @brief Private key for signatures: ECDSA on P-256 or Ed25519.
 *
 * Reads unencrypted keys in PKCS#8 form ("PRIVATE KEY") and, for P-256, in SEC 1 form
 * ("EC PRIVATE KEY"), as PEM or DER. RSA keys are not supported.
 */
class PrivateKey {
 public:
  /** TLS SignatureScheme code of ecdsa_secp256r1_sha256. */
  static constexpr uint16_t SchemeEcdsaP256 = 0x0403;
  /** TLS SignatureScheme code of ed25519. */
  static constexpr uint16_t SchemeEd25519 = 0x0807;
  /** Largest signature in bytes. */
  static constexpr size_t MaxSignatureSize = 72;

  /** Creates an empty key. */
  PrivateKey() : scheme_(0) {}

  PrivateKey(const PrivateKey &) = delete;
  PrivateKey &operator=(const PrivateKey &) = delete;

  /** Loads a key from PEM text or DER. */
  Error load(const uint8_t *buf, size_t len) {
    clear();
    if (buf == nullptr || len == 0) return Error::BadPrivateKey;
    if (buf[0] == 0x30) return loadDer(buf, len);
    uint8_t der[MaxDerSize];
    int n = PemReader(buf, len).next("PRIVATE KEY", der, sizeof(der));
    if (n == 0) n = PemReader(buf, len).next("EC PRIVATE KEY", der, sizeof(der));
    Error rc = n > 0 ? loadDer(der, (size_t)n) : Error::BadPrivateKey;
    secureWipe(der, sizeof(der));
    return rc;
  }

  /** Wipes the key. */
  void clear() {
    ec_.clear();
    ed_.clear();
    scheme_ = 0;
  }

  /** TLS SignatureScheme code of the signatures, or 0 without a key. */
  uint16_t scheme() const { return scheme_; }

  /** True if the public key belongs to this private key. */
  bool matches(const PublicKey &key) const {
    uint8_t x[32], y[32];
    if (scheme_ == SchemeEcdsaP256) return ec_.publicKey(x, y) && key.isEc(x, y);
    return scheme_ == SchemeEd25519 && ed_.publicKey(x) && key.isEd25519(x);
  }

  /** Signs a message. Returns the length of the signature, or 0 without a key. */
  size_t sign(const uint8_t *msg, size_t len, uint8_t sig[MaxSignatureSize]) const {
    if (scheme_ == SchemeEd25519) return ed_.sign(msg, len, sig) ? Ed25519::SignatureSize : 0;
    if (scheme_ != SchemeEcdsaP256) return 0;
    uint8_t digest[32], r[32], s[32];
    Sha256().digest(msg, len, digest);
    if (!ec_.sign(digest, r, s)) return 0;
    size_t o = 2;
    o = putInteger(sig, o, r);
    o = putInteger(sig, o, s);
    sig[0] = 0x30;
    sig[1] = (uint8_t)(o - 2);
    return o;
  }

 private:
  static constexpr size_t MaxDerSize = 256;

  Error loadDer(const uint8_t *der, size_t len) {
    const uint8_t *v, *inner;
    size_t vl, il;
    uint8_t tag;
    DerReader top(der, len);
    if (!top.expect(0x30, v, vl) || !top.atEnd()) return Error::BadPrivateKey;
    DerReader seq(v, vl);
    if (!seq.expect(0x02, inner, il) || !seq.next(tag, inner, il)) return Error::BadPrivateKey;
    if (tag == 0x04) return loadEc(inner, il);  // SEC 1: version, privateKey
    if (tag != 0x30) return Error::BadPrivateKey;

    // PKCS#8: version, algorithm, OCTET STRING with the key
    DerReader alg(inner, il);
    const uint8_t *oid, *curve, *key;
    size_t oid_len, curve_len, key_len;
    if (!alg.expect(0x06, oid, oid_len) || !seq.expect(0x04, key, key_len)) return Error::BadPrivateKey;
    DerReader content(key, key_len);
    if (is(oid, oid_len, detail::kEd25519, sizeof(detail::kEd25519))) {
      if (!content.expect(0x04, key, key_len) || key_len != 32) return Error::BadPrivateKey;
      ed_.setKey(key);
      scheme_ = SchemeEd25519;
      return Error::Ok;
    }
    if (!is(oid, oid_len, detail::kEcPublicKey, sizeof(detail::kEcPublicKey)) ||
        !alg.expect(0x06, curve, curve_len) ||
        !is(curve, curve_len, detail::kPrime256v1, sizeof(detail::kPrime256v1)) ||
        !content.expect(0x30, v, vl)) {
      return Error::BadPrivateKey;
    }
    DerReader ec(v, vl);
    if (!ec.expect(0x02, inner, il) || !ec.expect(0x04, key, key_len)) return Error::BadPrivateKey;
    return loadEc(key, key_len);
  }

  Error loadEc(const uint8_t *d, size_t len) {
    if (len != 32 || !ec_.setKey(d)) return Error::BadPrivateKey;
    scheme_ = SchemeEcdsaP256;
    return Error::Ok;
  }

  bool is(const uint8_t *v, size_t len, const uint8_t *oid, size_t oid_len) const {
    return len == oid_len && memcmp(v, oid, oid_len) == 0;
  }

  /** Appends a 32-byte number as a DER INTEGER: minimal length, with a zero byte if the top bit is set. */
  size_t putInteger(uint8_t *out, size_t o, const uint8_t v[32]) const {
    size_t skip = 0;
    while (skip < 31 && v[skip] == 0) skip++;
    size_t pad = v[skip] >> 7;
    out[o++] = 0x02;
    out[o++] = (uint8_t)(32 - skip + pad);
    if (pad) out[o++] = 0;
    memcpy(out + o, v + skip, 32 - skip);
    return o + 32 - skip;
  }

  uint16_t scheme_;
  EcdsaP256Signer ec_;
  Ed25519 ed_;
};

/**
 * @brief Certificate chain and private key that a TLS server presents.
 *
 * The server certificate needs a P-256 or Ed25519 key. The chain is sent as it is, so its
 * signatures can use algorithms that TinyTLS itself cannot verify. One identity can serve
 * any number of connections; it must outlive them.
 *
 * @code
 * ServerIdentity identity;
 * if (identity.load(cert_pem, key_pem) != Error::Ok) { // ... }
 * server.setIdentity(identity);
 * @endcode
 */
class ServerIdentity {
 public:
  /**
   * Bytes that the server sends together with the certificate list: EncryptedExtensions (12), the
   * Certificate header (8), CertificateVerify (8 and the signature) and Finished (36).
   */
  static constexpr size_t FlightOverhead = 12 + 8 + 8 + PrivateKey::MaxSignatureSize + 36;

  /** Creates an empty identity. */
  ServerIdentity() : size_(0) {}

  ServerIdentity(const ServerIdentity &) = delete;
  ServerIdentity &operator=(const ServerIdentity &) = delete;

  /**
   * Loads the chain and the key. The chain starts with the server certificate, followed by the
   * intermediate certificates (PEM), or it is a single DER certificate. Fails if the key does
   * not belong to the server certificate. Do not reload while a handshake is running.
   */
  Error load(const uint8_t *chain, size_t chain_len, const uint8_t *key, size_t key_len) {
    size_ = 0;
    key_.clear();
    if (chain == nullptr || chain_len == 0) return Error::X509BadCertificate;
    // The entries are never larger than the input plus the overhead of one entry.
    list_.reset(new HeapArray<uint8_t>(chain_len + EntryOverhead, Placement::Psram, Allocation::Later));
    if (!list_->tryAllocate()) return Error::OutOfMemory;
    size_t used = 0;
    if (chain[0] == 0x30) {
      memcpy(list_->data() + 3, chain, chain_len);
      used = finishEntry(0, chain_len);
    } else {
      PemReader pem(chain, chain_len);
      int n;
      while ((n = pem.next("CERTIFICATE", list_->data() + used + 3, list_->size() - used - EntryOverhead)) != 0) {
        if (n < 0) return Error::X509BadCertificate;
        used = finishEntry(used, (size_t)n);
      }
    }
    if (used == 0) return Error::X509BadCertificate;
    if (used + FlightOverhead > TINYTLS_MAX_HANDSHAKE_MESSAGE) return Error::MessageTooLarge;

    PublicKey leaf;
    const uint8_t *e = list_->data();
    Error rc = readPublicKey(e + 3, ((size_t)e[0] << 16) | ((size_t)e[1] << 8) | e[2], leaf);
    if (rc == Error::Ok) rc = key_.load(key, key_len);
    if (rc != Error::Ok) return rc;
    if (!key_.matches(leaf)) {
      key_.clear();
      return Error::BadPrivateKey;
    }
    size_ = used;
    return Error::Ok;
  }

  /** Loads the chain and the key from PEM strings. */
  Error load(const char *chain_pem, const char *key_pem) {
    if (chain_pem == nullptr || key_pem == nullptr) return Error::BadInput;
    return load((const uint8_t *)chain_pem, strlen(chain_pem), (const uint8_t *)key_pem, strlen(key_pem));
  }

  /** True after load() succeeded. */
  bool ready() const { return size_ != 0; }
  /** The chain as the certificate_list of a TLS 1.3 Certificate message, without its length. */
  const uint8_t *certificateList() const { return list_->data(); }
  /** Length of certificateList(). */
  size_t certificateListSize() const { return size_; }
  /** The private key. */
  const PrivateKey &key() const { return key_; }

 private:
  static constexpr size_t EntryOverhead = 5;  ///< 3 length bytes before and 2 extension bytes after.

  /** Adds the length and the empty extensions to the certificate at offset o + 3. */
  size_t finishEntry(size_t o, size_t len) {
    uint8_t *p = list_->data() + o;
    p[0] = (uint8_t)(len >> 16);
    p[1] = (uint8_t)(len >> 8);
    p[2] = (uint8_t)len;
    p[3 + len] = p[4 + len] = 0;
    return o + len + EntryOverhead;
  }

  /** Reads only the public key, so the signature algorithm of the issuer does not matter. */
  Error readPublicKey(const uint8_t *der, size_t len, PublicKey &key) const {
    const uint8_t *v;
    size_t vl;
    uint8_t tag;
    DerReader top(der, len);
    if (!top.expect(0x30, v, vl) || !top.atEnd()) return Error::X509BadCertificate;
    DerReader cert(v, vl);
    if (!cert.expect(0x30, v, vl)) return Error::X509BadCertificate;
    DerReader tbs(v, vl);
    if (!tbs.next(tag, v, vl)) return Error::X509BadCertificate;
    if (tag == 0xa0 && !tbs.next(tag, v, vl)) return Error::X509BadCertificate;  // optional version
    if (tag != 0x02) return Error::X509BadCertificate;                           // serialNumber
    for (int i = 0; i < 5; i++) {  // signature, issuer, validity, subject, subjectPublicKeyInfo
      if (!tbs.expect(0x30, v, vl)) return Error::X509BadCertificate;
    }
    return key.parse(v, vl);
  }

  std::unique_ptr<HeapArray<uint8_t>> list_;
  size_t size_;
  PrivateKey key_;
};

}  // namespace tinytls
