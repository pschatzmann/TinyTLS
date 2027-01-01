/**
 * @file server_session.h
 * TLS 1.3 server handshake (RFC 8446).
 */
#pragma once

#include <string.h>
#include "config.h"
#include "private_key.h"
#include "session.h"

namespace tinytls {

/**
 * @brief TLS 1.3 server session (RFC 8446).
 *
 * Supported: the cipher suites TLS_CHACHA20_POLY1305_SHA256 (preferred, because it is
 * faster and constant-time in software) and TLS_AES_128_GCM_SHA256, the X25519 key
 * exchange with HelloRetryRequest, ECDSA P-256 and Ed25519 certificates, KeyUpdate.
 *
 * Not supported: client certificates, pre-shared keys, 0-RTT, session resumption and
 * ALPN. Clients that only speak TLS 1.2 are refused.
 *
 * Applications normally use TinyTLSServer or SecureServer.
 */
class ServerSession : public SessionBase {
 public:
  /** Creates a server session. */
  ServerSession()
      : identity_(nullptr), state_(State::ClientHello), failure_(Error::Ok), out_len_(0), out_off_(0),
        send_ccs_(false), ccs_sent_(false), retried_(false), record_size_limit_(0), session_id_len_(0) {
    server_name_[0] = 0;
  }

  /** Wipes the secrets. */
  ~ServerSession() override { wipeServerSecrets(); }

  /** Sets the certificate and key. They must outlive the session. */
  void setIdentity(const ServerIdentity *identity) { identity_ = identity; }

  void reset() override {
    SessionBase::reset();
    wipeServerSecrets();
    state_ = State::ClientHello;
    failure_ = Error::Ok;
    out_len_ = out_off_ = 0;
    send_ccs_ = ccs_sent_ = retried_ = false;
    record_size_limit_ = 0;
    session_id_len_ = 0;
    server_name_[0] = 0;
  }

  /** Runs the handshake. After a failure, it sends an alert and keeps returning the error. */
  Error handshake() override {
    if (net_ == nullptr || rng_ == nullptr || identity_ == nullptr || !identity_->ready()) return Error::BadInput;
    if (failure_ != Error::Ok) return failure_;
    Error rc = run();
    if (rc != Error::Ok && rc != Error::WantRead && rc != Error::WantWrite) {
      failure_ = rc;
      wipeSecrets();
      wipeServerSecrets();
      sendFailureAlert(rc);
    }
    return rc;
  }

  /** The host name that the client asked for (SNI), or an empty string. */
  const char *serverName() const { return server_name_; }

 private:
  enum class State { ClientHello, Flight, ApplicationKeys, ClientFinished, Done };

  static constexpr uint16_t kExtServerName = 0x0000;
  static constexpr uint16_t kExtSupportedGroups = 0x000a;
  static constexpr uint16_t kExtSignatureAlgorithms = 0x000d;
  static constexpr uint16_t kExtSupportedVersions = 0x002b;
  static constexpr uint16_t kExtKeyShare = 0x0033;
  static constexpr uint16_t kGroupX25519 = 0x001d;
  static constexpr size_t kServerHelloSize = 128;  ///< 122 bytes with a session id of 32 bytes.

  Error run() {
    for (;;) {
      Error rc = flushOutput();
      if (rc != Error::Ok) return rc;
      const uint8_t *msg = nullptr;
      size_t mlen = 0;
      switch (state_) {
        case State::ClientHello:
          rc = readHandshake(msg, mlen);
          if (rc != Error::Ok) return rc;
          if (msg[0] != kHsClientHello || pt_len_ != 0) return Error::UnexpectedMessage;
          rc = processClientHello(msg, mlen);
          if (rc != Error::Ok) return rc;
          break;

        case State::Flight:  // the ServerHello is sent
          rc = buildFlight();
          if (rc != Error::Ok) return rc;
          state_ = State::ApplicationKeys;
          break;

        case State::ApplicationKeys: {  // the server Finished is sent
          uint8_t th[32];
          transcriptHash(th);
          const uint8_t *c_ap, *s_ap;
          deriveApplicationSecrets(th, c_ap, s_ap);
          memcpy(client_secret_, c_ap, 32);
          bool ok = tx_keys_.install(cipher_, s_ap);
          ks_.clear();
          if (!ok) return Error::Internal;
          state_ = State::ClientFinished;
          break;
        }

        case State::ClientFinished: {
          rc = readHandshake(msg, mlen);
          if (rc != Error::Ok) return rc;
          if (msg[0] != kHsFinished) return Error::UnexpectedMessage;
          uint8_t expected[32];
          finishedMac(finished_key_c_, expected);
          if (mlen != 4 + 32 || !equal(expected, msg + 4, 32)) return Error::BadFinished;
          if (pt_len_ != 0) return Error::UnexpectedMessage;  // the keys change here
          consumeHandshake();
          bool ok = rx_keys_.install(cipher_, client_secret_);
          secureWipe(client_secret_, sizeof(client_secret_));
          wipeSecrets();
          if (!ok) return Error::Internal;
          releaseBuffers();  // the messages of the handshake are larger than most data
          handshake_complete_ = true;
          state_ = State::Done;
          return Error::Ok;
        }

        case State::Done:
          return Error::Ok;
      }
    }
  }

  /** Sends the queued handshake bytes from hs_buf_, then a ChangeCipherSpec record if one is due. */
  Error flushOutput() {
    for (;;) {
      Error rc = flush();
      if (rc != Error::Ok) return rc;
      if (out_off_ < out_len_) {
        size_t n = out_len_ - out_off_ < tx_limit_ ? out_len_ - out_off_ : tx_limit_;
        rc = sendRecord(kTypeHandshake, hs_buf_.data() + out_off_, n);
        out_off_ += n;
      } else if (send_ccs_) {
        static const uint8_t ccs[1] = {1};
        rc = sendRecord(kTypeChangeCipherSpec, ccs, sizeof(ccs));
        send_ccs_ = false;
      } else {
        out_len_ = out_off_ = 0;
        return Error::Ok;
      }
      if (rc != Error::Ok) return rc;
    }
  }

  /** What the server needs from a ClientHello. */
  struct Offer {
    bool tls13 = false, x25519 = false, scheme = false;
    bool has_groups = false, has_schemes = false, has_shares = false;
    uint16_t cipher = 0;
    uint16_t record_size_limit = 0;
    const uint8_t *share = nullptr;
  };

  Error processClientHello(const uint8_t *m, size_t mlen) {
    Offer offer;
    Error rc = parseClientHello(m + 4, mlen - 4, offer);
    if (rc != Error::Ok) return rc;
    if (!offer.tls13) return Error::ProtocolVersion;
    if (!offer.has_groups || !offer.has_schemes || !offer.has_shares) return Error::BadClientHello;
    if (offer.cipher == 0 || !offer.x25519 || !offer.scheme) return Error::NoCommonParameters;

    bool retry = offer.share == nullptr;
    if (retried_ && (retry || offer.cipher != cipher_)) return Error::BadClientHello;
    cipher_ = offer.cipher;
    record_size_limit_ = offer.record_size_limit;
    transcript_.update(m, mlen);
    if (!ccs_sent_ && session_id_len_ != 0) send_ccs_ = ccs_sent_ = true;  // middlebox compatibility mode
    if (retry) {
      // The first ClientHello is replaced by its hash (RFC 8446 section 4.4.1).
      uint8_t hash[4 + 32] = {254, 0, 0, 32};
      transcriptHash(hash + 4);
      transcript_.reset();
      transcript_.update(hash, sizeof(hash));
      retried_ = true;
      consumeHandshake();
      return buildServerHello(true);  // the next message is another ClientHello
    }

    uint8_t peer[32];
    memcpy(peer, offer.share, 32);
    consumeHandshake();  // the buffer is reused for the output
    if (!rng_->random(x_priv_, sizeof(x_priv_))) return Error::EntropyFailed;
    X25519 x25519;
    bool ok = x25519.publicKey(x_priv_, x_pub_) && x25519.scalarmult(shared_, x_priv_, peer);
    secureWipe(x_priv_, sizeof(x_priv_));
    if (!ok) return Error::BadClientHello;  // low-order point
    rc = buildServerHello(false);
    if (rc != Error::Ok) return rc;

    const uint8_t *c_hs, *s_hs;
    deriveHandshakeSecrets(shared_, c_hs, s_hs);
    secureWipe(shared_, sizeof(shared_));
    memcpy(server_secret_, s_hs, 32);  // installed after the plaintext records are sent
    ok = rx_keys_.install(cipher_, c_hs);
    ks_.clear();
    state_ = State::Flight;
    return ok ? Error::Ok : Error::Internal;
  }

  Error parseClientHello(const uint8_t *b, size_t bl, Offer &offer) {
    // legacy_version, random, legacy_session_id, cipher_suites, compression, extensions
    if (bl < 2 + 32 + 1) return Error::BadClientHello;
    size_t o = 34;
    size_t sid_len = b[o++];
    if (sid_len > 32 || o + sid_len + 2 > bl) return Error::BadClientHello;
    memcpy(session_id_, b + o, sid_len);
    session_id_len_ = (uint8_t)sid_len;
    o += sid_len;

    size_t n = rd16(b + o);
    o += 2;
    if (n == 0 || n % 2 != 0 || o + n + 1 > bl) return Error::BadClientHello;
    if (listContains(b + o, n, TrafficKeys::CipherAes128GcmSha256)) offer.cipher = TrafficKeys::CipherAes128GcmSha256;
    if (listContains(b + o, n, TrafficKeys::CipherChaCha20Poly1305Sha256)) {
      offer.cipher = TrafficKeys::CipherChaCha20Poly1305Sha256;
    }
    o += n;

    n = b[o++];
    if (n == 0 || o + n > bl) return Error::BadClientHello;
    bool null_compression = n == 1 && b[o] == 0;
    o += n;
    if (o == bl) return Error::ProtocolVersion;  // no extensions: TLS 1.2 or older
    if (o + 2 > bl) return Error::BadClientHello;
    n = rd16(b + o);
    o += 2;
    if (o + n != bl) return Error::BadClientHello;

    uint32_t seen = 0;
    while (o < bl) {
      if (o + 4 > bl) return Error::BadClientHello;
      uint16_t type = rd16(b + o);
      size_t len = rd16(b + o + 2);
      o += 4;
      if (o + len > bl) return Error::BadClientHello;
      const uint8_t *d = b + o;
      o += len;
      bool ok = true;
      uint32_t bit = 0;
      switch (type) {
        case kExtServerName:
          bit = 1;
          ok = parseServerName(d, len);
          break;
        case kExtSupportedGroups:
          bit = 2;
          ok = offer.has_groups = isList16(d, len);
          offer.x25519 = ok && listContains(d + 2, len - 2, kGroupX25519);
          break;
        case kExtSignatureAlgorithms:
          bit = 4;
          ok = offer.has_schemes = isList16(d, len);
          offer.scheme = ok && listContains(d + 2, len - 2, identity_->key().scheme());
          break;
        case kExtSupportedVersions:
          bit = 8;
          ok = len >= 3 && d[0] == len - 1 && d[0] % 2 == 0;
          offer.tls13 = ok && listContains(d + 1, len - 1, 0x0304);
          break;
        case kExtKeyShare:
          bit = 16;
          ok = offer.has_shares = parseKeyShare(d, len, offer.share);
          break;
        case kExtRecordSizeLimit:
          bit = 32;
          ok = len == 2 && rd16(d) >= kMinRecordSizeLimit;
          if (ok) offer.record_size_limit = rd16(d);
          break;
        default:
          break;  // unknown extensions are ignored
      }
      if (!ok || (seen & bit) != 0) return Error::BadClientHello;
      seen |= bit;
    }
    if (offer.tls13 && !null_compression) return Error::BadClientHello;
    return Error::Ok;
  }

  /** True for a non-empty list of 16-bit values with a 16-bit length. */
  bool isList16(const uint8_t *d, size_t len) const {
    return len >= 4 && rd16(d) == len - 2 && len % 2 == 0;
  }

  bool listContains(const uint8_t *d, size_t len, uint16_t value) const {
    for (size_t i = 0; i + 2 <= len; i += 2) {
      if (rd16(d + i) == value) return true;
    }
    return false;
  }

  /** Finds the X25519 share. share stays null if the client sent shares for other groups only. */
  bool parseKeyShare(const uint8_t *d, size_t len, const uint8_t *&share) const {
    if (len < 2 || rd16(d) != len - 2) return false;
    size_t o = 2;
    while (o < len) {
      if (o + 4 > len) return false;
      uint16_t group = rd16(d + o);
      size_t n = rd16(d + o + 2);
      o += 4;
      if (n == 0 || o + n > len) return false;
      if (group == kGroupX25519) {
        if (n != 32 || share != nullptr) return false;
        share = d + o;
      }
      o += n;
    }
    return true;
  }

  /** Stores the host name for serverName(). Names that are too long are ignored. */
  bool parseServerName(const uint8_t *d, size_t len) {
    if (len < 5 || rd16(d) != len - 2) return false;
    size_t n = rd16(d + 3);
    if (d[2] != 0) return true;  // not a host_name
    if (n == 0 || 5 + n > len || memchr(d + 5, 0, n) != nullptr) return false;
    if (n > kMaxHostname) return true;
    memcpy(server_name_, d + 5, n);
    server_name_[n] = 0;
    return true;
  }

  /** Queues a ServerHello, or a HelloRetryRequest that asks for an X25519 share. */
  Error buildServerHello(bool retry) {
    if (!hs_buf_.reserve(kServerHelloSize)) return Error::OutOfMemory;
    uint8_t *m = hs_buf_.data();
    size_t o = 4;
    o = wr16(m, o, 0x0303);
    if (retry) {
      memcpy(m + o, kRetryRandom, 32);
    } else if (!rng_->random(m + o, 32)) {
      return Error::EntropyFailed;
    }
    o += 32;
    m[o++] = session_id_len_;
    memcpy(m + o, session_id_, session_id_len_);
    o += session_id_len_;
    o = wr16(m, o, cipher_);
    m[o++] = 0;  // compression
    o = wr16(m, o, retry ? 6 + 6 : 6 + 40);
    o = wr16(m, o, kExtSupportedVersions);
    o = wr16(m, o, 2);
    o = wr16(m, o, 0x0304);
    o = wr16(m, o, kExtKeyShare);
    o = wr16(m, o, retry ? 2 : 36);
    o = wr16(m, o, kGroupX25519);
    if (!retry) {
      o = wr16(m, o, 32);
      memcpy(m + o, x_pub_, 32);
      o += 32;
    }
    out_len_ = finishMessage(0, kHsServerHello, o);
    out_off_ = 0;
    return Error::Ok;
  }

  /** Queues EncryptedExtensions, Certificate, CertificateVerify and Finished. */
  Error buildFlight() {
    bool ok = tx_keys_.install(cipher_, server_secret_);
    secureWipe(server_secret_, sizeof(server_secret_));
    if (!ok) return Error::Internal;
    const size_t list_len = identity_->certificateListSize();
    const size_t flight = list_len + ServerIdentity::FlightOverhead;
    if (flight > kMaxHandshake) return Error::MessageTooLarge;
    if (!hs_buf_.reserve(flight)) return Error::OutOfMemory;
    uint8_t *m = hs_buf_.data();

    size_t start = 0;
    size_t o = wr16(m, start + 4, record_size_limit_ ? 6 : 0);  // length of the extensions
    if (record_size_limit_) {
      limitRecords(record_size_limit_);
      o = wr16(m, o, kExtRecordSizeLimit);
      o = wr16(m, o, 2);
      o = wr16(m, o, kMaxFragment + 1);
    }
    start = finishMessage(start, kHsEncryptedExtensions, o);

    o = start + 4;
    m[o++] = 0;  // certificate_request_context
    m[o++] = (uint8_t)(list_len >> 16);
    o = wr16(m, o, (uint32_t)(list_len & 0xffff));
    memcpy(m + o, identity_->certificateList(), list_len);
    start = finishMessage(start, kHsCertificate, o + list_len);

    uint8_t content[kSignedContentSize];
    signedContent(content);
    size_t sig_len = identity_->key().sign(content, sizeof(content), m + start + 8);
    if (sig_len == 0) return Error::BadPrivateKey;
    o = wr16(m, start + 4, identity_->key().scheme());
    o = wr16(m, o, (uint32_t)sig_len);
    start = finishMessage(start, kHsCertificateVerify, o + sig_len);

    finishedMac(finished_key_s_, m + start + 4);
    out_len_ = finishMessage(start, kHsFinished, start + 4 + 32);
    out_off_ = 0;
    return Error::Ok;
  }

  /** Writes the header of the message in hs_buf_[start, end) and adds it to the transcript. Returns end. */
  size_t finishMessage(size_t start, uint8_t type, size_t end) {
    uint8_t *m = hs_buf_.data() + start;
    size_t body = end - start - 4;
    m[0] = type;
    m[1] = (uint8_t)(body >> 16);
    m[2] = (uint8_t)(body >> 8);
    m[3] = (uint8_t)body;
    transcript_.update(m, end - start);
    return end;
  }

  void wipeServerSecrets() {
    secureWipe(shared_, sizeof(shared_));
    secureWipe(server_secret_, sizeof(server_secret_));
    secureWipe(client_secret_, sizeof(client_secret_));
  }

  /** Alert description for a handshake failure (RFC 8446 section 6.2), or 0 to send none. */
  uint8_t alertFor(Error e) const {
    switch (e) {
      case Error::ConnectionClosed:
      case Error::PeerCloseNotify:
      case Error::AlertReceived: return 0;
      case Error::UnexpectedMessage: return 10;
      case Error::InvalidRecord: return rx_keys_.active() ? 20 : 50;  // bad_record_mac, decode_error
      case Error::NoCommonParameters: return 40;                      // handshake_failure
      case Error::BadClientHello:
      case Error::MessageTooLarge: return 47;                         // illegal_parameter
      case Error::BadFinished: return 51;                             // decrypt_error
      case Error::ProtocolVersion: return 70;
      default: return 80;                                             // internal_error
    }
  }

  /** Best effort: the connection is given up anyway. */
  void sendFailureAlert(Error e) {
    uint8_t alert[2] = {2, alertFor(e)};
    if (alert[1] == 0 || tx_pending_) return;
    if (sendRecord(kTypeAlert, alert, sizeof(alert)) == Error::Ok) flush();
  }

  const ServerIdentity *identity_;
  State state_;
  Error failure_;
  size_t out_len_;  ///< Handshake bytes queued in hs_buf_.
  size_t out_off_;
  bool send_ccs_;
  bool ccs_sent_;
  bool retried_;  ///< A HelloRetryRequest was sent.
  uint16_t record_size_limit_;  ///< From the ClientHello, or 0.
  uint8_t session_id_len_;
  uint8_t shared_[32];
  uint8_t server_secret_[32];  ///< Handshake traffic secret until the ServerHello is sent.
  uint8_t client_secret_[32];  ///< Application traffic secret until the client Finished arrives.
  char server_name_[kMaxHostname + 1];
};

}  // namespace tinytls
