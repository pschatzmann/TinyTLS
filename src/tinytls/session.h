/**
 * @file session.h
 * TLS 1.3 sessions (RFC 8446): the record layer and key schedule that client and server
 * share, and the client handshake. The server handshake is in server_session.h.
 *
 * The session is resumable. Every operation that would block returns
 * Error::WantRead or Error::WantWrite, and the next call continues where the
 * previous one stopped.
 *
 * Scope: cipher suites TLS_AES_128_GCM_SHA256 and
 * TLS_CHACHA20_POLY1305_SHA256; X25519 key exchange; no client
 * certificates, PSK, 0-RTT or resumption.
 */
#pragma once

#include <string.h>
#include "bignum.h"
#include "chachapoly.h"
#include "config.h"
#include "drbg.h"
#include "gcm.h"
#include "heap.h"
#include "hkdf.h"
#include "sha256.h"
#include "transport.h"
#include "x25519.h"
#include "x509.h"
#include "wipe.h"

namespace tinytls {

/**
 * @brief AEAD keys for one direction of the TLS 1.3 record layer.
 *
 * install() derives the key and IV from a traffic secret and starts a fresh record
 * sequence. seal() and open() protect records in place; the nonce is the IV XORed
 * with the 64-bit sequence number. The class is internal to the session.
 *
 * The current secret is kept so that KeyUpdate can derive the next one. The key
 * material is wiped on reset() and on destruction.
 */
class TrafficKeys {
 public:
  /** TLS_AES_128_GCM_SHA256 cipher suite code point. */
  static constexpr uint16_t CipherAes128GcmSha256 = 0x1301;
  /** TLS_CHACHA20_POLY1305_SHA256 cipher suite code point. */
  static constexpr uint16_t CipherChaCha20Poly1305Sha256 = 0x1303;

  /** Creates inactive keys. */
  TrafficKeys() : active_(false), cipher_(0), seq_(0) {
    memset(secret_, 0, sizeof(secret_));
    memset(key_, 0, sizeof(key_));
    memset(iv_, 0, sizeof(iv_));
  }

  /** Wipes the key material. */
  ~TrafficKeys() {
    secureWipe(secret_, sizeof(secret_));
    secureWipe(key_, sizeof(key_));
    secureWipe(iv_, sizeof(iv_));
  }

  TrafficKeys(const TrafficKeys &) = delete;
  TrafficKeys &operator=(const TrafficKeys &) = delete;

  /** Derives key and IV from a traffic secret and starts a new sequence. */
  bool install(uint16_t cipher, const uint8_t secret[32]) {
    size_t key_len = cipher == CipherAes128GcmSha256 ? 16 : 32;
    memcpy(secret_, secret, 32);
    if (!hkdf_.expandLabel(secret, "key", nullptr, 0, key_, key_len)) return false;
    if (!hkdf_.expandLabel(secret, "iv", nullptr, 0, iv_, 12)) return false;
    cipher_ = cipher;
    seq_ = 0;
    if (cipher == CipherAes128GcmSha256) {
      if (!gcm_.setKey(key_, 128)) return false;
    } else {
      cp_.setKey(key_);
    }
    active_ = true;
    return true;
  }

  /** True once install() has succeeded. */
  bool active() const { return active_; }
  /** Cipher suite code point. */
  uint16_t cipher() const { return cipher_; }
  /** Current traffic secret (updated by KeyUpdate). */
  const uint8_t *secret() const { return secret_; }
  /** Record sequence number. */
  uint64_t sequence() const { return seq_; }
  /** Counts one record. */
  void advance() { seq_++; }

  /** AEAD-encrypts buf in place and writes the 16-byte tag. */
  bool seal(const uint8_t *aad, size_t aad_len, uint8_t *buf, size_t len, uint8_t tag[16]) {
    uint8_t nonce[12];
    makeNonce(nonce);
    if (cipher_ == CipherAes128GcmSha256) {
      return gcm_.encrypt(nonce, 12, aad, aad_len, buf, len, buf, tag);
    }
    cp_.encrypt(nonce, aad, aad_len, buf, len, buf, tag);
    return true;
  }

  /** AEAD-verifies and decrypts buf in place. */
  Error open(const uint8_t *aad, size_t aad_len, uint8_t *buf, size_t len, const uint8_t tag[16]) {
    uint8_t nonce[12];
    makeNonce(nonce);
    if (cipher_ == CipherAes128GcmSha256) {
      return gcm_.decrypt(nonce, 12, aad, aad_len, buf, len, tag, buf);
    }
    return cp_.decrypt(nonce, aad, aad_len, buf, len, tag, buf);
  }

  /** Clears the state; the keys become inactive. */
  void reset() {
    secureWipe(secret_, sizeof(secret_));
    secureWipe(key_, sizeof(key_));
    secureWipe(iv_, sizeof(iv_));
    active_ = false;
    seq_ = 0;
  }

 private:
  void makeNonce(uint8_t nonce[12]) const {
    memcpy(nonce, iv_, 12);
    for (int i = 0; i < 8; i++) nonce[4 + i] ^= (uint8_t)(seq_ >> (56 - 8 * i));
  }

  bool active_;
  uint16_t cipher_;
  uint8_t secret_[32];
  uint8_t key_[32];
  uint8_t iv_[12];
  uint64_t seq_;
  Gcm gcm_;
  ChaCha20Poly1305 cp_;
  Hkdf hkdf_;  ///< Key-derivation helper (member, not a per-call local).
};

/**
 * @brief Common part of the TLS 1.3 client and server sessions (RFC 8446).
 *
 * Contains the record layer, the key schedule, application data, KeyUpdate and alerts. A
 * subclass implements handshake() for its role.
 *
 * The session runs over a Transport and draws randomness from a Drbg. Every
 * operation that would block returns Error::WantRead or Error::WantWrite, and the
 * next call continues where the previous one stopped. This keeps the session
 * usable from a single-threaded Arduino loop.
 */
class SessionBase {
 public:
  /** Creates a session. */
  SessionBase()
      : net_(nullptr), rng_(nullptr), hkdf_(), hmac_(), ks_(kKsSize), handshake_complete_(false), cipher_(0),
        peer_close_notify_(false), peer_alert_(0), rx_error_(Error::Ok), close_notify_sent_(false), idle_records_(0),
        rx_hdr_have_(0), rx_buf_(0, Placement::Psram, Allocation::Later), rx_have_(0),
        pt_type_(0), pt_off_(0), pt_len_(0), hs_buf_(0, Placement::Psram, Allocation::Later),
        hs_have_(0), hs_need_(0),
        tx_buf_(0, Placement::Psram, Allocation::Later), tx_len_(0), tx_off_(0), tx_pending_(false),
        tx_user_len_(0), tx_limit_(kMaxSend) {}

  /** Wipes the handshake secrets. */
  virtual ~SessionBase() { wipeSecrets(); }

  SessionBase(const SessionBase &) = delete;
  SessionBase &operator=(const SessionBase &) = delete;

  /** Sets the transport and random source, which must outlive the session. Call before handshake(). */
  void bind(Transport *net, Drbg *rng) {
    net_ = net;
    rng_ = rng;
  }

  /**
   * Frees the buffers, with all data in them. They are allocated again when they are needed.
   * Call it when the connection is not used any more.
   */
  void releaseBuffers() {
    rx_buf_.release();
    hs_buf_.release();
    tx_buf_.release();
    hs_have_ = hs_need_ = 0;
    rx_hdr_have_ = rx_have_ = 0;
    pt_off_ = pt_len_ = 0;
    tx_len_ = tx_off_ = 0;
    tx_pending_ = false;
    tx_user_len_ = 0;
  }

  /** Discards all state so that a new connection can be negotiated. Keeps the bindings and settings. */
  virtual void reset() {
    tx_keys_.reset();
    rx_keys_.reset();
    wipeSecrets();
    handshake_complete_ = false;
    cipher_ = 0;
    peer_close_notify_ = false;
    peer_alert_ = 0;
    rx_error_ = Error::Ok;
    close_notify_sent_ = false;
    idle_records_ = 0;
    releaseBuffers();
    tx_limit_ = kMaxSend;
    transcript_.reset();
  }

  /** Runs the handshake. Returns Error::Ok when complete, WantRead / WantWrite to retry, or an error. */
  virtual Error handshake() = 0;

  /** Writes up to one record of application data. Returns the bytes accepted, or a negative Error. */
  int write(const uint8_t *buf, size_t len);

  /** Reads decrypted application data. Returns the byte count, or a negative Error. */
  int read(uint8_t *buf, size_t len);

  /** Decrypted application bytes ready to read. */
  int pending() const {
    return pt_len_ && pt_type_ == kTypeApplication ? (int)pt_len_ : 0;
  }

  /** Number of application bytes that can be read without blocking. */
  int available();

  /** Sends close_notify once. */
  Error closeNotify();

  /** True after the handshake completed. */
  bool handshakeComplete() const { return handshake_complete_; }
  /** True after the peer sent close_notify or a fatal alert, or violated the protocol. */
  bool peerClosed() const { return peer_close_notify_ || peer_alert_ != 0 || rx_error_ != Error::Ok; }

  /**
   * The error that ended receiving, or Error::Ok. Error::PeerCloseNotify is the regular end.
   * Error::ConnectionClosed means that the transport closed without it: data may be missing.
   */
  Error receiveError() const { return rx_error_; }
  /** Negotiated protocol version as text. */
  const char *version() const { return handshake_complete_ ? "TLSv1.3" : "unknown"; }
  /** Negotiated cipher suite as text. */
  const char *cipherSuite() const;

 protected:
  /** SHA-256 of the empty string (used by the key schedule). */
  static constexpr uint8_t kEmptySha256[32] = {
      0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
      0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55};
  /** ServerHello random that marks a HelloRetryRequest. */
  static constexpr uint8_t kRetryRandom[32] = {
      0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
      0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};
  static constexpr uint8_t kTypeChangeCipherSpec = 20;  ///< Record type change_cipher_spec.
  static constexpr uint8_t kTypeAlert = 21;  ///< Record type alert.
  static constexpr uint8_t kTypeHandshake = 22;  ///< Record type handshake.
  static constexpr uint8_t kTypeApplication = 23;  ///< Record type application_data.

  static constexpr uint8_t kHsClientHello = 1;  ///< Message type client_hello.
  static constexpr uint8_t kHsServerHello = 2;  ///< Message type server_hello.
  static constexpr uint8_t kHsNewSessionTicket = 4;  ///< Message type new_session_ticket.
  static constexpr uint8_t kHsEncryptedExtensions = 8;  ///< Message type encrypted_extensions.
  static constexpr uint8_t kHsCertificate = 11;  ///< Message type certificate.
  static constexpr uint8_t kHsCertificateRequest = 13;  ///< Message type certificate_request.
  static constexpr uint8_t kHsCertificateVerify = 15;  ///< Message type certificate_verify.
  static constexpr uint8_t kHsFinished = 20;  ///< Message type finished.
  static constexpr uint8_t kHsKeyUpdate = 24;  ///< Message type key_update.

  static constexpr size_t kHeaderSize = 5;  ///< Size of a record header.
  static constexpr size_t kMaxFragment = TINYTLS_MAX_FRAGMENT_LENGTH;  ///< Largest plaintext of a received record.
  /// Largest plaintext of a record that is sent.
  static constexpr size_t kMaxSend =
      TINYTLS_MAX_SEND_LENGTH < TINYTLS_MAX_FRAGMENT_LENGTH ? TINYTLS_MAX_SEND_LENGTH : TINYTLS_MAX_FRAGMENT_LENGTH;
  static_assert(kMaxSend >= 512, "a ClientHello must fit into one record");
  static constexpr uint16_t kExtMaxFragmentLength = 0x0001;  ///< Extension max_fragment_length.
  static constexpr uint16_t kExtRecordSizeLimit = 0x001c;    ///< Extension record_size_limit.
  static constexpr size_t kMinRecordSizeLimit = 64;          ///< Smallest legal record_size_limit.
  static constexpr size_t kMaxCiphertext = TINYTLS_MAX_FRAGMENT_LENGTH + 256;  ///< Largest protected record body.
  static constexpr size_t kMaxHandshake = TINYTLS_MAX_HANDSHAKE_MESSAGE;  ///< Largest handshake message.
  static constexpr size_t kMaxHostname = TINYTLS_MAX_HOSTNAME_LENGTH;  ///< Longest host name.

  /* ---- Helpers ---- */
  /** Reads a 16-bit big-endian number. */
  uint16_t rd16(const uint8_t *p) const { return (uint16_t)((p[0] << 8) | p[1]); }
  /** Reads a 24-bit big-endian number. */
  uint32_t rd24(const uint8_t *p) const {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
  }
  /** Writes a 16-bit big-endian number at offset o. Returns the offset behind it. */
  size_t wr16(uint8_t *p, size_t o, uint32_t v) const {
    p[o] = (uint8_t)(v >> 8);
    p[o + 1] = (uint8_t)v;
    return o + 2;
  }
  /** Hash of the handshake messages so far. */
  void transcriptHash(uint8_t out[32]) const {
    Sha256 copy = transcript_;
    copy.finish(out);
  }
  /** Protects one record, if keys are active, and starts to send it. */
  Error sendRecord(uint8_t type, const uint8_t *data, size_t len);
  /** Continues to send a pending record. Returns Error::WantWrite if the transport is busy. */
  Error flush();
  /** Receives and decrypts the next record into rx_buf_. */
  Error fetchRecord();
  /** Returns the next complete handshake message. It stays valid until consumeHandshake(). */
  Error readHandshake(const uint8_t *&msg, size_t &msg_len);
  /** Applies the record_size_limit of the peer, which includes the byte for the content type. */
  void limitRecords(size_t record_size_limit) {
    if (record_size_limit - 1 < tx_limit_) tx_limit_ = record_size_limit - 1;
  }
  /** Releases the message returned by readHandshake(). */
  void consumeHandshake() {
    if (handshake_complete_) hs_buf_.release();  // rarely needed from now on
    hs_have_ = 0;
    hs_need_ = 0;
  }
  /** Reads up to len bytes from the transport. got is the number received. */
  Error recvSome(uint8_t *buf, size_t len, size_t &got);
  /** Processes a handshake record that arrives after the handshake (KeyUpdate, NewSessionTicket). */
  Error postHandshake();
  /** Remembers a fatal error while receiving, which ends the connection. Returns the error. */
  Error received(Error e) {
    if (e != Error::Ok && e != Error::WantRead && e != Error::WantWrite) rx_error_ = e;
    return e;
  }

  /** Size of the signed content of CertificateVerify (RFC 8446 section 4.4.3). */
  static constexpr size_t kSignedContentSize = 64 + 33 + 1 + 32;
  /** Builds the content that the server signs in CertificateVerify. */
  void signedContent(uint8_t out[kSignedContentSize]) const;
  /** Derives the handshake secrets from the X25519 result and the transcript. c_hs and s_hs point into ks_. */
  void deriveHandshakeSecrets(const uint8_t shared[32], const uint8_t *&c_hs, const uint8_t *&s_hs);
  /** Derives the application secrets for the transcript hash th_sf. c_ap and s_ap point into ks_. */
  void deriveApplicationSecrets(const uint8_t th_sf[32], const uint8_t *&c_ap, const uint8_t *&s_ap);
  /** Computes the verify_data of a Finished message over the current transcript. */
  void finishedMac(const uint8_t key[32], uint8_t out[32]);
  /** Compares in constant time. */
  bool equal(const uint8_t *a, const uint8_t *b, size_t len) const {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
  }
  /** Wipes the handshake secrets. */
  void wipeSecrets() {
    secureWipe(handshake_secret_, sizeof(handshake_secret_));
    secureWipe(finished_key_c_, sizeof(finished_key_c_));
    secureWipe(finished_key_s_, sizeof(finished_key_s_));
    secureWipe(x_priv_, sizeof(x_priv_));
  }

  static constexpr size_t kKsSize = 256;  ///< Key-schedule scratch: 8 x 32 bytes.
  static constexpr int kMaxIdleRecords = 32;  ///< Records without application data accepted in a row.

  Transport *net_;  ///< Network connection (not owned).
  Drbg *rng_;  ///< Random generator (not owned).
  Hkdf hkdf_;                  ///< Key-derivation helper (member, not a per-call local).
  Hmac hmac_;                  ///< MAC helper for the Finished messages.
  HeapArray<uint8_t> ks_;      ///< Key-schedule scratch on the heap (secrets, wiped after use).
  bool handshake_complete_;  ///< Application data can be exchanged.
  uint16_t cipher_;  ///< Negotiated cipher suite.
  bool peer_close_notify_;  ///< The peer sent close_notify.
  uint8_t peer_alert_;  ///< Description of a fatal alert from the peer, or 0.
  Error rx_error_;  ///< Fatal error while receiving after the handshake, or Error::Ok.
  bool close_notify_sent_;  ///< This side sent close_notify.
  int idle_records_;  ///< Records without application data received in a row.

  // Handshake state.
  uint8_t session_id_[32];  ///< Legacy session id of the ClientHello.
  uint8_t x_priv_[32];  ///< Ephemeral X25519 private key.
  uint8_t x_pub_[32];  ///< Ephemeral X25519 public key.
  Sha256 transcript_;  ///< Running hash of the handshake messages.
  uint8_t handshake_secret_[32];  ///< Handshake secret of the key schedule.
  uint8_t finished_key_c_[32];  ///< Key of the client Finished message.
  uint8_t finished_key_s_[32];  ///< Key of the server Finished message.

  // Record layer.
  TrafficKeys tx_keys_;  ///< Keys for sending.
  TrafficKeys rx_keys_;  ///< Keys for receiving.
  uint8_t rx_hdr_[kHeaderSize];  ///< Inbound record header.
  size_t rx_hdr_have_;  ///< Header bytes received.
  HeapArray<uint8_t> rx_buf_;  ///< Inbound record body (PSRAM when available).
  size_t rx_have_;  ///< Body bytes received.
  uint8_t pt_type_;  ///< Type of the decrypted record.
  size_t pt_off_;  ///< Offset of its unread plaintext in rx_buf_.
  size_t pt_len_;  ///< Length of its unread plaintext.

  // Handshake message reassembly.
  HeapArray<uint8_t> hs_buf_;  ///< Handshake reassembly buffer (PSRAM when available).
  size_t hs_have_;  ///< Bytes of the current message received.
  size_t hs_need_;  ///< Size of the current message, or 0 if unknown.

  // Outbound record.
  HeapArray<uint8_t> tx_buf_;  ///< Outbound record (PSRAM when available).
  size_t tx_len_;  ///< Size of the outbound record.
  size_t tx_off_;  ///< Bytes of it already sent.
  bool tx_pending_;  ///< The outbound record is not completely sent.
  size_t tx_user_len_;  ///< Application bytes in the outbound record.
  size_t tx_limit_;  ///< Largest plaintext that the peer accepts and that fits our limit.
};

/**
 * @brief TLS 1.3 client session (RFC 8446).
 *
 * Supported: the cipher suites TLS_AES_128_GCM_SHA256 and TLS_CHACHA20_POLY1305_SHA256, the
 * X25519 key exchange, SNI, KeyUpdate, and the verification modes None, Optional and
 * Required.
 *
 * Not supported: HelloRetryRequest, client certificates, pre-shared keys, 0-RTT and
 * session resumption.
 *
 * Applications normally use TinyTLS, which owns the entropy, the DRBG and the
 * configuration. Session is available for code that manages those parts itself.
 */
class Session : public SessionBase {
 public:
  /** Creates a client session. */
  Session()
      : mode_(VerifyMode::Required), trust_(nullptr), time_(nullptr), has_hostname_(false),
        state_(State::Start), verify_flags_(0), chain_(TINYTLS_X509_MAX_CHAIN, Placement::Psram, Allocation::Later) {
    hostname_[0] = 0;
  }

  /** Sets the certificate verification mode, trust store and time source. */
  void configure(VerifyMode mode, const CertificateStore *trust, TimeFn time) {
    mode_ = mode;
    trust_ = trust;
    time_ = time;
  }

  /** Sets the server name for SNI and certificate checks. Returns false if it is too long. */
  bool setHostname(const char *host) {
    if (host == nullptr) {
      has_hostname_ = false;
      hostname_[0] = 0;
      return true;
    }
    size_t len = strlen(host);
    if (len == 0 || len > TINYTLS_MAX_HOSTNAME_LENGTH) return false;
    memcpy(hostname_, host, len);
    hostname_[len] = 0;
    has_hostname_ = true;
    return true;
  }

  void reset() override {
    SessionBase::reset();
    verify_flags_ = 0;
    state_ = State::Start;
  }

  Error handshake() override;

  /** Verification flags for the server certificate. */
  uint32_t verifyFlags() const { return verify_flags_; }

 private:
  enum class State {
    Start,
    FlushClientHello,
    ServerHello,
    EncryptedExtensions,
    Certificate,
    CertificateVerify,
    Finished,
    FlushClientFinished,
    Done
  };

  Error buildClientHello();
  Error sendFinished();
  Error processServerHello(const uint8_t *m, size_t mlen);
  Error processCertificate(const uint8_t *m, size_t mlen);
  Error verifyCertificateVerify(const uint8_t *m, size_t mlen);
  Error processEncryptedExtensions(const uint8_t *m, size_t mlen);

  /** Code of the largest max_fragment_length (512 to 4096) that fits the receive limit. */
  uint8_t maxFragmentCode() const {
    return kMaxFragment >= 4096 ? 4 : kMaxFragment >= 2048 ? 3 : kMaxFragment >= 1024 ? 2 : 1;
  }

  VerifyMode mode_;
  const CertificateStore *trust_;
  TimeFn time_;
  char hostname_[kMaxHostname + 1];
  bool has_hostname_;
  State state_;
  uint32_t verify_flags_;
  HeapArray<Certificate> chain_;  ///< Server chain (PSRAM when available).
  PublicKey leaf_key_;
};

inline const char *SessionBase::cipherSuite() const {
  if (!handshake_complete_) return "unknown";
  if (cipher_ == TrafficKeys::CipherAes128GcmSha256) return "TLS1-3-AES-128-GCM-SHA256";
  if (cipher_ == TrafficKeys::CipherChaCha20Poly1305Sha256) return "TLS1-3-CHACHA20-POLY1305-SHA256";
  return "unknown";
}

inline Error SessionBase::sendRecord(uint8_t type, const uint8_t *data, size_t len) {
  if (tx_pending_) return Error::Internal;
  if (len > kMaxSend) return Error::BadInput;
  if (!tx_buf_.reserve(kHeaderSize + len + 1 + 16)) return Error::OutOfMemory;
  uint8_t *out = tx_buf_.data();
  size_t body;
  if (tx_keys_.active()) {
    body = len + 1 + 16;  // content, inner type, tag
    out[0] = kTypeApplication;  // the outer type of protected records is always 23
    out[1] = 0x03;
    out[2] = 0x03;
    out[3] = (uint8_t)(body >> 8);
    out[4] = (uint8_t)body;
    if (len) memcpy(out + 5, data, len);
    out[5 + len] = type;
    uint8_t tag[16];
    if (!tx_keys_.seal(out, kHeaderSize, out + 5, len + 1, tag)) return Error::Internal;
    memcpy(out + 5 + len + 1, tag, 16);
    tx_keys_.advance();
  } else {
    body = len;
    out[0] = type;
    out[1] = 0x03;
    // legacy_record_version is 0x0301 only for the initial ClientHello.
    out[2] = type == kTypeHandshake && len && data[0] == kHsClientHello ? 0x01 : 0x03;
    out[3] = (uint8_t)(body >> 8);
    out[4] = (uint8_t)body;
    if (len) memcpy(out + 5, data, len);
  }
  tx_len_ = kHeaderSize + body;
  tx_off_ = 0;
  tx_pending_ = true;
  return Error::Ok;
}

inline Error SessionBase::flush() {
  while (tx_pending_ && tx_off_ < tx_len_) {
    size_t n = net_->write(tx_buf_.data() + tx_off_, tx_len_ - tx_off_);
    if (n == 0) return Error::WantWrite;
    tx_off_ += n;
  }
  tx_pending_ = false;
  tx_off_ = 0;
  tx_len_ = 0;
  return Error::Ok;
}

inline Error SessionBase::recvSome(uint8_t *buf, size_t len, size_t &got) {
  if (!net_->connected() && net_->available() <= 0) return Error::ConnectionClosed;
  int avail = net_->available();
  if (avail <= 0) return Error::WantRead;
  size_t want = (size_t)avail < len ? (size_t)avail : len;
  int n = net_->read(buf, want);
  if (n <= 0) return Error::WantRead;
  got = (size_t)n;
  return Error::Ok;
}

inline Error SessionBase::fetchRecord() {
  if (peer_close_notify_) return Error::PeerCloseNotify;
  if (peer_alert_) return Error::AlertReceived;
  for (;;) {
    Error rc;
    size_t got = 0;
    while (rx_hdr_have_ < kHeaderSize) {
      rc = recvSome(rx_hdr_ + rx_hdr_have_, kHeaderSize - rx_hdr_have_, got);
      if (rc != Error::Ok) return rc;
      rx_hdr_have_ += got;
    }
    uint8_t type = rx_hdr_[0];
    size_t len = rd16(rx_hdr_ + 3);
    if (rx_hdr_[1] != 0x03) return Error::InvalidRecord;
    if (type < kTypeChangeCipherSpec || type > kTypeApplication) return Error::InvalidRecord;
    if (type == kTypeChangeCipherSpec && handshake_complete_) return Error::UnexpectedMessage;
    size_t max_len = rx_keys_.active() ? kMaxCiphertext : kMaxFragment;
    if (len > max_len) return Error::InvalidRecord;
    if (rx_have_ == 0 && !rx_buf_.reserve(len)) return Error::OutOfMemory;
    while (rx_have_ < len) {
      rc = recvSome(rx_buf_.data() + rx_have_, len - rx_have_, got);
      if (rc != Error::Ok) return rc;
      rx_have_ += got;
    }

    // ChangeCipherSpec is never encrypted, even after keys are installed.
    if (rx_keys_.active() && type != kTypeChangeCipherSpec) {
      if (type != kTypeApplication || len < 17) return Error::InvalidRecord;
      size_t ct = len - 16;
      if (rx_keys_.open(rx_hdr_, kHeaderSize, rx_buf_.data(), ct, rx_buf_.data() + ct) != Error::Ok) {
        return Error::InvalidRecord;  // bad record MAC
      }
      rx_keys_.advance();
      size_t n = ct;
      while (n > 0 && rx_buf_[n - 1] == 0) n--;  // strip zero padding
      if (n == 0) return Error::InvalidRecord;
      pt_type_ = rx_buf_[n - 1];
      pt_len_ = n - 1;
    } else {
      pt_type_ = type;
      pt_len_ = len;
    }
    pt_off_ = 0;
    rx_hdr_have_ = 0;
    rx_have_ = 0;

    // Records without application data are legal, but a peer could send them forever.
    if ((pt_type_ == kTypeHandshake && !handshake_complete_) || (pt_type_ == kTypeApplication && pt_len_ != 0)) {
      idle_records_ = 0;
    } else if (++idle_records_ > kMaxIdleRecords) {
      return Error::UnexpectedMessage;
    }

    if (pt_type_ == kTypeChangeCipherSpec) {
      if (pt_len_ != 1 || rx_buf_[0] != 1) return Error::InvalidRecord;
      pt_len_ = 0;
      continue;
    }
    if (pt_type_ == kTypeAlert) {
      if (pt_len_ < 2) return Error::InvalidRecord;
      uint8_t level = rx_buf_[0];
      uint8_t desc = rx_buf_[1];
      pt_len_ = 0;
      if (desc == 0) {  // close_notify
        peer_close_notify_ = true;
        return Error::PeerCloseNotify;
      }
      if (level == 2) {  // fatal
        peer_alert_ = desc ? desc : 1;
        return Error::AlertReceived;
      }
      continue;  // warnings are ignored
    }
    if (pt_len_ == 0) {  // empty fragment
      if (pt_type_ == kTypeHandshake) return Error::UnexpectedMessage;  // not allowed (section 5.1)
      continue;
    }
    return Error::Ok;
  }
}

inline Error SessionBase::readHandshake(const uint8_t *&msg, size_t &msg_len) {
  for (;;) {
    if (hs_need_ && hs_have_ == hs_need_) break;
    if (pt_len_ == 0) {
      Error rc = fetchRecord();
      if (rc != Error::Ok) return rc;
    }
    if (pt_type_ != kTypeHandshake) return Error::UnexpectedMessage;
    if (hs_have_ == 0 && !hs_buf_.reserve(4)) return Error::OutOfMemory;
    size_t want = hs_have_ < 4 ? 4 - hs_have_ : hs_need_ - hs_have_;
    size_t n = want < pt_len_ ? want : pt_len_;
    memcpy(hs_buf_.data() + hs_have_, rx_buf_.data() + pt_off_, n);
    hs_have_ += n;
    pt_off_ += n;
    pt_len_ -= n;
    if (hs_need_ == 0 && hs_have_ == 4) {
      size_t body = rd24(hs_buf_.data() + 1);
      if (4 + body > kMaxHandshake) return Error::MessageTooLarge;
      uint8_t header[4];
      memcpy(header, hs_buf_.data(), 4);
      if (!hs_buf_.reserve(4 + body)) return Error::OutOfMemory;
      memcpy(hs_buf_.data(), header, 4);
      hs_need_ = 4 + body;
    }
  }
  msg = hs_buf_.data();
  msg_len = hs_need_;
  return Error::Ok;
}

inline Error Session::buildClientHello() {
  if (rng_ == nullptr) return Error::BadInput;
  uint8_t rnd[32 + 32 + 32];
  if (!rng_->random(rnd, sizeof(rnd))) return Error::EntropyFailed;
  memcpy(session_id_, rnd + 32, 32);
  memcpy(x_priv_, rnd + 64, 32);
  secureWipe(rnd + 64, 32);
  X25519 x25519;
  if (!x25519.publicKey(x_priv_, x_pub_)) return Error::X25519LowOrder;

  HeapArray<uint8_t> m_store(512);
  uint8_t *m = m_store.data();
  size_t o = 4;  // handshake header is filled in at the end
  o = wr16(m, o, 0x0303);
  memcpy(m + o, rnd, 32);
  o += 32;
  m[o++] = 32;
  memcpy(m + o, session_id_, 32);
  o += 32;
  o = wr16(m, o, 4);
  o = wr16(m, o, TrafficKeys::CipherAes128GcmSha256);
  o = wr16(m, o, TrafficKeys::CipherChaCha20Poly1305Sha256);
  m[o++] = 1;  // legacy_compression_methods
  m[o++] = 0;

  size_t ext_len_pos = o;
  o += 2;
  size_t ext_start = o;
  if (has_hostname_) {
    size_t hl = strlen(hostname_);
    o = wr16(m, o, 0x0000);  // server_name
    o = wr16(m, o, hl + 5);
    o = wr16(m, o, hl + 3);
    m[o++] = 0;              // host_name
    o = wr16(m, o, hl);
    memcpy(m + o, hostname_, hl);
    o += hl;
  }
  o = wr16(m, o, 0x000a);  // supported_groups
  o = wr16(m, o, 4);
  o = wr16(m, o, 2);
  o = wr16(m, o, 0x001d);  // x25519
  o = wr16(m, o, 0x000d);  // signature_algorithms
  o = wr16(m, o, 10);
  o = wr16(m, o, 8);
  o = wr16(m, o, 0x0807);  // ed25519
  o = wr16(m, o, 0x0804);  // rsa_pss_rsae_sha256
  o = wr16(m, o, 0x0403);  // ecdsa_secp256r1_sha256
  o = wr16(m, o, 0x0401);  // rsa_pkcs1_sha256
  o = wr16(m, o, 0x002b);  // supported_versions
  o = wr16(m, o, 3);
  m[o++] = 2;
  o = wr16(m, o, 0x0304);
  o = wr16(m, o, 0x0033);  // key_share
  o = wr16(m, o, 38);
  o = wr16(m, o, 36);
  o = wr16(m, o, 0x001d);
  o = wr16(m, o, 32);
  memcpy(m + o, x_pub_, 32);
  o += 32;
  if (kMaxFragment < 16384) {  // ask for small records; servers support one, the other or none
    o = wr16(m, o, kExtRecordSizeLimit);
    o = wr16(m, o, 2);
    o = wr16(m, o, kMaxFragment + 1);
    o = wr16(m, o, kExtMaxFragmentLength);
    o = wr16(m, o, 1);
    m[o++] = maxFragmentCode();
  }
  wr16(m, ext_len_pos, (uint32_t)(o - ext_start));

  m[0] = kHsClientHello;
  m[1] = (uint8_t)((o - 4) >> 16);
  m[2] = (uint8_t)((o - 4) >> 8);
  m[3] = (uint8_t)(o - 4);
  transcript_.update(m, o);
  Error rc = sendRecord(kTypeHandshake, m, o);
  m_store.clear();
  return rc;
}

inline Error Session::processServerHello(const uint8_t *m, size_t mlen) {
  const uint8_t *b = m + 4;
  size_t bl = mlen - 4;
  if (bl < 2 + 32 + 1) return Error::BadServerHello;
  if (b[0] != 0x03 || b[1] != 0x03) return Error::BadServerHello;
  if (memcmp(b + 2, kRetryRandom, 32) == 0) return Error::Unsupported;  // HelloRetryRequest

  size_t o = 34;
  size_t sid_len = b[o++];
  if (sid_len != 32 || o + sid_len + 2 + 1 + 2 > bl) return Error::BadServerHello;
  if (memcmp(b + o, session_id_, 32) != 0) return Error::BadServerHello;
  o += 32;
  uint16_t cipher = rd16(b + o);
  o += 2;
  if (b[o] != 0) return Error::BadServerHello;
  o += 1;
  size_t ext_len = rd16(b + o);
  o += 2;
  if (o + ext_len != bl) return Error::BadServerHello;

  bool version_ok = false, share_ok = false;
  uint8_t server_pub[32];
  size_t end = o + ext_len;
  while (o < end) {
    if (o + 4 > end) return Error::BadServerHello;
    uint16_t et = rd16(b + o);
    size_t el = rd16(b + o + 2);
    o += 4;
    if (o + el > end) return Error::BadServerHello;
    const uint8_t *d = b + o;
    if (et == 0x002b) {  // supported_versions
      if (el != 2 || rd16(d) != 0x0304) return Error::ProtocolVersion;
      version_ok = true;
    } else if (et == 0x0033) {  // key_share
      if (el != 36 || rd16(d) != 0x001d || rd16(d + 2) != 32) return Error::BadServerHello;
      memcpy(server_pub, d + 4, 32);
      share_ok = true;
    }
    o += el;
  }
  if (!version_ok || !share_ok) return Error::BadServerHello;
  if (cipher != TrafficKeys::CipherAes128GcmSha256 &&
      cipher != TrafficKeys::CipherChaCha20Poly1305Sha256) {
    return Error::BadServerHello;
  }
  cipher_ = cipher;

  uint8_t shared[32];
  bool shared_ok = X25519().scalarmult(shared, x_priv_, server_pub);
  secureWipe(x_priv_, sizeof(x_priv_));  // single use
  if (!shared_ok) return Error::BadServerHello;
  transcript_.update(m, mlen);
  const uint8_t *c_hs, *s_hs;
  deriveHandshakeSecrets(shared, c_hs, s_hs);
  secureWipe(shared, sizeof(shared));
  bool ok = tx_keys_.install(cipher, c_hs) && rx_keys_.install(cipher, s_hs);
  ks_.clear();
  return ok ? Error::Ok : Error::Internal;
}

inline Error Session::processEncryptedExtensions(const uint8_t *m, size_t mlen) {
  if (mlen < 4 + 2 || rd16(m + 4) != mlen - 6) return Error::BadInput;
  bool seen = false;
  size_t o = 6;
  while (o < mlen) {
    if (o + 4 > mlen) return Error::BadInput;
    uint16_t type = rd16(m + o);
    size_t len = rd16(m + o + 2);
    o += 4;
    if (o + len > mlen) return Error::BadInput;
    if (type == kExtRecordSizeLimit || type == kExtMaxFragmentLength) {
      if (kMaxFragment >= 16384 || seen) return Error::UnexpectedMessage;  // not requested, or both
      seen = true;
      if (type == kExtRecordSizeLimit) {
        if (len != 2 || rd16(m + o) < kMinRecordSizeLimit) return Error::BadInput;
        limitRecords(rd16(m + o));
      } else {
        if (len != 1 || m[o] != maxFragmentCode()) return Error::BadInput;
        limitRecords(((size_t)256 << m[o]) + 1);
      }
    }
    o += len;
  }
  return Error::Ok;
}

inline Error Session::processCertificate(const uint8_t *m, size_t mlen) {
  const uint8_t *b = m + 4;
  size_t bl = mlen - 4;
  if (bl < 4 || b[0] != 0) return Error::BadCertificate;
  size_t list_len = rd24(b + 1);
  if (4 + list_len != bl || list_len == 0) return Error::BadCertificate;

  // Parse the chain in place: the DER pointers stay valid until the message is consumed.
  size_t o = 4;
  size_t n = 0;
  bool parse_failed = false;
  while (o < bl) {
    if (o + 3 > bl) return Error::BadCertificate;
    size_t clen = rd24(b + o);
    o += 3;
    if (clen == 0 || o + clen + 2 > bl) return Error::BadCertificate;
    const uint8_t *der = b + o;
    o += clen;
    size_t elen = rd16(b + o);
    o += 2;
    if (o + elen > bl) return Error::BadCertificate;
    o += elen;
    if (n < TINYTLS_X509_MAX_CHAIN) {
      if (chain_[n].parse(der, clen) != Error::Ok) parse_failed = true;
    } else {
      parse_failed = true;  // longer than TINYTLS_X509_MAX_CHAIN
    }
    n++;
  }
  if (o != bl || n == 0) return Error::BadCertificate;

  if (mode_ == VerifyMode::None) {
    verify_flags_ |= VerifySkipped;
    if (!parse_failed) leaf_key_ = chain_[0].publicKey();
    return Error::Ok;
  }

  uint32_t flags = 0;
  Error rc;
  if (parse_failed) {
    flags |= VerifyBadCertificate;
    rc = Error::X509BadCertificate;
  } else {
    int64_t now = time_ ? time_() : -1;
    ChainVerifier verifier(trust_, hostname_, now);
    rc = verifier.verify(chain_.data(), n, flags);
    leaf_key_ = chain_[0].publicKey();
  }
  verify_flags_ |= flags;
  if (mode_ == VerifyMode::Required && (rc != Error::Ok || flags != 0)) {
    return Error::CertificateVerifyFailed;
  }
  return Error::Ok;
}

inline Error Session::verifyCertificateVerify(const uint8_t *m, size_t mlen) {
  const uint8_t *b = m + 4;
  size_t bl = mlen - 4;
  if (bl < 4) return Error::BadCertificate;
  uint16_t scheme = rd16(b);
  size_t sig_len = rd16(b + 2);
  if (4 + sig_len != bl) return Error::BadCertificate;
  if (mode_ == VerifyMode::None) return Error::Ok;

  uint8_t content[kSignedContentSize];
  signedContent(content);
  if (leaf_key_.verifyHandshake(scheme, content, sizeof(content), b + 4, sig_len) == Error::Ok) {
    return Error::Ok;
  }
  verify_flags_ |= VerifyBadSignature;
  return mode_ == VerifyMode::Required ? Error::X509BadSignature : Error::Ok;
}

inline Error Session::sendFinished() {
  uint8_t th_sf[32];
  transcriptHash(th_sf);
  // The client Finished is still sent under the client handshake keys.
  uint8_t fin[4 + 32] = {kHsFinished, 0, 0, 32};
  finishedMac(finished_key_c_, fin + 4);
  Error rc = sendRecord(kTypeHandshake, fin, sizeof(fin));
  if (rc != Error::Ok) return rc;
  const uint8_t *c_ap, *s_ap;
  deriveApplicationSecrets(th_sf, c_ap, s_ap);
  bool ok = tx_keys_.install(cipher_, c_ap) && rx_keys_.install(cipher_, s_ap);
  ks_.clear();
  return ok ? Error::Ok : Error::Internal;
}

inline Error Session::handshake() {
  if (net_ == nullptr || rng_ == nullptr) return Error::BadInput;
  if (handshake_complete_) return Error::Ok;

  for (;;) {
    Error rc = Error::Ok;
    const uint8_t *msg = nullptr;
    size_t mlen = 0;
    switch (state_) {
      case State::Start:
        rc = buildClientHello();
        if (rc != Error::Ok) return rc;
        state_ = State::FlushClientHello;
        break;

      case State::FlushClientHello:
        rc = flush();
        if (rc != Error::Ok) return rc;
        state_ = State::ServerHello;
        break;

      case State::ServerHello:
        rc = readHandshake(msg, mlen);
        if (rc != Error::Ok) return rc;
        if (msg[0] != kHsServerHello) return Error::UnexpectedMessage;
        rc = processServerHello(msg, mlen);
        if (rc != Error::Ok) return rc;
        // Plaintext bytes after ServerHello are not allowed.
        if (rx_keys_.active() && pt_len_ != 0) return Error::UnexpectedMessage;
        consumeHandshake();
        state_ = State::EncryptedExtensions;
        break;

      case State::EncryptedExtensions:
        rc = readHandshake(msg, mlen);
        if (rc != Error::Ok) return rc;
        if (msg[0] != kHsEncryptedExtensions) return Error::UnexpectedMessage;
        rc = processEncryptedExtensions(msg, mlen);
        if (rc != Error::Ok) return rc;
        transcript_.update(msg, mlen);
        consumeHandshake();
        state_ = State::Certificate;
        break;

      case State::Certificate:
        rc = readHandshake(msg, mlen);
        if (rc != Error::Ok) return rc;
        if (msg[0] == kHsCertificateRequest) return Error::Unsupported;  // client certificates
        if (msg[0] != kHsCertificate) return Error::UnexpectedMessage;
        if (!chain_.tryAllocate()) return Error::OutOfMemory;
        rc = processCertificate(msg, mlen);
        chain_.release();  // the key of the server is copied
        if (rc != Error::Ok) return rc;
        transcript_.update(msg, mlen);
        consumeHandshake();
        state_ = State::CertificateVerify;
        break;

      case State::CertificateVerify:
        rc = readHandshake(msg, mlen);
        if (rc != Error::Ok) return rc;
        if (msg[0] != kHsCertificateVerify) return Error::UnexpectedMessage;
        rc = verifyCertificateVerify(msg, mlen);
        if (rc != Error::Ok) return rc;
        transcript_.update(msg, mlen);
        consumeHandshake();
        state_ = State::Finished;
        break;

      case State::Finished: {
        rc = readHandshake(msg, mlen);
        if (rc != Error::Ok) return rc;
        if (msg[0] != kHsFinished || mlen != 4 + 32) return Error::BadFinished;
        uint8_t expected[32];
        finishedMac(finished_key_s_, expected);
        if (!equal(expected, msg + 4, 32)) return Error::BadFinished;
        if (pt_len_ != 0) return Error::UnexpectedMessage;  // the keys change here
        transcript_.update(msg, mlen);
        consumeHandshake();
        rc = sendFinished();
        if (rc != Error::Ok) return rc;
        state_ = State::FlushClientFinished;
        break;
      }

      case State::FlushClientFinished:
        rc = flush();
        if (rc != Error::Ok) return rc;
        handshake_complete_ = true;
        state_ = State::Done;
        wipeSecrets();
        releaseBuffers();  // the messages of the handshake are larger than most data
        return Error::Ok;

      case State::Done:
        return Error::Ok;
    }
  }
}

inline Error SessionBase::postHandshake() {
  if (tx_pending_) {
    Error rc = flush();
    if (rc != Error::Ok) return rc;
  }
  const uint8_t *msg = nullptr;
  size_t mlen = 0;
  Error rc = readHandshake(msg, mlen);
  if (rc != Error::Ok) return rc;

  if (msg[0] == kHsNewSessionTicket) {  // tickets are ignored
    consumeHandshake();
    return Error::Ok;
  }
  if (msg[0] != kHsKeyUpdate || mlen != 5 || msg[4] > 1) {
    consumeHandshake();
    return Error::UnexpectedMessage;
  }
  uint8_t request = msg[4];
  consumeHandshake();

  // Update the receive keys.
  uint8_t next[32];
  if (!hkdf_.expandLabel(rx_keys_.secret(), "traffic upd", nullptr, 0, next, 32)) return Error::Internal;
  if (!rx_keys_.install(rx_keys_.cipher(), next)) return Error::Internal;

  if (request) {
    // Reply under the old sending keys, then update the sending keys.
    static const uint8_t reply[5] = {kHsKeyUpdate, 0, 0, 1, 0};
    rc = sendRecord(kTypeHandshake, reply, sizeof(reply));
    if (rc != Error::Ok) return rc;
    if (!hkdf_.expandLabel(tx_keys_.secret(), "traffic upd", nullptr, 0, next, 32)) return Error::Internal;
    if (!tx_keys_.install(tx_keys_.cipher(), next)) return Error::Internal;
    return flush();
  }
  return Error::Ok;
}

inline void SessionBase::signedContent(uint8_t out[kSignedContentSize]) const {
  // 64 spaces, context string, a zero byte, transcript hash. Only servers sign here.
  static const char context[] = "TLS 1.3, server CertificateVerify";
  static_assert(sizeof(context) == 33 + 1, "length used in kSignedContentSize");
  memset(out, 0x20, 64);
  memcpy(out + 64, context, sizeof(context));  // includes the zero byte
  transcriptHash(out + 64 + sizeof(context));
}

inline void SessionBase::deriveHandshakeSecrets(const uint8_t shared[32], const uint8_t *&c_hs,
                                                const uint8_t *&s_hs) {
  // Key schedule (RFC 8446 section 7.1) without PSK.
  // Scratch: th | empty | zeros | early | derived | c_hs | s_hs.
  uint8_t *ks = ks_.data();
  uint8_t *th = ks, *empty = ks + 32, *zeros = ks + 64, *early = ks + 96, *derived = ks + 128;
  memset(zeros, 0, 32);
  transcriptHash(th);
  memcpy(empty, kEmptySha256, 32);
  hkdf_.extract(nullptr, 0, zeros, 32, early);
  hkdf_.deriveSecret(early, "derived", empty, derived);
  hkdf_.extract(derived, 32, shared, 32, handshake_secret_);
  hkdf_.deriveSecret(handshake_secret_, "c hs traffic", th, ks + 160);
  hkdf_.deriveSecret(handshake_secret_, "s hs traffic", th, ks + 192);
  c_hs = ks + 160;
  s_hs = ks + 192;
  hkdf_.expandLabel(c_hs, "finished", nullptr, 0, finished_key_c_, 32);
  hkdf_.expandLabel(s_hs, "finished", nullptr, 0, finished_key_s_, 32);
}

inline void SessionBase::deriveApplicationSecrets(const uint8_t th_sf[32], const uint8_t *&c_ap,
                                                  const uint8_t *&s_ap) {
  // Scratch: empty | zeros | derived | master | c_ap | s_ap.
  uint8_t *ks = ks_.data();
  uint8_t *empty = ks, *zeros = ks + 32, *derived = ks + 64, *master = ks + 96;
  memcpy(empty, kEmptySha256, 32);
  memset(zeros, 0, 32);
  hkdf_.deriveSecret(handshake_secret_, "derived", empty, derived);
  hkdf_.extract(derived, 32, zeros, 32, master);
  hkdf_.deriveSecret(master, "c ap traffic", th_sf, ks + 128);
  hkdf_.deriveSecret(master, "s ap traffic", th_sf, ks + 160);
  c_ap = ks + 128;
  s_ap = ks + 160;
}

inline void SessionBase::finishedMac(const uint8_t key[32], uint8_t out[32]) {
  uint8_t th[32];
  transcriptHash(th);
  hmac_.start(key, 32);
  hmac_.update(th, 32);
  hmac_.finish(out);
}

inline int SessionBase::write(const uint8_t *buf, size_t len) {
  if (!handshake_complete_) return code(Error::BadInput);
  if (tx_pending_) {
    Error rc = flush();
    if (rc != Error::Ok) return code(rc);
    if (tx_user_len_) {
      int n = (int)tx_user_len_;
      tx_user_len_ = 0;
      return n;
    }
  }
  if (len == 0) return 0;
  if (len > tx_limit_) len = tx_limit_;
  Error rc = sendRecord(kTypeApplication, buf, len);
  if (rc != Error::Ok) return code(rc);
  tx_user_len_ = len;
  rc = flush();
  if (rc != Error::Ok) return code(rc);
  tx_user_len_ = 0;
  return (int)len;
}

inline int SessionBase::read(uint8_t *buf, size_t len) {
  if (!handshake_complete_) return code(Error::BadInput);
  if (tx_pending_) {
    Error rc = flush();
    if (rc != Error::Ok) return code(rc);
  }
  if (len == 0) return 0;
  for (;;) {
    if (rx_error_ != Error::Ok) return code(rx_error_);
    if (pt_len_ == 0) {
      Error rc = received(fetchRecord());
      if (rc != Error::Ok) return code(rc);
    }
    if (pt_type_ == kTypeApplication) {
      size_t n = len < pt_len_ ? len : pt_len_;
      memcpy(buf, rx_buf_.data() + pt_off_, n);
      pt_off_ += n;
      pt_len_ -= n;
      return (int)n;
    }
    if (pt_type_ == kTypeHandshake) {
      Error rc = received(postHandshake());
      if (rc != Error::Ok) return code(rc);
      continue;
    }
    return code(received(Error::UnexpectedMessage));
  }
}

inline int SessionBase::available() {
  if (!handshake_complete_) return 0;
  for (;;) {
    if (pending() > 0) return pending();
    if (rx_error_ != Error::Ok) return 0;
    Error rc = pt_len_ == 0 ? received(fetchRecord()) : Error::Ok;
    if (rc != Error::Ok) return 0;
    if (pt_type_ == kTypeHandshake) {
      rc = received(postHandshake());
      if (rc != Error::Ok) return 0;
    }
  }
}

inline Error SessionBase::closeNotify() {
  if (!handshake_complete_) return Error::Ok;
  if (tx_pending_) {
    Error rc = flush();
    if (rc != Error::Ok) return rc;
  }
  if (!close_notify_sent_) {
    static const uint8_t alert[2] = {1, 0};  // warning, close_notify
    Error rc = sendRecord(kTypeAlert, alert, sizeof(alert));
    if (rc != Error::Ok) return rc;
    close_notify_sent_ = true;
  }
  return flush();
}

/* Out-of-class definition needed for pointer use under C++11. */
constexpr uint8_t SessionBase::kEmptySha256[32];
constexpr uint8_t SessionBase::kRetryRandom[32];

}  // namespace tinytls
