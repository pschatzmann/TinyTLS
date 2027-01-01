/**
 * @file tinytls.h
 * TinyTLS and TinyTLSServer: the TLS 1.3 client and server classes. They own the entropy
 * pool, the random generator, the configuration and the session, and run over an attached
 * Transport.
 */
#pragma once

#include "config.h"
#include "drbg.h"
#include "entropy.h"
#include "platform_clock.h"
#include "server_session.h"
#include "session.h"
#include "transport.h"
#include "x509.h"

namespace tinytls {

/**
 * @brief Common part of TinyTLS and TinyTLSServer: transport, timeouts, random numbers and data.
 */
class Connection {
 public:
  /** Monotonic clock in milliseconds, used for the handshake and write timeouts. */
  typedef uint32_t (*ClockFn)();
  /** Called while waiting for the network, for example yield() or delay(1). */
  typedef void (*IdleFn)();

  Connection(const Connection &) = delete;
  Connection &operator=(const Connection &) = delete;

  /** Attaches the transport. The transport must outlive this object or the next attach(). */
  void attach(Transport &transport) { transport_ = &transport; }

  /**
   * Registers an entropy source in addition to the hardware generator of the board.
   * Boards without a supported generator need one: connect() and accept()
   * fail with Error::EntropyFailed otherwise. The source must outlive this object. Returns
   * false if too many sources are registered.
   */
  bool addEntropySource(EntropySource &source) { return entropy_.addSource(&source); }

  /** Sets the handshake and write timeout in milliseconds. The default is 15 s; 0 disables it. */
  void setTimeout(uint32_t ms) { timeout_ms_ = ms; }

  /** Replaces the monotonic clock for the timeouts. The default is the clock of the platform. */
  void setClock(ClockFn clock) { clock_ = clock; }

  /** Replaces the callback that runs while waiting for the network. The default waits for 1 ms. */
  void setIdleCallback(IdleFn idle) { idle_ = idle; }

  /** Sends close_notify (best effort), closes the transport and frees the buffers. Unread data is lost. */
  void stop() {
    if (transport_ == nullptr) return;
    if (open_ && transport_->connected()) session_->closeNotify();
    open_ = false;
    session_->releaseBuffers();
    transport_->stop();
  }

  /**
   * True from a successful handshake until stop(), or until the connection has ended and all
   * received data is read. lastError() then tells how it ended: see there.
   */
  bool connected() { return available() > 0 || (open_ && !session_->peerClosed()); }

  /** Writes len bytes. Returns the number sent, which is less than len on error or timeout. */
  size_t write(const uint8_t *buf, size_t len) {
    size_t sent = 0;
    if (!open_ && len != 0) fail(Error::BadInput);
    uint32_t start = now();
    while (open_ && sent < len) {
      int rc = session_->write(buf + sent, len - sent);
      if (rc > 0) {
        sent += (size_t)rc;
        start = now();
      } else if (rc == code(Error::WantWrite)) {
        if (timedOut(start)) break;
        idle();
      } else {
        last_error_ = static_cast<Error>(rc);
        break;
      }
    }
    return sent;
  }

  /** Writes one byte. */
  size_t write(uint8_t b) { return write(&b, 1); }

  /** Number of decrypted bytes ready to read. Never blocks. */
  int available() {
    if (!open_) return 0;
    int n = session_->available();
    Error e = session_->receiveError();
    if (n <= 0 && e != Error::Ok && e != Error::PeerCloseNotify) last_error_ = e;
    return n;
  }

  /** Reads up to len bytes. Returns -1 when no data is available. */
  int read(uint8_t *buf, size_t len) {
    if (available() <= 0) return -1;
    int rc = session_->read(buf, len);
    if (rc > 0) return rc;
    if (rc != code(Error::WantRead) && rc != code(Error::WantWrite)) last_error_ = static_cast<Error>(rc);
    return -1;
  }

  /** Reads one byte. Returns -1 when no data is available. */
  int read() {
    uint8_t b;
    return read(&b, 1) == 1 ? b : -1;
  }

  /**
   * The last error (Error::Ok if none). When connected() has become false, Error::Ok means that
   * the peer ended the connection properly. Any other value means that data may be missing:
   * Error::ConnectionClosed if the transport closed without a close_notify message, or
   * for example Error::InvalidRecord if the data was changed on the way.
   */
  Error lastError() const { return last_error_; }

  /** Sets lastError() back to Error::Ok. */
  void clearError() { last_error_ = Error::Ok; }

  /** Human-readable text for lastError(). */
  const char *errorText() const { return errorString(last_error_); }

  /** Negotiated protocol version, for example "TLSv1.3". */
  const char *version() const { return session_->version(); }

  /** Negotiated cipher suite name. */
  const char *cipherSuite() const { return session_->cipherSuite(); }

 protected:
  /** Takes ownership of the session. */
  explicit Connection(SessionBase *session)
      : session_(session), clock_(nullptr), idle_(nullptr), timeout_ms_(15000), last_error_(Error::Ok),
        transport_(nullptr), open_(false) {}

  /** Stops the connection, wipes all key material and frees the session. */
  ~Connection() {
    stop();
    delete session_;
  }

  /** Discards the old connection and prepares the session for a handshake. */
  bool prepare() {
    session_->reset();
    open_ = false;
    last_error_ = Error::Ok;
    if (transport_ == nullptr) return fail(Error::BadInput);
    // Seed here and not in the constructor: a global object is constructed before
    // the radio of an ESP32, which feeds its random generator, is running.
    if (!drbg_.seed(entropy_)) return fail(Error::EntropyFailed);
    session_->bind(transport_, &drbg_);
    return true;
  }

  /** Runs the handshake until it completes, fails or times out. Closes the transport on failure. */
  bool runHandshake() {
    uint32_t start = now();
    Error rc;
    while ((rc = session_->handshake()) != Error::Ok) {
      if (rc != Error::WantRead && rc != Error::WantWrite) break;
      if (timedOut(start)) {
        rc = Error::ConnectionClosed;
        break;
      }
      idle();
    }
    if (rc == Error::Ok) {
      open_ = true;
      return true;
    }
    transport_->stop();
    session_->releaseBuffers();
    return fail(rc);
  }

  /** Stores the error and returns false. */
  bool fail(Error e) {
    last_error_ = e;
    return false;
  }

  /** The attached transport, or null. */
  Transport *transport() { return transport_; }

 private:
  uint32_t now() const { return clock_ ? clock_() : platform_clock_.ms(); }

  bool timedOut(uint32_t start) const { return timeout_ms_ && now() - start >= timeout_ms_; }

  void idle() {
    if (idle_) {
      idle_();
    } else {
      platform_clock_.idle();
    }
  }

  Entropy entropy_;
  Drbg drbg_;
  SessionBase *session_;  ///< Heap-allocated: the session buffers are large.
  PlatformClock platform_clock_;
  ClockFn clock_;
  IdleFn idle_;
  uint32_t timeout_ms_;
  Error last_error_;
  Transport *transport_;
  bool open_;  ///< Handshake done and not stopped.
};

}  // namespace tinytls

/**
 * @brief TLS 1.3 client class for Arduino and desktop C++.
 *
 * TinyTLS owns the entropy pool, the random generator, the configuration and the
 * session. The application attaches a transport once, configures verification, and
 * then calls connect(), write(), read(), available() and stop(). The class is not
 * copyable, because the session keeps pointers into it.
 *
 * Certificate verification is on by default (VerifyMode::Required). It needs a
 * trust store, and a time source is needed for expiry checks. Without a time source
 * the handshake fails closed and verifyResult() reports VerifyTimeUnchecked.
 * VerifyMode::None encrypts the connection without authenticating the server.
 *
 * While it waits for the network, the class calls delay(1) on Arduino. Use setIdleCallback() to
 * run other work instead.
 *
 * @code
 * WiFiClient net;
 * ClientTransport<WiFiClient> transport(net);
 * TinyTLS tls;
 * tls.attach(transport);
 * tls.setTrustStore(&roots);
 * tls.setTimeSource(now_unix);
 * if (tls.connect("example.com", 443)) {
 *   tls.write(request, request_len);
 *   while (tls.connected()) {
 *     while (tls.available() > 0) Serial.write(tls.read());
 *   }
 *   tls.stop();
 * }
 * @endcode
 */
class TinyTLS : public tinytls::Connection {
 public:
  /** Creates a client. connect() seeds the random generator. */
  TinyTLS() : TinyTLS(new tinytls::Session()) {}

  /** Sets the certificate verification mode. The default is Required. */
  void setVerifyMode(tinytls::VerifyMode mode) { mode_ = mode; }

  /** Sets the trust store for server validation. It must outlive the connection. */
  void setTrustStore(const tinytls::CertificateStore *store) { trust_ = store; }

  /** Sets the time source (Unix seconds). Without one, validity periods are not checked. */
  void setTimeSource(tinytls::TimeFn time) { time_ = time; }

  /** Connects to host:port and runs the TLS handshake. Returns true on success. */
  bool connect(const char *host, uint16_t port) {
    stop();
    if (!prepare()) return false;
    if (!session_->setHostname(host)) return fail(tinytls::Error::BadInput);
    session_->configure(mode_, trust_, time_);
    if (!transport()->connect(host, port)) return fail(tinytls::Error::ConnectionClosed);
    return runHandshake();
  }

  /** Verification flags for the server certificate (tinytls::VerifyFlag bits). */
  uint32_t verifyResult() const { return session_->verifyFlags(); }

 private:
  explicit TinyTLS(tinytls::Session *session)
      : Connection(session), session_(session), mode_(tinytls::VerifyMode::Required), trust_(nullptr),
        time_(nullptr) {}

  tinytls::Session *session_;  ///< Owned by the base class.
  tinytls::VerifyMode mode_;
  const tinytls::CertificateStore *trust_;
  tinytls::TimeFn time_;
};

/**
 * @brief Server side of one TLS 1.3 connection.
 *
 * The counterpart of TinyTLS: attach the transport of a connection that the network server has
 * accepted, and call accept(). Afterwards use read(), write() and stop() as in a client. An
 * object can serve one connection after the other; use several objects for parallel
 * connections. Each needs about 50 KB with the default buffer sizes.
 *
 * Clients are not authenticated by a certificate. If the service is not public, check a
 * password or token in the application.
 *
 * @code
 * tinytls::ServerIdentity identity;
 * identity.load(cert_pem, key_pem);
 * TinyTLSServer tls;
 * tls.setIdentity(identity);
 * tls.attach(transport);
 * if (tls.accept()) { // read the request and write the response
 *   tls.stop();
 * }
 * @endcode
 */
class TinyTLSServer : public tinytls::Connection {
 public:
  /** Creates a server connection. */
  TinyTLSServer() : TinyTLSServer(new tinytls::ServerSession()) {}

  /** Sets the certificate chain and private key. They must outlive this object. */
  void setIdentity(const tinytls::ServerIdentity &identity) {
    identity_ = &identity;
    session_->setIdentity(&identity);
  }

  /**
   * Runs the TLS handshake over the attached transport, which must be connected. Blocks for at
   * most the time set with setTimeout(). Returns true on success; otherwise the transport
   * is closed and lastError() tells the reason.
   */
  bool accept() {
    if (!prepare()) {
      if (transport() != nullptr) transport()->stop();
      return false;
    }
    if (identity_ == nullptr || !identity_->ready()) {
      transport()->stop();
      return fail(tinytls::Error::BadInput);
    }
    return runHandshake();
  }

  /** The host name that the client asked for (SNI), or an empty string. */
  const char *serverName() const { return session_->serverName(); }

 private:
  explicit TinyTLSServer(tinytls::ServerSession *session)
      : Connection(session), session_(session), identity_(nullptr) {}

  tinytls::ServerSession *session_;  ///< Owned by the base class.
  const tinytls::ServerIdentity *identity_;
};
