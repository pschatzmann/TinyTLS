/**
 * @file tls_server.h
 * SecureServer: a TLS server on top of an Arduino-style network server.
 */
#pragma once

#include "tinytls.h"
#include "tls_client.h"

/**
 * @brief A TLS server that owns its network server, in the style of WiFiServer.
 *
 * It serves one connection at a time, which keeps the memory use low. Further clients
 * wait in the queue of the network server until the current connection ends, or until you close it
 * with client().stop(). An idle client can therefore block the others: limit the time that you
 * give to each.
 *
 * @code
 * tinytls::ServerIdentity identity;
 * SecureServer<WiFiServer, WiFiClient> server(443);
 *
 * // setup()
 * identity.load(cert_pem, key_pem);
 * server.setIdentity(identity);
 * server.begin();
 *
 * // loop()
 * if (server.accept()) {
 *   server.client().write((const uint8_t *)"hello\n", 6);
 *   server.client().stop();
 * }
 * @endcode
 *
 * @tparam NetServer Network server with a constructor (uint16_t port), begin() and accept().
 * @tparam NetClient Type returned by NetServer::accept(), with the methods listed for
 *                   ClientTransport. It must convert to false if no client is waiting.
 */
template <typename NetServer, typename NetClient>
class SecureServer {
 public:
  /** Creates a server for a port. */
  explicit SecureServer(uint16_t port) : server_(port), transport_(net_) { tls_.attach(transport_); }

  SecureServer(const SecureServer &) = delete;
  SecureServer &operator=(const SecureServer &) = delete;

  /** Sets the certificate chain and private key. They must outlive this object. */
  void setIdentity(const tinytls::ServerIdentity &identity) { tls_.setIdentity(identity); }

  /** Starts to listen. Call it after the network is up. */
  void begin() { server_.begin(); }

  /**
   * Accepts the next waiting client and runs the TLS handshake. Returns false
   * - if client() is still connected, without changing anything,
   * - if no client is waiting, with client().lastError() set to Error::Ok,
   * - if the handshake fails, with client().lastError() set to the reason.
   */
  bool accept() {
    if (tls_.connected()) return false;
    tls_.clearError();
    NetClient next = server_.accept();
    if (!next) return false;
    tls_.stop();
    net_ = next;
    return tls_.accept();
  }

  /** The current connection. Configure timeouts and entropy sources here. */
  TinyTLSServer &client() { return tls_; }

  /** The network server. */
  NetServer &server() { return server_; }

 private:
  NetServer server_;
  NetClient net_;
  ClientTransport<NetClient> transport_;
  TinyTLSServer tls_;
};
