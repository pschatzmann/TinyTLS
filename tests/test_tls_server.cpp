// Tests for the TLS 1.3 server: ECDSA signing, server identities, in-memory connections
// between the TinyTLS client and server, and connections from `openssl s_client`.
#include "test_main.h"
#include "TinyTLS.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <deque>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

using namespace tinytls;
using namespace tinytls_test;

namespace {

std::string pki(const std::string &name) {
  std::ifstream f(std::string(TINYTLS_TEST_PKI) + "/" + name, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(f)), {});
}

std::string pkiPath(const std::string &name) { return std::string(TINYTLS_TEST_PKI) + "/" + name; }

int64_t unixNow() {
  using namespace std::chrono;
  return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

uint32_t ms() { return PlatformClock().ms(); }

std::string pattern(size_t n) {
  std::string s(n, 0);
  for (size_t i = 0; i < n; i++) s[i] = (char)(i * 31 + i / 251);
  return s;
}

// ---- In-memory connection

typedef std::deque<uint8_t> Pipe;

/** One end of an in-memory connection. Accepts and delivers at most `chunk` bytes per call. */
class PipeTransport : public Transport {
 public:
  PipeTransport(Pipe &in, Pipe &out, size_t chunk) : in_(in), out_(out), chunk_(chunk) {}
  bool connect(const char *, uint16_t) override { return true; }
  size_t write(const uint8_t *buf, size_t len) override {
    if (chunk_ && (calls_++ & 1)) return 0;  // exercise WantWrite
    size_t n = chunk_ && len > chunk_ ? chunk_ : len;
    for (size_t i = 0; i < n; i++) {
      out_.push_back((uint8_t)(buf[i] ^ (sent_ == flip_at ? 0x10 : 0)));
      sent_++;
    }
    return n;
  }
  int read(uint8_t *buf, size_t len) override {
    size_t n = 0;
    while (n < len && !in_.empty() && (chunk_ == 0 || n < chunk_)) {
      buf[n++] = in_.front();
      in_.pop_front();
    }
    return n ? (int)n : -1;
  }
  int available() override { return (int)in_.size(); }
  bool connected() override { return true; }
  void stop() override {}

  size_t flip_at = (size_t)-1;  ///< Offset of a sent byte to corrupt.
  size_t sent() const { return sent_; }

 private:
  Pipe &in_, &out_;
  size_t chunk_, calls_ = 0, sent_ = 0;
};

/** Client session that can send arbitrary records. */
class RawSession : public Session {
 public:
  bool sendRaw(uint8_t type, const std::vector<uint8_t> &data) {
    return sendRecord(type, data.data(), data.size()) == Error::Ok && flush() == Error::Ok;
  }
};

/** A client and a server session, connected in memory. */
struct Link {
  explicit Link(const ServerIdentity &identity, const CertificateStore *trust, size_t chunk = 0)
      : client_net(to_client, to_server, chunk), server_net(to_server, to_client, chunk) {
    drbg.seed(entropy);
    client.bind(&client_net, &drbg);
    client.configure(trust ? VerifyMode::Required : VerifyMode::None, trust, unixNow);
    client.setHostname("localhost");
    server.bind(&server_net, &drbg);
    server.setIdentity(&identity);
  }

  static bool fatal(Error e) { return e != Error::Ok && e != Error::WantRead && e != Error::WantWrite; }

  /** Runs both handshakes until both complete, or nothing changes any more. */
  bool handshake() {
    for (int i = 0; i < 20000; i++) {
      size_t before = client_net.sent() + server_net.sent() + to_client.size() + to_server.size();
      if (!fatal(client_error)) client_error = client.handshake();
      if (!fatal(server_error)) server_error = server.handshake();
      if (client_error == Error::Ok && server_error == Error::Ok) return true;
      size_t after = client_net.sent() + server_net.sent() + to_client.size() + to_server.size();
      if (before == after && ++idle > 4) return false;
    }
    return false;
  }

  static std::string transfer(SessionBase &from, SessionBase &to, const std::string &data) {
    std::string got;
    size_t sent = 0;
    std::vector<uint8_t> buf(5000);
    for (int i = 0; i < 200000 && got.size() < data.size(); i++) {
      if (sent < data.size()) {
        int n = from.write((const uint8_t *)data.data() + sent, data.size() - sent);
        if (n > 0) sent += (size_t)n;
      }
      int n = to.read(buf.data(), buf.size());
      if (n > 0) got.append((const char *)buf.data(), (size_t)n);
    }
    return got;
  }

  Pipe to_client, to_server;
  PipeTransport client_net, server_net;
  Entropy entropy;
  Drbg drbg;
  RawSession client;
  ServerSession server;
  Error client_error = Error::WantRead, server_error = Error::WantRead;
  int idle = 0;
};

std::unique_ptr<ServerIdentity> identity(const std::string &chain, const std::string &key) {
  std::unique_ptr<ServerIdentity> id(new ServerIdentity());
  TT_CHECK(id->load(pki(chain).c_str(), pki(key).c_str()) == Error::Ok);
  TT_CHECK(id->ready());
  return id;
}

std::unique_ptr<CertificateStore> store(const std::string &name) {
  std::unique_ptr<CertificateStore> s(new CertificateStore());
  std::string pem = pki(name);
  TT_CHECK(s->addPem((const uint8_t *)pem.data(), pem.size()) == Error::Ok);
  return s;
}

// ---- Sockets

/** Copyable non-blocking socket, like an Arduino network client. */
class TestSocket {
 public:
  TestSocket() {}
  explicit TestSocket(int fd) : fd_(new Fd{fd}) { fcntl(fd, F_SETFL, O_NONBLOCK); }
  explicit operator bool() const { return fd_ != nullptr; }
  bool connect(const char *, uint16_t) { return false; }
  size_t write(const uint8_t *buf, size_t len) {
    ssize_t n = fd_ ? send(fd_->fd, buf, len, MSG_NOSIGNAL) : 0;
    return n > 0 ? (size_t)n : 0;
  }
  int read(uint8_t *buf, size_t len) {
    ssize_t n = fd_ ? recv(fd_->fd, buf, len, 0) : -1;
    return n > 0 ? (int)n : -1;
  }
  int available() {
    int n = 0;
    if (fd_) ioctl(fd_->fd, FIONREAD, &n);
    return n;
  }
  bool connected() {
    char c;
    return fd_ && recv(fd_->fd, &c, 1, MSG_PEEK) != 0;
  }
  void stop() { fd_.reset(); }

 private:
  struct Fd {
    int fd;
    ~Fd() { close(fd); }
  };
  std::shared_ptr<Fd> fd_;
};

/** Listening socket, like an Arduino network server. Port 0 selects a free port. */
class TestListener {
 public:
  explicit TestListener(uint16_t port) : port_(port) {}
  ~TestListener() { close(fd_); }
  void begin() {
    fd_ = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port_);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(a);
    TT_CHECK(bind(fd_, (sockaddr *)&a, len) == 0 && listen(fd_, 5) == 0);
    getsockname(fd_, (sockaddr *)&a, &len);
    port_ = ntohs(a.sin_port);
    fcntl(fd_, F_SETFL, O_NONBLOCK);
  }
  TestSocket accept() {
    int c = ::accept(fd_, nullptr, nullptr);
    return c >= 0 ? TestSocket(c) : TestSocket();
  }
  uint16_t port() const { return port_; }

 private:
  uint16_t port_;
  int fd_ = -1;
};

typedef SecureServer<TestListener, TestSocket> TestServer;

/** Runs `openssl s_client` with the given input. */
class OpenSslClient {
 public:
  OpenSslClient(uint16_t port, std::vector<std::string> args, const std::string &input) {
    int in[2], out[2];
    TT_CHECK(pipe(in) == 0 && pipe(out) == 0);
    pid_ = fork();
    if (pid_ == 0) {
      dup2(in[0], 0);
      dup2(out[1], 1);
      dup2(out[1], 2);
      for (int fd : {in[0], in[1], out[0], out[1]}) close(fd);
      std::string address = "127.0.0.1:" + std::to_string(port);
      std::vector<std::string> all = {"openssl", "s_client", "-connect", address, "-servername", "localhost"};
      all.insert(all.end(), args.begin(), args.end());
      std::vector<char *> argv;
      for (auto &s : all) argv.push_back(&s[0]);
      argv.push_back(nullptr);
      execvp("openssl", argv.data());
      _exit(127);
    }
    close(in[0]);
    close(out[1]);
    in_ = in[1];
    out_ = out[0];
    TT_CHECK(::write(in_, input.data(), input.size()) == (ssize_t)input.size());
  }
  ~OpenSslClient() {
    finish();
  }

  /** Sends more input. */
  void type(const std::string &input) {
    TT_CHECK(::write(in_, input.data(), input.size()) == (ssize_t)input.size());
  }
  /** Ends the process without a TLS close_notify. */
  void kill9() { kill(pid_, SIGKILL); }

  /** Output until the process ends. The process is stopped after five seconds. */
  std::string finish() {
    if (pid_ <= 0) return text_;
    fcntl(out_, F_SETFL, O_NONBLOCK);
    uint32_t start = ms();
    char buf[4096];
    for (;;) {
      ssize_t n = ::read(out_, buf, sizeof(buf));
      if (n > 0) text_.append(buf, (size_t)n);
      if (n == 0) break;
      if (n < 0 && ms() - start > 5000) {
        kill(pid_, SIGKILL);
        break;
      }
      if (n < 0) usleep(1000);
    }
    close(in_);
    close(out_);
    waitpid(pid_, nullptr, 0);
    pid_ = -1;
    return text_;
  }

 private:
  pid_t pid_ = -1;
  int in_ = -1, out_ = -1;
  std::string text_;
};

/** Waits for a client and runs the handshake. */
bool acceptOne(TestServer &server) {
  uint32_t start = ms();
  while (ms() - start < 5000) {
    if (server.accept()) return true;
    // Without a waiting client there is no error, also after a failed connection.
    if (server.client().lastError() != Error::Ok) return false;
    usleep(1000);
  }
  return false;
}

/** Reads until the text ends with a line break after at least n bytes. */
std::string readLine(TinyTLSServer &tls, size_t n = 1) {
  std::string got;
  uint8_t buf[3000];
  uint32_t start = ms();
  while (ms() - start < 5000 && (got.size() < n || got.back() != '\n')) {
    int k = tls.read(buf, sizeof(buf));
    if (k > 0) got.append((const char *)buf, (size_t)k);
    else usleep(500);
  }
  return got;
}

void say(TinyTLSServer &tls, const std::string &text) {
  TT_CHECK(tls.write((const uint8_t *)text.data(), text.size()) == text.size());
}

}  // namespace

TT_TEST(server_ecdsa_p256_sign_rfc6979) {
  auto d = unhex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
  struct { const char *msg, *r, *s; } cases[] = {
      {"sample", "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
       "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"},
      {"test", "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367",
       "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083"}};
  EcdsaP256Signer signer;
  uint8_t x[32], y[32], r[32], s[32], h[32] = {0};
  TT_CHECK(!signer.publicKey(x, y) && !signer.sign(h, r, s));
  TT_CHECK(signer.setKey(d.data()) && signer.publicKey(x, y));
  TT_CHECK_EQ_HEX(x, 32, "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6");
  TT_CHECK_EQ_HEX(y, 32, "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");
  for (auto &c : cases) {
    Sha256().digest((const uint8_t *)c.msg, strlen(c.msg), h);
    TT_CHECK(signer.sign(h, r, s));
    TT_CHECK_EQ_HEX(r, 32, c.r);
    TT_CHECK_EQ_HEX(s, 32, c.s);
    TT_CHECK(EcdsaP256().verify(x, y, h, 32, r, s) == Error::Ok);
  }
}

TT_TEST(server_ecdsa_p256_key_range) {
  auto n = unhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
  std::vector<uint8_t> zero(32, 0);
  EcdsaP256Signer signer;
  TT_CHECK(!signer.setKey(zero.data()));
  TT_CHECK(!signer.setKey(n.data()));
  n[31]--;  // the largest key; its public key is -G
  uint8_t x[32], y[32], h[32] = {0xff}, r[32], s[32];
  TT_CHECK(signer.setKey(n.data()) && signer.publicKey(x, y));
  TT_CHECK_EQ_HEX(x, 32, "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
  memset(h, 0xff, sizeof(h));  // digest above the group order
  TT_CHECK(signer.sign(h, r, s) && EcdsaP256().verify(x, y, h, 32, r, s) == Error::Ok);
}

TT_TEST(server_identity_checks_key_and_chain) {
  std::string cert = pki("ec_leaf_chain.pem"), key = pki("ec_leaf.key");
  ServerIdentity id;
  TT_CHECK(!id.ready());
  TT_CHECK(id.load(cert.c_str(), pki("evil.key").c_str()) == Error::BadPrivateKey);
  TT_CHECK(!id.ready());
  TT_CHECK(id.load(cert.c_str(), pki("ed25519_leaf.key").c_str()) == Error::BadPrivateKey);
  TT_CHECK(id.load(pki("rsa_leaf.pem").c_str(), pki("rsa_leaf.key").c_str()) == Error::BadPrivateKey);
  TT_CHECK(id.load("nothing", key.c_str()) == Error::X509BadCertificate);
  TT_CHECK(id.load(cert.c_str(), "nothing") == Error::BadPrivateKey);
  TT_CHECK(id.load(cert.substr(0, cert.size() - 60).c_str(), key.c_str()) == Error::X509BadCertificate);
  TT_CHECK(!id.ready());
  TT_CHECK(id.load(cert.c_str(), key.c_str()) == Error::Ok);
  TT_CHECK(id.ready());
  size_t two = id.certificateListSize();
  TT_CHECK(id.load(pki("ec_leaf.pem").c_str(), pki("ec_leaf_sec1.key").c_str()) == Error::Ok);  // reload, SEC 1
  TT_CHECK(id.ready() && id.certificateListSize() < two);
  std::string pem = pki("ec_leaf.pem");
  for (const char *name : {"ec_leaf_key.der", "ec_leaf_sec1.der"}) {
    std::string der = pki(name);
    TT_CHECK(id.load((const uint8_t *)pem.data(), pem.size(), (const uint8_t *)der.data(), der.size()) == Error::Ok);
    der.pop_back();
    TT_CHECK(id.load((const uint8_t *)pem.data(), pem.size(), (const uint8_t *)der.data(), der.size()) ==
             Error::BadPrivateKey);
  }
}

TT_TEST(server_handshake_with_tinytls_client) {
  struct { const char *chain, *key, *root; } cases[] = {
      {"ec_leaf_chain.pem", "ec_leaf.key", "ec_root.pem"},
      {"ed25519_leaf.pem", "ed25519_leaf.key", "ed25519_root.pem"}};
  for (auto &c : cases) {
    auto id = identity(c.chain, c.key);
    auto trust = store(c.root);
    for (size_t chunk : {0, 7}) {
      Link link(*id, trust.get(), chunk);
      TT_CHECK(link.handshake());
      TT_CHECK(link.client.verifyFlags() == 0);
      TT_CHECK(std::string(link.server.serverName()) == "localhost");
      TT_CHECK(std::string(link.server.cipherSuite()) == "TLS1-3-CHACHA20-POLY1305-SHA256");
      std::string data = pattern(chunk ? 3000 : 50000);
      TT_CHECK(Link::transfer(link.client, link.server, data) == data);
      TT_CHECK(Link::transfer(link.server, link.client, data) == data);
      TT_CHECK(link.server.closeNotify() != Error::Internal);
      // The sessions can be used again.
      if (chunk == 0) {
        link.to_client.clear();
        link.to_server.clear();
        link.client.reset();
        link.server.reset();
        TT_CHECK(link.handshake());
        TT_CHECK(Link::transfer(link.client, link.server, "again") == "again");
      }
    }
  }
}

TT_TEST(server_client_rejects_wrong_identity) {
  auto id = identity("ec_leaf_chain.pem", "ec_leaf.key");
  auto trust = store("evil_root.pem");
  Link link(*id, trust.get());
  TT_CHECK(!link.handshake());
  TT_CHECK(link.client_error == Error::CertificateVerifyFailed);
  TT_CHECK(!link.server.handshakeComplete());
}

TT_TEST(server_handshake_detects_every_corrupted_byte) {
  // Flips one bit at many positions of either direction. At least one side must notice, and
  // the handshake must never complete on both.
  auto id = identity("ed25519_leaf.pem", "ed25519_leaf.key");
  auto trust = store("ed25519_root.pem");
  Link good(*id, trust.get());
  TT_CHECK(good.handshake());
  size_t to_server = good.client_net.sent(), to_client = good.server_net.sent();
  for (int direction = 0; direction < 2; direction++) {
    size_t total = direction ? to_client : to_server;
    for (size_t at = 0; at < total; at += 1 + total / 60) {
      if (direction == 0 && at == 2) continue;  // legacy record version: ignored by definition
      Link link(*id, trust.get());
      (direction ? link.server_net : link.client_net).flip_at = at;
      bool both = link.handshake();
      // Record versions are not authenticated in plaintext records.
      if (both) fprintf(stderr, "  corruption at %zu in direction %d was not detected\n", at, direction);
      TT_CHECK(!both);
    }
  }
}

TT_TEST(server_corrupted_data_closes_the_connection) {
  auto id = identity("ec_leaf.pem", "ec_leaf.key");
  Link link(*id, nullptr);
  TT_CHECK(link.handshake());
  link.client_net.flip_at = link.client_net.sent() + 10;
  TT_CHECK(link.client.write((const uint8_t *)"hello", 5) == 5);
  TT_CHECK(link.server.available() == 0);
  TT_CHECK(link.server.peerClosed());
  link.client_net.flip_at = (size_t)-1;
  TT_CHECK(link.client.write((const uint8_t *)"hello", 5) == 5);
  uint8_t buf[8];
  TT_CHECK(link.server.read(buf, sizeof(buf)) < 0);
}

TT_TEST(server_reports_how_the_connection_ended) {
  auto id = identity("ec_leaf.pem", "ec_leaf.key");
  uint8_t buf[8];
  {
    Link link(*id, nullptr);
    TT_CHECK(link.handshake());
    TT_CHECK(link.server.available() == 0 && link.server.receiveError() == Error::Ok);
    TT_CHECK(link.client.closeNotify() == Error::Ok);
    TT_CHECK(link.server.available() == 0 && link.server.peerClosed());
    for (int i = 0; i < 2; i++) TT_CHECK(link.server.read(buf, sizeof(buf)) == code(Error::PeerCloseNotify));
  }
  {
    Link link(*id, nullptr);
    TT_CHECK(link.handshake());
    link.client_net.flip_at = link.client_net.sent() + 10;
    TT_CHECK(link.client.write((const uint8_t *)"hello", 5) == 5);
    TT_CHECK(link.server.available() == 0);
    for (int i = 0; i < 2; i++) TT_CHECK(link.server.read(buf, sizeof(buf)) == code(Error::InvalidRecord));
  }
}

TT_TEST(server_limits_records_without_data) {
  auto id = identity("ec_leaf.pem", "ec_leaf.key");
  const std::vector<uint8_t> ticket = {4, 0, 0, 0};  // NewSessionTicket: ignored
  Link link(*id, nullptr);
  TT_CHECK(link.handshake());
  for (int round = 0; round < 3; round++) {  // data in between resets the limit
    for (int i = 0; i < 20; i++) TT_CHECK(link.client.sendRaw(22, ticket));
    TT_CHECK(Link::transfer(link.client, link.server, "data") == "data");
  }
  for (int i = 0; i < 100; i++) TT_CHECK(link.client.sendRaw(22, ticket));
  TT_CHECK(link.server.available() == 0);
  TT_CHECK(link.server.receiveError() == Error::UnexpectedMessage);
  TT_CHECK(link.to_server.size() > 50 * 20);  // it stopped early
}

TT_TEST(server_connection_tells_truncation_from_a_proper_end) {
  auto id = identity("ec_leaf_chain.pem", "ec_leaf.key");
  TestServer server(0);
  server.setIdentity(*id);
  server.begin();
  for (bool proper : {true, false}) {
    OpenSslClient client(server.server().port(), {}, "hello\n");
    TT_CHECK(acceptOne(server));
    uint32_t start = ms();
    while (server.client().available() < 6 && ms() - start < 3000) usleep(500);
    if (proper) client.type("Q\n");
    else client.kill9();
    usleep(100000);
    TT_CHECK(server.client().connected());  // there is still data to read
    TT_CHECK(readLine(server.client()) == "hello\n");
    TT_CHECK(!server.client().connected());
    TT_CHECK(server.client().lastError() == (proper ? Error::Ok : Error::ConnectionClosed));
    TT_CHECK(server.client().read() == -1);
    server.client().stop();
    TT_CHECK(!server.client().connected() && server.client().available() == 0);
  }
}

TT_TEST(server_next_client_waits) {
  auto id = identity("ec_leaf_chain.pem", "ec_leaf.key");
  TestServer server(0);
  server.setIdentity(*id);
  server.begin();
  OpenSslClient first(server.server().port(), {"-quiet"}, "one\n");
  TT_CHECK(acceptOne(server));
  OpenSslClient second(server.server().port(), {"-quiet"}, "two\n");
  usleep(100000);
  for (int i = 0; i < 20; i++) TT_CHECK(!server.accept());
  TT_CHECK(server.client().connected());
  TT_CHECK(readLine(server.client()) == "one\n");
  say(server.client(), "first\n");
  server.client().stop();
  TT_CHECK(first.finish().find("first") != std::string::npos);
  TT_CHECK(acceptOne(server));
  TT_CHECK(readLine(server.client()) == "two\n");
  second.kill9();
  usleep(50000);
  // The second client is gone without stop(): the server is free again.
  OpenSslClient third(server.server().port(), {"-quiet"}, "three\n");
  TT_CHECK(acceptOne(server));
  TT_CHECK(readLine(server.client()) == "three\n");
  server.client().stop();
}

TT_TEST(server_ignores_endless_empty_records) {
  auto id = identity("ec_leaf.pem", "ec_leaf.key");
  Link link(*id, nullptr);
  const uint8_t ccs[] = {20, 3, 3, 0, 1, 1};
  for (int i = 0; i < 1000; i++) link.to_server.insert(link.to_server.end(), ccs, ccs + sizeof(ccs));
  TT_CHECK(link.server.handshake() == Error::UnexpectedMessage);
  TT_CHECK(link.server.handshake() == Error::UnexpectedMessage);  // the failure is final
  TT_CHECK(link.to_client.size() == 7 && link.to_client[0] == 21 && link.to_client[6] == 10);  // alert
}

TT_TEST(server_without_identity_fails) {
  TestServer server(0);
  TT_CHECK(!server.client().accept());
  TT_CHECK(server.client().lastError() == Error::BadInput);
}

TT_TEST(server_openssl_clients) {
  struct {
    const char *chain, *key, *root;
    std::vector<std::string> args;
    const char *cipher;
  } cases[] = {
      {"ec_leaf_chain.pem", "ec_leaf.key", "ec_root.pem", {}, "CHACHA20"},
      {"ed25519_leaf.pem", "ed25519_leaf.key", "ed25519_root.pem", {}, "CHACHA20"},
      {"p384_leaf.pem", "p384_leaf.key", "p384_root.pem", {}, "CHACHA20"},
      {"ec_leaf_chain.pem", "ec_leaf.key", "ec_root.pem", {"-ciphersuites", "TLS_AES_128_GCM_SHA256"}, "AES-128"},
      {"ec_leaf_chain.pem", "ec_leaf.key", "ec_root.pem", {"-no_middlebox"}, "CHACHA20"},
      // The client sends a P-256 share only: needs a HelloRetryRequest.
      {"ec_leaf_chain.pem", "ec_leaf.key", "ec_root.pem", {"-groups", "P-256:X25519"}, "CHACHA20"},
  };
  for (auto &c : cases) {
    auto id = identity(c.chain, c.key);
    TestServer server(0);
    server.setIdentity(*id);
    server.begin();
    std::vector<std::string> args = {"-quiet", "-verify_return_error", "-verify_hostname", "localhost",
                                     "-CAfile", pkiPath(c.root)};
    args.insert(args.end(), c.args.begin(), c.args.end());
    std::string request = "request from openssl\n";
    OpenSslClient client(server.server().port(), args, request);
    bool ok = acceptOne(server);
    TT_CHECK(ok);
    if (!ok) {
      fprintf(stderr, "  %s\n  %s\n", server.client().errorText(), client.finish().c_str());
      continue;
    }
    TT_CHECK(std::string(server.client().serverName()) == "localhost");
    TT_CHECK(std::string(server.client().cipherSuite()).find(c.cipher) != std::string::npos);
    TT_CHECK(readLine(server.client()) == request);
    std::string body(40000, 'x');
    say(server.client(), "response " + body + " end\n");
    server.client().stop();
    TT_CHECK(client.finish().find("response " + body + " end") != std::string::npos);
  }
}

TT_TEST(server_openssl_key_update) {
  auto id = identity("ec_leaf_chain.pem", "ec_leaf.key");
  TestServer server(0);
  server.setIdentity(*id);
  server.begin();
  // "K" makes s_client send a KeyUpdate that requests one in return.
  OpenSslClient client(server.server().port(), {}, "K\n");
  TT_CHECK(acceptOne(server));
  uint32_t start = ms();
  while (ms() - start < 300) {
    TT_CHECK(server.client().available() == 0);
    usleep(1000);
  }
  say(server.client(), "after the key update\n");
  TT_CHECK(server.client().connected());
  server.client().stop();
  std::string text = client.finish();
  TT_CHECK(text.find("KEYUPDATE") != std::string::npos);
  TT_CHECK(text.find("after the key update") != std::string::npos);
}

TT_TEST(server_refuses_incompatible_clients_and_recovers) {
  auto id = identity("ec_leaf_chain.pem", "ec_leaf.key");
  TestServer server(0);
  server.setIdentity(*id);
  server.begin();
  struct {
    std::vector<std::string> args;
    Error error;
    const char *alert;
  } cases[] = {
      {{"-tls1_2"}, Error::ProtocolVersion, "protocol version"},
      {{"-groups", "P-256"}, Error::NoCommonParameters, "handshake failure"},
      {{"-sigalgs", "RSA-PSS+SHA256"}, Error::NoCommonParameters, "handshake failure"},
      {{"-ciphersuites", "TLS_AES_256_GCM_SHA384", "-tls1_3"}, Error::NoCommonParameters, "handshake failure"},
  };
  for (auto &c : cases) {
    OpenSslClient client(server.server().port(), c.args, "");
    TT_CHECK(!acceptOne(server));
    TT_CHECK(server.client().lastError() == c.error);
    TT_CHECK(client.finish().find(c.alert) != std::string::npos);
  }
  // The same object then serves a good client.
  OpenSslClient client(server.server().port(), {"-quiet"}, "hello\n");
  TT_CHECK(acceptOne(server));
  TT_CHECK(readLine(server.client()) == "hello\n");
  say(server.client(), "welcome\n");
  server.client().stop();
  TT_CHECK(client.finish().find("welcome") != std::string::npos);
}

TT_TEST(server_silent_client_times_out) {
  auto id = identity("ec_leaf_chain.pem", "ec_leaf.key");
  TestServer server(0);
  server.setIdentity(*id);
  server.client().setTimeout(200);
  server.begin();
  int s = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_port = htons(server.server().port());
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  TT_CHECK(connect(s, (sockaddr *)&a, sizeof(a)) == 0);
  uint32_t start = ms();
  TT_CHECK(!acceptOne(server));
  TT_CHECK(server.client().lastError() == Error::ConnectionClosed);
  TT_CHECK(ms() - start >= 200 && ms() - start < 3000);
  close(s);
}
