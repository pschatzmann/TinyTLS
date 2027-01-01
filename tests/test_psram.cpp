// Tests for the large buffers: placement in PSRAM, size, and behaviour without enough memory.
// Some ESP32 cores add the PSRAM to the heap after the global constructors ran; the allocator
// below imitates that.
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include <deque>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>

#include "test_main.h"

namespace {
bool psram_ready = false;
size_t psram_requests = 0;  // also counts the refused ones
size_t psram_used = 0;
size_t psram_peak = 0;
size_t memory_limit = (size_t)-1;  // for the sum of the PSRAM, and for single blocks in RAM

const size_t kPrefix = 16;  // keeps the size of a block

void *psramAlloc(size_t n) {
  psram_requests++;
  if (!psram_ready || psram_used + n > memory_limit) return nullptr;
  uint8_t *p = (uint8_t *)malloc(kPrefix + n);
  memcpy(p, &n, sizeof(n));
  psram_used += n;
  if (psram_used > psram_peak) psram_peak = psram_used;
  return p + kPrefix;
}

void psramFree(void *v) {
  uint8_t *p = (uint8_t *)v - kPrefix;
  size_t n;
  memcpy(&n, p, sizeof(n));
  psram_used -= n;
  free(p);
}

// Small work buffers of the cryptography are not limited: the library still aborts without them.
void *ramAlloc(size_t n) { return n > 1024 && n > memory_limit ? nullptr : malloc(n); }
}  // namespace

#define TINYTLS_PSRAM_ALLOC(n) psramAlloc(n)
#define TINYTLS_PSRAM_FREE(p) psramFree(p)
#define malloc(n) ramAlloc(n)  // for the library only: everything else is included above
#include "TinyTLS.h"
#undef malloc

using namespace tinytls;

namespace {

class NoTransport : public Transport {
 public:
  bool connect(const char *, uint16_t) override { return true; }
  size_t write(const uint8_t *, size_t len) override { return len; }
  int read(uint8_t *, size_t) override { return -1; }
  int available() override { return 0; }
  bool connected() override { return false; }
  void stop() override {}
};

// Global objects, as in a sketch: constructed while there is no PSRAM yet.
NoTransport net;
TinyTLS client;
TinyTLSServer server;
CertificateStore store;
ServerIdentity identity;
const size_t requests_by_constructors = psram_requests;

}  // namespace

TT_TEST(psram_global_objects_allocate_nothing) { TT_CHECK(requests_by_constructors == 0); }

TT_TEST(psram_unused_objects_are_safe) {
  TT_CHECK(!client.connected() && !server.connected());
  client.stop();
  TT_CHECK(store.size() == 0);
  Session session;  // never bound
  session.reset();
  TT_CHECK(!session.handshakeComplete());
  TT_CHECK(session.handshake() == Error::BadInput);
  TT_CHECK(psram_requests == 0);
}

TT_TEST(psram_client_buffers) {
  psram_ready = true;
  client.attach(net);
  client.setTimeout(20);
  size_t before = psram_requests;
  for (int i = 0; i < 2; i++) TT_CHECK(!client.connect("localhost", 443));  // nobody answers
  TT_CHECK(psram_requests > before);
  TT_CHECK(psram_used == 0);  // a failed connection keeps no buffers
}

TT_TEST(psram_reserve) {
  psram_ready = true;
  HeapArray<uint8_t> a(0, Placement::Psram, Allocation::Later);
  TT_CHECK(a.data() == nullptr);
  TT_CHECK(a.reserve(10) && a.inPsram() && a.size() >= 10);
  uint8_t *p = a.data();
  p[3] = 7;
  TT_CHECK(a.reserve(5) && a.data() == p && p[3] == 7);  // large enough: nothing changes
  TT_CHECK(a.reserve(5000) && a.size() >= 5000 && a[3] == 0);
  TT_CHECK(psram_used == a.size());
  memory_limit = 6000;
  TT_CHECK(!a.reserve(7000) && a.data() == nullptr && psram_used == 0);
  TT_CHECK(a.reserve(100));
  memory_limit = (size_t)-1;
  a.release();
  a.release();
  TT_CHECK(psram_used == 0 && !a.inPsram());
}

#ifdef TINYTLS_TEST_PKI
namespace {
std::string pki(const char *name) {
  std::ifstream f(std::string(TINYTLS_TEST_PKI) + "/" + name, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(f)), {});
}

typedef std::deque<uint8_t> Pipe;

class PipeTransport : public NoTransport {
 public:
  PipeTransport(Pipe &in, Pipe &out) : in_(in), out_(out) {}
  size_t write(const uint8_t *buf, size_t len) override {
    out_.insert(out_.end(), buf, buf + len);
    return len;
  }
  int read(uint8_t *buf, size_t len) override {
    size_t n = len < in_.size() ? len : in_.size();
    for (size_t i = 0; i < n; i++, in_.pop_front()) buf[i] = in_.front();
    return n ? (int)n : -1;
  }
  int available() override { return (int)in_.size(); }
  bool connected() override { return true; }

 private:
  Pipe &in_, &out_;
};

/** Client and server in memory; only one of them uses the counted memory at a time. */
struct Link {
  Link() : client_net(to_client, to_server), server_net(to_server, to_client) {
    std::string pem = pki("ec_leaf_chain.pem");
    TT_CHECK(identity.load(pem.c_str(), pki("ec_leaf.key").c_str()) == Error::Ok);
    drbg.seed(entropy);
    client.bind(&client_net, &drbg);
    client.configure(VerifyMode::None, nullptr, nullptr);
    server.bind(&server_net, &drbg);
    server.setIdentity(&identity);
    base = psram_used;
  }
  /** Runs one side with a limit for its memory, and measures it. */
  Error step(SessionBase &side, size_t &used, size_t &peak, size_t limit = (size_t)-1) {
    psram_used = used;
    psram_peak = used;
    memory_limit = limit;
    Error rc = side.handshake();
    memory_limit = (size_t)-1;
    used = psram_used;
    if (psram_peak > peak) peak = psram_peak;
    return rc;
  }
  Pipe to_client, to_server;
  PipeTransport client_net, server_net;
  ServerIdentity identity;
  Entropy entropy;
  Drbg drbg;
  Session client;
  ServerSession server;
  size_t base = 0, client_used = 0, client_peak = 0, server_used = 0, server_peak = 0;
};
}  // namespace

TT_TEST(psram_certificates) {
  psram_ready = true;
  size_t before = psram_used;
  std::string pem = pki("ec_leaf_chain.pem");
  TT_CHECK(store.addPem((const uint8_t *)pem.data(), pem.size()) == Error::Ok);
  TT_CHECK(psram_used - before >= TINYTLS_X509_MAX_CERTS * TINYTLS_X509_MAX_CERT_SIZE);
  before = psram_used;
  TT_CHECK(identity.load(pem.c_str(), pki("ec_leaf.key").c_str()) == Error::Ok);
  TT_CHECK(psram_used > before);

  memory_limit = 100;
  CertificateStore none;
  ServerIdentity nobody;
  TT_CHECK(none.addPem((const uint8_t *)pem.data(), pem.size()) == Error::OutOfMemory);
  TT_CHECK(nobody.load(pem.c_str(), pki("ec_leaf.key").c_str()) == Error::OutOfMemory);
  memory_limit = (size_t)-1;
}

TT_TEST(psram_buffers_have_the_size_that_is_needed) {
  psram_ready = true;
  size_t outside = psram_used;
  {
    Link link;
    Error c = Error::WantRead, s = Error::WantRead;
    for (int i = 0; i < 10 && (c != Error::Ok || s != Error::Ok); i++) {
      c = link.step(link.client, link.client_used, link.client_peak);
      s = link.step(link.server, link.server_used, link.server_peak);
    }
    TT_CHECK(c == Error::Ok && s == Error::Ok);
    printf("  buffers in the handshake: client %zu bytes, server %zu bytes\n", link.client_peak, link.server_peak);
    TT_CHECK(link.client_peak < 10000 && link.server_peak < 5000);
    TT_CHECK(link.client_used == 0 && link.server_used == 0);  // nothing is kept after the handshake

    psram_used = psram_peak = 0;
    std::string data(300, 'x');
    uint8_t buf[300];
    TT_CHECK(link.client.write((const uint8_t *)data.data(), data.size()) == 300);
    TT_CHECK(link.server.read(buf, sizeof(buf)) == 300);
    TT_CHECK(psram_used <= 2 * 512);
    std::string big(100000, 'y');
    TT_CHECK(link.client.write((const uint8_t *)big.data(), big.size()) == TINYTLS_MAX_SEND_LENGTH);
    TT_CHECK(link.server.available() == TINYTLS_MAX_SEND_LENGTH);
    TT_CHECK(psram_used <= 2 * (TINYTLS_MAX_SEND_LENGTH + 512));
    link.client.releaseBuffers();
    link.server.releaseBuffers();
    TT_CHECK(psram_used == 0);
    psram_used = link.base;
  }
  TT_CHECK(psram_used == outside);
}

TT_TEST(psram_too_little_memory_is_an_error) {
  psram_ready = true;
  size_t outside = psram_used;
  int failures = 0;
  for (size_t limit = 0; limit < 12000; limit += 256) {
    Link link;
    Error c = Error::WantRead, s = Error::WantRead;
    for (int i = 0; i < 10 && (c == Error::WantRead || s == Error::WantRead); i++) {
      if (c == Error::WantRead) c = link.step(link.client, link.client_used, link.client_peak, limit);
      if (s == Error::WantRead) s = link.step(link.server, link.server_used, link.server_peak, limit);
    }
    bool failed = c == Error::OutOfMemory || s == Error::OutOfMemory;
    TT_CHECK(failed || (c == Error::Ok && s == Error::Ok));
    failures += failed;
    psram_used = link.client_used + link.server_used + link.base;
  }
  TT_CHECK(failures > 3 && failures < 40);
  TT_CHECK(psram_used == outside);
}
#endif
