// Tests for the entropy pool and the jitter source, with simulated clocks.
#include "test_main.h"
#include "TinyTLS.h"

using namespace tinytls;
using namespace tinytls_test;

namespace {

uint32_t g_time, g_calls, g_period, g_noise;

uint32_t noise() {  // xorshift32: reproducible "jitter"
  g_noise ^= g_noise << 13;
  g_noise ^= g_noise >> 17;
  g_noise ^= g_noise << 5;
  return g_noise;
}

uint32_t stoppedClock() { return 42; }
uint32_t constantClock() { return g_time += 5; }
uint32_t periodicClock() {
  static const uint8_t steps[16] = {1, 9, 2, 14, 5, 5, 8, 3, 11, 6, 4, 13, 7, 10, 12, 9};
  return g_time += steps[g_calls++ % g_period];
}
uint32_t noisyClock() { return g_time += 1 + noise() % 64; }
uint32_t biasedClock() { return g_time += noise() % 100 < 65 ? 1 : 2; }
/** Noisy at first, then stuck. */
uint32_t dyingClock() { return g_time += ++g_calls < 3000 ? 1 + noise() % 64 : 7; }

bool pollWith(JitterEntropySource::ClockFn clock, uint8_t *out, size_t len) {
  g_time = g_calls = 0;
  g_noise = 2463534242u;
  JitterEntropySource source(clock);
  size_t olen = 99;
  bool ok = source.poll(out, len, &olen);
  TT_CHECK(olen == (ok ? len : 0));
  return ok;
}

}  // namespace

TT_TEST(entropy_jitter_rejects_predictable_clocks) {
  uint8_t out[32];
  TT_CHECK(!pollWith(stoppedClock, out, sizeof(out)));
  TT_CHECK(!pollWith(constantClock, out, sizeof(out)));
  for (g_period = 1; g_period <= 16; g_period++) TT_CHECK(!pollWith(periodicClock, out, sizeof(out)));
}

TT_TEST(entropy_jitter_wipes_output_on_failure) {
  uint8_t out[32];
  memset(out, 0xAA, sizeof(out));
  TT_CHECK(!pollWith(dyingClock, out, sizeof(out)));
  TT_CHECK(hex(out, sizeof(out)) == std::string(64, '0'));
}

TT_TEST(entropy_jitter_removes_bias) {
  // 65 % of the raw bits are equal; the extracted bits must be balanced.
  std::vector<uint8_t> out(4096);
  for (auto clock : {noisyClock, biasedClock}) {
    TT_CHECK(pollWith(clock, out.data(), out.size()));
    int ones = 0;
    for (uint8_t b : out) {
      for (int i = 0; i < 8; i++) ones += (b >> i) & 1;
    }
    TT_CHECK(ones > 16384 - 500 && ones < 16384 + 500);  // 5.5 standard deviations
  }
}

TT_TEST(entropy_jitter_works_with_the_platform_clock) {
  JitterEntropySource source;
  uint8_t a[32], b[32];
  size_t olen = 0;
  TT_CHECK(source.poll(a, sizeof(a), &olen) && olen == sizeof(a));
  TT_CHECK(source.poll(b, sizeof(b), &olen) && olen == sizeof(b));
  TT_CHECK(memcmp(a, b, sizeof(a)) != 0);
  Entropy entropy;
  TT_CHECK(entropy.addSource(&source) && entropy.getBytes(a, sizeof(a)));
}
