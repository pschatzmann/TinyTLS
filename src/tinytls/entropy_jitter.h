/**
 * @file entropy_jitter.h
 * Entropy source based on timing jitter with Von Neumann extraction.
 */
#pragma once

#include <string.h>
#include "config.h"
#include "entropy_source.h"
#include "wipe.h"

// ---------------------------------------------------------------- Clock: desktop
#if !defined(ARDUINO) || defined(__linux__) || defined(__APPLE__) || defined(_WIN32)
#include <chrono>

namespace tinytls {

/** @brief Desktop: the steady clock in nanoseconds. */
class StdJitterClock {
 public:
  /** The current time in ticks. */
  uint32_t now() const {
    using namespace std::chrono;
    return (uint32_t)duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count();
  }
};

/** The default clock of the current platform. */
typedef StdJitterClock JitterClock;

}  // namespace tinytls

// ---------------------------------------------------------------- Clock: Arduino
#else
#include <Arduino.h>

namespace tinytls {

/** @brief Arduino: micros(). */
class ArduinoJitterClock {
 public:
  /** The current time in ticks. */
  uint32_t now() const { return micros(); }
};

/** The default clock of the current platform. */
typedef ArduinoJitterClock JitterClock;

}  // namespace tinytls
#endif

namespace tinytls {

/**
 * @brief Continuous health tests for a noise source.
 *
 * Contains the repetition count and adaptive proportion tests of NIST SP 800-90B
 * section 4.4, and a lag test that detects short periodic patterns. The limits
 * assume at least 0.5 bits of entropy per sample; a source of that quality fails a
 * test with a probability of about 2^-40.
 */
class JitterHealthTest {
 public:
  /** Creates a test without history. */
  JitterHealthTest() { reset(); }

  /** Forgets all samples. */
  void reset() {
    memset(this, 0, sizeof(*this));
  }

  /** Adds a sample. Returns false if the samples so far are too predictable. */
  bool add(uint8_t sample) {
    bool ok = true;
    repeats_ = (seen_ > 0 && sample == history_[(pos_ + MaxLag - 1) % MaxLag]) ? repeats_ + 1 : 1;
    if (repeats_ >= RepetitionLimit) ok = false;

    if (window_pos_ == 0) {
      reference_ = sample;
      same_ = 0;
      memset(lag_hits_, 0, sizeof(lag_hits_));
    }
    if (sample == reference_ && ++same_ >= WindowLimit) ok = false;
    for (int lag = 1; lag <= seen_; lag++) {
      if (sample == history_[(pos_ + MaxLag - lag) % MaxLag] && ++lag_hits_[lag - 1] >= WindowLimit) {
        ok = false;
      }
    }
    window_pos_ = (uint16_t)((window_pos_ + 1) % WindowSize);

    history_[pos_] = sample;
    pos_ = (uint8_t)((pos_ + 1) % MaxLag);
    if (seen_ < MaxLag) seen_++;
    return ok;
  }

 private:
  static constexpr int MaxLag = 16;           ///< Longest period that is detected.
  static constexpr int WindowSize = 512;      ///< Samples per window.
  static constexpr int WindowLimit = 432;     ///< Matches per window that fail.
  static constexpr int RepetitionLimit = 81;  ///< Equal samples in a row that fail.

  uint8_t history_[MaxLag];
  uint16_t lag_hits_[MaxLag];
  uint16_t repeats_, same_, window_pos_;
  uint8_t reference_, pos_, seen_;
};

/**
 * @brief Entropy source that extracts random bits from timing jitter.
 *
 * Each sample measures one step of a clock: the number of ticks it advanced, and how
 * often it could be read until then. The lowest bits of both form a raw bit. A Von Neumann
 * extractor takes pairs of raw bits and turns 01 into 0 and 10 into 1; it discards
 * 00 and 11, which removes a constant bias. Eight extracted bits are combined into each
 * output bit.
 *
 * The source is not registered automatically. Use it on boards without a hardware
 * generator, or as an additional source:
 *
 * @code
 * JitterEntropySource jitter;
 * entropy.addSource(&jitter);          // or client.addEntropySource(jitter)
 * @endcode
 *
 * @warning Von Neumann extraction removes bias, but it does not create entropy, and
 * it assumes that the raw bits are independent. Jitter needs something that is not
 * synchronous to the CPU: a clock from a second oscillator, or caches and interrupts
 * from other devices. If the clock and the CPU run from the same crystal, the
 * samples can be a fixed pattern that repeats after each reset. poll() returns false
 * for constant values and short periods, but no test can recognise every
 * deterministic pattern. Check a new board with the JitterTest example.
 */
class JitterEntropySource : public HardwareEntropySource {
 public:
  /** A clock that returns ticks; it may wrap around. */
  typedef uint32_t (*ClockFn)();

  /**
   * Creates the source. Pass a clock to replace the default (micros() on Arduino), ideally
   * a timer that runs from another oscillator than the CPU.
   */
  explicit JitterEntropySource(ClockFn clock = nullptr) : custom_clock_(clock), last_(0) {}

  /** Takes one raw sample. Returns false if the clock does not advance. For diagnostics. */
  bool sample(uint8_t &value) {
    uint32_t now = last_, reads = 0;
    while (now == last_) {
      if (++reads > MaxReads) return false;
      now = ticks();
    }
    value = (uint8_t)((now - last_) ^ (reads << 4) ^ (reads >> 4));
    last_ = now;
    return true;
  }

 protected:
  bool fill(uint8_t *out, size_t len) override {
    raw_test_.reset();
    bit_test_.reset();
    last_ = ticks();
    uint8_t ignored;
    bool ok = sample(ignored);  // the first step is incomplete
    for (size_t i = 0; ok && i < len; i++) ok = extractByte(out[i]);
    if (!ok) secureWipe(out, len);
    raw_test_.reset();
    bit_test_.reset();
    return ok;
  }

 private:
  static constexpr uint32_t MaxReads = 1000000;  ///< Reads after which the clock counts as stopped.
  static constexpr int Oversampling = 8;         ///< Extracted bits per output bit.
  static constexpr int MaxPairs = 64;            ///< Mean number of pairs allowed per extracted bit.

  uint32_t ticks() const { return custom_clock_ ? custom_clock_() : clock_.now(); }

  bool extractByte(uint8_t &out) {
    int pairs = 8 * Oversampling * MaxPairs;
    uint8_t acc = 0;
    for (int n = 0; n < 8 * Oversampling; n++) {
      uint8_t bit;
      if (!extractBit(bit, pairs)) return false;
      acc = (uint8_t)(((acc << 1) | (acc >> 7)) ^ bit);
    }
    out = acc;
    return true;
  }

  /** Von Neumann extractor. Fails if the pairs are used up. */
  bool extractBit(uint8_t &bit, int &pairs) {
    while (pairs-- > 0) {
      uint8_t first, second;
      if (!rawBit(first) || !rawBit(second)) return false;
      if (first != second) {
        bit = first;
        return bit_test_.add(bit);
      }
    }
    return false;
  }

  bool rawBit(uint8_t &bit) {
    uint8_t v;
    if (!sample(v) || !raw_test_.add(v)) return false;
    bit = (v ^ (v >> 4)) & 1;  // the lowest bits of the ticks and of the reads
    return true;
  }

  JitterClock clock_;
  ClockFn custom_clock_;
  uint32_t last_;
  JitterHealthTest raw_test_;  ///< Tests the samples.
  JitterHealthTest bit_test_;  ///< Tests the extracted bits, for example for alternating input.
};

}  // namespace tinytls
