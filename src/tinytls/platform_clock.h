/**
 * @file platform_clock.h
 * Default clock and idle function for timeouts.
 */
#pragma once

#include <stdint.h>

#if !defined(ARDUINO) || defined(__linux__) || defined(__APPLE__) || defined(_WIN32)
#include <chrono>
#include <thread>

namespace tinytls {

/** @brief Desktop: the steady clock. */
class StdPlatformClock {
 public:
  /** Milliseconds since an arbitrary start; wraps around. */
  uint32_t ms() const {
    using namespace std::chrono;
    return (uint32_t)duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
  }
  /** Waits for about a millisecond. */
  void idle() const { std::this_thread::sleep_for(std::chrono::milliseconds(1)); }
};

/** The clock of the current platform. */
typedef StdPlatformClock PlatformClock;

}  // namespace tinytls

#else
#include <Arduino.h>

namespace tinytls {

/** @brief Arduino: millis() and delay(). */
class ArduinoPlatformClock {
 public:
  /** Milliseconds since the start; wraps around. */
  uint32_t ms() const { return millis(); }
  /** Waits for a millisecond; other tasks can run. */
  void idle() const { delay(1); }
};

/** The clock of the current platform. */
typedef ArduinoPlatformClock PlatformClock;

}  // namespace tinytls
#endif
