/**
 * @file entropy_source.h
 * Interface for entropy sources.
 */
#pragma once

#include "config.h"

namespace tinytls {

/**
 * @brief Interface for a source of entropy.
 *
 * Implement poll() to supply random bytes from hardware, a sensor or application
 * data, and register the source with Entropy::addSource(). The source must
 * outlive the Entropy pool that uses it.
 *
 * @code
 * class AdcSource : public tinytls::EntropySource {
 *  public:
 *   bool poll(uint8_t *out, size_t len, size_t *olen) override { // ... return true; }
 * };
 * @endcode
 */
class EntropySource {
 public:
  virtual ~EntropySource() {}

  /**
   * Writes up to len bytes to out and reports the count in olen. Returns true on
   * success. A source that has no real entropy must return false, not weak data.
   */
  virtual bool poll(uint8_t *out, size_t len, size_t *olen) = 0;
};

/**
 * @brief Base class for generators that fill a whole buffer or fail.
 *
 * Implements poll() on top of fill(), so a platform class contains only the access
 * to its generator.
 */
class HardwareEntropySource : public EntropySource {
 public:
  bool poll(uint8_t *out, size_t len, size_t *olen) override {
    bool ok = fill(out, len);
    if (olen) *olen = ok ? len : 0;
    return ok;
  }

 protected:
  /** Fills out with len random bytes. Returns false on failure. */
  virtual bool fill(uint8_t *out, size_t len) = 0;
};

}  // namespace tinytls
