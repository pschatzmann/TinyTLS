/**
 * @file entropy.h
 * Entropy pool that mixes several entropy sources with SHA-256.
 *
 * The constructor registers the platform source, which reads the hardware random
 * number generator of the board. On a board without a supported generator the
 * platform source fails, and so does the pool until the application registers a
 * source of its own with addSource(). See entropy_platform.h for the list.
 */
#pragma once

#include <string.h>
#include "config.h"
#include "entropy_platform.h"
#include "entropy_source.h"
#include "heap.h"
#include "sha256.h"
#include "wipe.h"

namespace tinytls {

/**
 * @brief Entropy pool that mixes several sources through SHA-256.
 *
 * The pool registers the platform source when it is created. Each getBytes()
 * call gathers from every source, then expands the pool with a counter and
 * ratchets it forward, so earlier outputs cannot be recomputed from later state.
 * Up to MaxSources sources can be registered.
 *
 * The pool is the input of Drbg::seed(); applications rarely use it directly.
 *
 * @note The class is not copyable, because the pool keeps pointers to its
 * sources. Sources registered with addSource() must outlive the pool.
 */
class Entropy {
 public:
  /** Creates a pool with the platform source registered. */
  Entropy() : pool_(), counter_(0), platform_(), sources_(), count_(0), scratch_(MaxBlock), msg_(), block_(), next_() {
    addSource(&platform_, 32);
  }

  /** Wipes the pool. */
  ~Entropy() { secureWipe(pool_, sizeof(pool_)); }

  Entropy(const Entropy &) = delete;
  Entropy &operator=(const Entropy &) = delete;

  /**
   * Registers an additional source. The object must outlive the pool.
   * Returns false when MaxSources sources are already registered.
   */
  bool addSource(EntropySource *source, size_t threshold = 32) {
    if (count_ >= MaxSources || source == nullptr) return false;
    sources_[count_].source = source;
    sources_[count_].threshold = threshold;
    count_++;
    return true;
  }

  /** Fills out with entropy-derived bytes. Returns false if every source failed or delivered nothing. */
  bool getBytes(uint8_t *out, size_t len) {
    if (!gather()) return false;
    size_t done = 0;
    while (done < len) {
      memcpy(msg_, pool_, 32);
      for (int i = 0; i < 8; i++) msg_[32 + i] = (uint8_t)(counter_ >> (56 - 8 * i));
      counter_++;
      hash_.digest(msg_, sizeof(msg_), block_);
      size_t n = len - done < 32 ? len - done : 32;
      memcpy(out + done, block_, n);
      done += n;
      // Ratchet the pool so earlier outputs cannot be recomputed.
      memcpy(next_, pool_, 32);
      memcpy(next_ + 32, block_, 32);
      hash_.digest(next_, sizeof(next_), pool_);
      secureWipe(block_, sizeof(block_));
      secureWipe(msg_, sizeof(msg_));
      secureWipe(next_, sizeof(next_));
    }
    return true;
  }

  static constexpr size_t MaxSources = 8;  ///< Maximum number of registered sources.

 private:
  static constexpr size_t MaxBlock = 256;  ///< Largest amount requested from one source.

  struct Source {
    EntropySource *source;
    size_t threshold;
  };

  bool gather() {
    hash_.reset();
    hash_.update(pool_, sizeof(pool_));
    bool any = false;
    for (size_t i = 0; i < count_; i++) {
      uint8_t *buf = scratch_.data();
      size_t want = sources_[i].threshold ? sources_[i].threshold : 32;
      if (want > MaxBlock) want = MaxBlock;
      size_t olen = 0;
      if (sources_[i].source->poll(buf, want, &olen) && olen > 0) {
        if (olen > MaxBlock) olen = MaxBlock;
        hash_.update(buf, olen);
        any = true;
      }
      scratch_.clear();
    }
    if (!any) return false;
    hash_.finish(pool_);
    return true;
  }

  uint8_t pool_[32];
  uint64_t counter_;
  PlatformEntropySource platform_;
  Source sources_[MaxSources];
  size_t count_;
  HeapArray<uint8_t> scratch_;  ///< Gather buffer (heap, not stack).
  Sha256 hash_;                 ///< Reused hash state.
  uint8_t msg_[40];             ///< Counter block for getBytes().
  uint8_t block_[32];           ///< Output block for getBytes().
  uint8_t next_[64];            ///< Ratchet input for getBytes().
};

}  // namespace tinytls
