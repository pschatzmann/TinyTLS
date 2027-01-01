/**
 * @file heap.h
 * Heap arrays with a placement hint (internal RAM or PSRAM).
 *
 * Small, frequently used data should stay in internal RAM, which is fast.
 * Large buffers that are touched rarely (session record buffers, certificate
 * storage) use PSRAM when the board has it. This works on ESP32 and on RP2350
 * boards with the arduino-pico core. If no PSRAM is available, the allocation
 * falls back to RAM. For other boards, define TINYTLS_PSRAM_ALLOC(n) and
 * TINYTLS_PSRAM_FREE(p).
 */
#pragma once

#include <new>
#include <stdlib.h>
#include <string.h>
#include "config.h"
#include "wipe.h"

#if defined(TINYTLS_PSRAM_ALLOC)
#ifndef TINYTLS_PSRAM_FREE
#define TINYTLS_PSRAM_FREE(p) free(p)
#endif
#elif TINYTLS_USE_PSRAM && (defined(ESP_PLATFORM) || defined(ESP32))
#include <esp_heap_caps.h>
#elif TINYTLS_USE_PSRAM && defined(ARDUINO_ARCH_RP2040) && !defined(ARDUINO_ARCH_MBED)
#include <Arduino.h>  // defines RP2350_PSRAM_CS for boards with PSRAM
#endif

namespace tinytls {

/** Where a HeapArray is allocated. */
enum class Placement {
  Ram,   ///< Internal RAM (fast; use for small or frequently used data).
  Psram  ///< PSRAM when available, otherwise RAM (use for large, rarely used buffers).
};

/** @brief Memory from the normal heap. */
class RamMemory {
 public:
  /** Returns n bytes, or nullptr if the heap is exhausted. */
  void *allocate(size_t n) const { return malloc(n ? n : 1); }
  /** Frees memory from allocate(). */
  void release(void *p) const { free(p); }
};

#if defined(TINYTLS_PSRAM_ALLOC)
/** @brief PSRAM through the macros TINYTLS_PSRAM_ALLOC and TINYTLS_PSRAM_FREE. */
class CustomPsram {
 public:
  /** Returns n bytes, or nullptr if no PSRAM is present or it is full. */
  void *allocate(size_t n) const { return TINYTLS_PSRAM_ALLOC(n ? n : 1); }
  /** Frees memory from allocate(). */
  void release(void *p) const { TINYTLS_PSRAM_FREE(p); }
};
/** The PSRAM allocator of the current platform. */
typedef CustomPsram PsramMemory;
#elif TINYTLS_USE_PSRAM && (defined(ESP_PLATFORM) || defined(ESP32))
/** @brief PSRAM of an ESP32. */
class Esp32Psram {
 public:
  /** Returns n bytes, or nullptr if no PSRAM is present or it is full. */
  void *allocate(size_t n) const { return heap_caps_malloc(n ? n : 1, MALLOC_CAP_SPIRAM); }
  /** Frees memory from allocate(). */
  void release(void *p) const { heap_caps_free(p); }
};
/** The PSRAM allocator of the current platform. */
typedef Esp32Psram PsramMemory;
#elif TINYTLS_USE_PSRAM && defined(RP2350_PSRAM_CS)
/** @brief PSRAM of an RP2350 board (arduino-pico core). */
class PicoPsram {
 public:
  /** Returns n bytes, or nullptr if no PSRAM is present or it is full. */
  void *allocate(size_t n) const { return pmalloc(n ? n : 1); }
  /** Frees memory from allocate(). */
  void release(void *p) const { free(p); }
};
/** The PSRAM allocator of the current platform. */
typedef PicoPsram PsramMemory;
#else
/** @brief Platforms without PSRAM: allocate() always fails, so the caller uses RAM. */
class NoPsram {
 public:
  /** Returns nullptr. */
  void *allocate(size_t) const { return nullptr; }
  /** Does nothing. */
  void release(void *) const {}
};
/** The PSRAM allocator of the current platform. */
typedef NoPsram PsramMemory;
#endif

/** When a HeapArray allocates its storage. */
enum class Allocation {
  Now,   ///< In the constructor.
  Later  ///< In allocate(), tryAllocate() or reserve(). Global objects need this to get PSRAM, which may not be ready in constructors.
};

/**
 * @brief Zero-initialised array on the heap. Not copyable. The contents are wiped
 * when the array is destroyed, so secrets do not linger in freed memory.
 */
template <typename T>
class HeapArray {
 public:
  /** Creates an array of n value-initialised elements at the requested placement. */
  explicit HeapArray(size_t n, Placement where = Placement::Ram, Allocation when = Allocation::Now)
      : p_(nullptr), n_(n), where_(where), psram_(false) {
    if (when == Allocation::Now) allocate();
  }

  /** Like tryAllocate(), but aborts if there is not enough memory. */
  void allocate() {
    if (!tryAllocate()) abort();
  }

  /**
   * Allocates the storage if that has not happened yet. Returns false if there is not enough
   * memory. Required before any access with Allocation::Later.
   */
  bool tryAllocate() {
    if (p_ != nullptr) return true;
    void *raw = nullptr;
    if (where_ == Placement::Psram) {
      raw = psram_memory_.allocate(n_ * sizeof(T));
      psram_ = raw != nullptr;
    }
    if (raw == nullptr) raw = ram_memory_.allocate(n_ * sizeof(T));
    if (raw == nullptr) return false;
    p_ = static_cast<T *>(raw);
    for (size_t i = 0; i < n_; i++) new (p_ + i) T();
    return true;
  }

  /**
   * Makes sure that there is room for n elements. If the array has to grow, the old contents are
   * lost, and the old storage is freed first. Returns false if there is not enough memory; the
   * array then has no storage.
   */
  bool reserve(size_t n) {
    if (p_ != nullptr && n <= n_) return true;
    release();
    n_ = (n + GrowthStep - 1) / GrowthStep * GrowthStep;
    return tryAllocate();
  }

  /** Wipes, destroys and frees the elements. */
  ~HeapArray() { release(); }

  /** Wipes, destroys and frees the elements. The array can be allocated again. */
  void release() {
    if (p_ == nullptr) return;
    clear();
    for (size_t i = n_; i-- > 0;) p_[i].~T();
    if (psram_) {
      psram_memory_.release(p_);
    } else {
      ram_memory_.release(p_);
    }
    p_ = nullptr;
    psram_ = false;
  }

  HeapArray(const HeapArray &) = delete;
  HeapArray &operator=(const HeapArray &) = delete;

  /** Element access. */
  T &operator[](size_t i) { return p_[i]; }
  /** Element access. */
  const T &operator[](size_t i) const { return p_[i]; }
  /** Pointer to the first element, or nullptr before allocate(). */
  T *data() { return p_; }
  /** Pointer to the first element. */
  const T *data() const { return p_; }
  /** Number of elements. */
  size_t size() const { return n_; }
  /** True when the storage is in PSRAM. */
  bool inPsram() const { return psram_; }

  /** Overwrites all elements with zero bytes. Unlike std::vector::clear(), the size does not change. */
  void clear() {
    if (p_ != nullptr) secureWipe((void *)p_, n_ * sizeof(T));
  }

 private:
  static constexpr size_t GrowthStep = 256;  ///< reserve() rounds up, so that it allocates less often.

  RamMemory ram_memory_;
  PsramMemory psram_memory_;
  T *p_;
  size_t n_;
  Placement where_;
  bool psram_;
};

}  // namespace tinytls
