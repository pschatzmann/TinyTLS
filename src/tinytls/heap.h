/**
 * @file heap.h
 * Heap arrays with a placement hint (internal RAM or PSRAM).
 *
 * Small, frequently used data should stay in internal RAM, which is fast.
 * Large buffers that are touched rarely (session record buffers, certificate
 * storage) can use PSRAM when the board has it. On ESP32 this uses
 * heap_caps_malloc(MALLOC_CAP_SPIRAM); if no PSRAM is available the allocation
 * falls back to RAM. Other platforms use malloc(). Override the PSRAM
 * allocator with TINYTLS_PSRAM_ALLOC(n) and TINYTLS_PSRAM_FREE(p), for example
 * for Raspberry Pi Pico boards with PSRAM.
 */
#pragma once

#include <new>
#include <stdlib.h>
#include <string.h>
#include "config.h"
#include "wipe.h"

#if TINYTLS_USE_PSRAM && !defined(TINYTLS_PSRAM_ALLOC)
#include <esp_heap_caps.h>
#define TINYTLS_PSRAM_ALLOC(n) heap_caps_malloc((n), MALLOC_CAP_SPIRAM)
#define TINYTLS_PSRAM_FREE(p) heap_caps_free(p)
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
#ifndef TINYTLS_PSRAM_FREE
#define TINYTLS_PSRAM_FREE(p) free(p)
#endif
/** @brief Memory from the PSRAM of the board. */
class BoardPsram {
 public:
  /** Returns n bytes, or nullptr if no PSRAM is present or it is full. */
  void *allocate(size_t n) const { return TINYTLS_PSRAM_ALLOC(n ? n : 1); }
  /** Frees memory from allocate(). */
  void release(void *p) const { TINYTLS_PSRAM_FREE(p); }
};
/** The PSRAM allocator of the current platform. */
typedef BoardPsram PsramMemory;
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

/**
 * @brief Zero-initialised array on the heap. Not copyable. The contents are wiped
 * when the array is destroyed, so secrets do not linger in freed memory.
 */
template <typename T>
class HeapArray {
 public:
  /** Allocates n value-initialised elements at the requested placement. */
  explicit HeapArray(size_t n, Placement where = Placement::Ram) : p_(nullptr), n_(n), psram_(false) {
    void *raw = nullptr;
    if (where == Placement::Psram) {
      raw = psram_memory_.allocate(n * sizeof(T));
      psram_ = raw != nullptr;
    }
    if (raw == nullptr) raw = ram_memory_.allocate(n * sizeof(T));
    if (raw == nullptr) abort();  // out of memory
    p_ = static_cast<T *>(raw);
    for (size_t i = 0; i < n_; i++) new (p_ + i) T();
  }

  /** Wipes, destroys and frees the elements. */
  ~HeapArray() {
    if (p_ == nullptr) return;
    clear();
    for (size_t i = n_; i-- > 0;) p_[i].~T();
    if (psram_) {
      psram_memory_.release(p_);
    } else {
      ram_memory_.release(p_);
    }
  }

  HeapArray(const HeapArray &) = delete;
  HeapArray &operator=(const HeapArray &) = delete;

  /** Element access. */
  T &operator[](size_t i) { return p_[i]; }
  /** Element access. */
  const T &operator[](size_t i) const { return p_[i]; }
  /** Pointer to the first element. */
  T *data() { return p_; }
  /** Pointer to the first element. */
  const T *data() const { return p_; }
  /** Number of elements. */
  size_t size() const { return n_; }
  /** True when the storage is in PSRAM. */
  bool inPsram() const { return psram_; }

  /** Overwrites all elements with zero bytes. Unlike std::vector::clear(), the size does not change. */
  void clear() { secureWipe((void *)p_, n_ * sizeof(T)); }

 private:
  RamMemory ram_memory_;
  PsramMemory psram_memory_;
  T *p_;
  size_t n_;
  bool psram_;
};

}  // namespace tinytls
