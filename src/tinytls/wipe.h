/**
 * @file wipe.h
 * Memory wiping that the compiler cannot remove.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace tinytls {

#if defined(__GNUC__) || defined(__clang__)
/**
 * Sets len bytes to zero. Use it for keys and other secrets: a plain memset() on
 * an object that is about to be destroyed is a dead store, which the optimiser
 * may remove.
 */
inline void secureWipe(void *p, size_t len) {
  memset(p, 0, len);
  // The compiler must assume that this statement reads the memory behind p.
  __asm__ __volatile__("" : : "r"(p) : "memory");
}
#else
/** Sets len bytes to zero through a volatile pointer, for compilers without GNU assembly. */
inline void secureWipe(void *p, size_t len) {
  volatile uint8_t *v = static_cast<volatile uint8_t *>(p);
  while (len--) *v++ = 0;
}
#endif

}  // namespace tinytls
