/**
 * @file entropy_platform.h
 * Entropy sources backed by the hardware random number generator of the board.
 *
 * There is one class per platform. The class for the current platform gets the
 * common name PlatformEntropySource, which the Entropy pool uses:
 *
 * | Platform                           | Class                  | Generator                     |
 * |------------------------------------|------------------------|-------------------------------|
 * | Desktop                            | StdEntropySource       | std::random_device            |
 * | ESP32                              | Esp32EntropySource     | hardware RNG                  |
 * | ESP8266                            | Esp8266EntropySource   | hardware RNG                  |
 * | Pico (RP2040), arduino-pico core   | Rp2040EntropySource    | ring oscillator and pico_rand |
 * | Pico 2 (RP2350), arduino-pico core | PicoRandEntropySource  | hardware TRNG via pico_rand   |
 * | Mbed cores with DEVICE_TRNG        | MbedEntropySource      | Mbed TRNG driver              |
 * | STM32 with an RNG peripheral       | Stm32EntropySource     | RNG peripheral                |
 * | UNO R4                             | UnoR4EntropySource     | TRNG of the crypto engine     |
 * | All others                         | NoEntropySource        | none: always fails            |
 *
 * To support another platform, add a block with a class and its typedef.
 */
#pragma once

#include <string.h>
#include "config.h"
#include "entropy_source.h"

// ---------------------------------------------------------------- Desktop
// Desktop builds with the Arduino emulator can define ARDUINO too.
#if !defined(ARDUINO) || defined(__linux__) || defined(__APPLE__) || defined(_WIN32)
#include <memory>
#include <random>

namespace tinytls {

/** @brief Desktop and tests: std::random_device. */
class StdEntropySource : public HardwareEntropySource {
 protected:
  bool fill(uint8_t *out, size_t len) override {
    for (size_t i = 0; i < len; i++) out[i] = (uint8_t)(*rd_)();
    return true;
  }

 private:
  std::unique_ptr<std::random_device> rd_{new std::random_device()};  ///< Heap-allocated.
};

/** The entropy source of the current platform. */
typedef StdEntropySource PlatformEntropySource;

}  // namespace tinytls

// ---------------------------------------------------------------- ESP32
#elif defined(ESP32)
#include <esp_random.h>

namespace tinytls {

/**
 * @brief ESP32: the hardware RNG.
 *
 * It is a true random source only while Wi-Fi or Bluetooth is running. Create
 * long-term keys after starting one of them.
 */
class Esp32EntropySource : public HardwareEntropySource {
 protected:
  bool fill(uint8_t *out, size_t len) override {
    esp_fill_random(out, len);
    return true;
  }
};

/** The entropy source of the current platform. */
typedef Esp32EntropySource PlatformEntropySource;

}  // namespace tinytls

// ---------------------------------------------------------------- ESP8266
#elif defined(ESP8266)
#include <Arduino.h>

namespace tinytls {

/** @brief ESP8266: the hardware RNG. */
class Esp8266EntropySource : public HardwareEntropySource {
 protected:
  bool fill(uint8_t *out, size_t len) override { return ESP.random(out, len) != nullptr; }
};

/** The entropy source of the current platform. */
typedef Esp8266EntropySource PlatformEntropySource;

}  // namespace tinytls

// ---------------------------------------------------------------- Mbed cores
// Before the Pico block: the Mbed core for the Pico defines ARDUINO_ARCH_RP2040 too.
#elif defined(ARDUINO_ARCH_MBED) && defined(DEVICE_TRNG)
#include <hal/trng_api.h>

namespace tinytls {

/** @brief Mbed cores (Pico, Nano 33 BLE, Giga and others): the Mbed TRNG driver. */
class MbedEntropySource : public HardwareEntropySource {
 protected:
  bool fill(uint8_t *out, size_t len) override {
    trng_t trng;
    memset(&trng, 0, sizeof(trng));
    trng_init(&trng);
    size_t done = 0;
    bool ok = true;
    while (ok && done < len) {
      size_t n = 0;
      ok = trng_get_bytes(&trng, out + done, len - done, &n) == 0 && n > 0;
      done += n;
    }
    trng_free(&trng);
    return ok;
  }
};

/** The entropy source of the current platform. */
typedef MbedEntropySource PlatformEntropySource;

}  // namespace tinytls

// ---------------------------------------------------------------- Raspberry Pi Pico, Pico 2
#elif defined(ARDUINO_ARCH_RP2040) && !defined(ARDUINO_ARCH_MBED)
#include <Arduino.h>
#include <pico/rand.h>

namespace tinytls {

/** @brief RP2350: pico_rand, which reads the hardware TRNG. */
class PicoRandEntropySource : public HardwareEntropySource {
 protected:
  bool fill(uint8_t *out, size_t len) override {
    for (size_t i = 0; i < len; i += 4) {
      uint32_t r = get_rand_32();
      memcpy(out + i, &r, len - i < 4 ? len - i : 4);
    }
    return true;
  }
};

}  // namespace tinytls

#if defined(PICO_RP2040) && PICO_RP2040
#include <hardware/structs/rosc.h>

namespace tinytls {

/**
 * @brief RP2040: samples of the ring oscillator, mixed with pico_rand.
 *
 * The chip has no TRNG, and pico_rand alone is a generator with a 128-bit state that
 * takes few oscillator bits. Single samples are biased and correlated, so 32 of
 * them, 10 us apart, are folded into each byte: about 10 ms for 32 bytes.
 */
class Rp2040EntropySource : public PicoRandEntropySource {
 protected:
  bool fill(uint8_t *out, size_t len) override {
    if (!PicoRandEntropySource::fill(out, len)) return false;
    for (size_t i = 0; i < len; i++) out[i] ^= sampleByte();
    return true;
  }

 private:
  uint8_t sampleByte() const {
    uint8_t acc = 0;
    for (int n = 0; n < 32; n++) {
      acc = (uint8_t)((acc << 1) | (acc >> 7));
      acc ^= (uint8_t)(rosc_hw->randombit & 1);
      delayMicroseconds(10);
    }
    return acc;
  }
};

/** The entropy source of the current platform. */
typedef Rp2040EntropySource PlatformEntropySource;

}  // namespace tinytls
#else
namespace tinytls {
/** The entropy source of the current platform. */
typedef PicoRandEntropySource PlatformEntropySource;
}  // namespace tinytls
#endif

// ---------------------------------------------------------------- UNO R4
#elif defined(ARDUINO_UNOR4_WIFI) || defined(ARDUINO_UNOR4_MINIMA)
#include <Arduino.h>

// The core has no public header for these two functions of the Renesas driver.
extern "C" fsp_err_t HW_SCE_McuSpecificInit(void);
extern "C" fsp_err_t HW_SCE_RNG_Read(uint32_t *out);

namespace tinytls {

/** @brief Arduino UNO R4: the TRNG of the secure crypto engine. */
class UnoR4EntropySource : public HardwareEntropySource {
 protected:
  bool fill(uint8_t *out, size_t len) override {
    if (!ready_) ready_ = HW_SCE_McuSpecificInit() == FSP_SUCCESS;
    bool ok = ready_;
    for (size_t i = 0; ok && i < len; i += 16) {
      uint32_t r[4];
      ok = HW_SCE_RNG_Read(r) == FSP_SUCCESS;
      if (ok) memcpy(out + i, r, len - i < 16 ? len - i : 16);
    }
    return ok;
  }

 private:
  bool ready_ = false;
};

/** The entropy source of the current platform. */
typedef UnoR4EntropySource PlatformEntropySource;

}  // namespace tinytls

// ---------------------------------------------------------------- STM32 and boards without a generator
#else
#include <Arduino.h>  // defines the peripherals of the STM32 core

#if defined(ARDUINO_ARCH_STM32) && defined(RNG) && defined(RNG_CR_RNGEN) && defined(RNG_SR_DRDY)
namespace tinytls {

/**
 * @brief STM32 with an RNG peripheral.
 *
 * Uses the registers, because the STM32 core disables the HAL driver by default.
 * Fails if the peripheral reports an error, or if the clock configuration of the
 * board does not supply it.
 */
class Stm32EntropySource : public HardwareEntropySource {
 protected:
  bool fill(uint8_t *out, size_t len) override {
    __HAL_RCC_RNG_CLK_ENABLE();
    // Restarting the generator also recovers from an earlier seed error.
    RNG->CR &= ~RNG_CR_RNGEN;
    RNG->SR = 0;
    RNG->CR |= RNG_CR_RNGEN;
    uint32_t previous = 0, r = 0;
    bool ok = readWord(previous);  // the first word only serves the comparison below
    for (size_t i = 0; ok && i < len; i += 4) {
      ok = readWord(r) && r != previous;  // a repeated word indicates a defect
      if (ok) memcpy(out + i, &r, len - i < 4 ? len - i : 4);
      previous = r;
    }
    RNG->CR &= ~RNG_CR_RNGEN;
    return ok;
  }

 private:
  static constexpr uint32_t TimeoutMs = 100;

  /** Waits for the next word. The register reads as zero after a seed error. */
  bool readWord(uint32_t &r) const {
    uint32_t start = millis();
    while ((RNG->SR & RNG_SR_DRDY) == 0) {
      if ((RNG->SR & (RNG_SR_SECS | RNG_SR_CECS)) != 0 || millis() - start > TimeoutMs) return false;
    }
    r = RNG->DR;
    return r != 0;
  }
};

/** The entropy source of the current platform. */
typedef Stm32EntropySource PlatformEntropySource;

}  // namespace tinytls
#else
namespace tinytls {

/**
 * @brief Boards without a supported generator: always fails.
 *
 * Timing noise is not used automatically, because on some boards it is a fixed pattern
 * and keys made from it can be guessed. Register a source with Entropy::addSource(),
 * for example JitterEntropySource after checking it on the board.
 */
class NoEntropySource : public HardwareEntropySource {
 protected:
  bool fill(uint8_t *, size_t) override { return false; }
};

/** The entropy source of the current platform. */
typedef NoEntropySource PlatformEntropySource;

}  // namespace tinytls
#endif
#endif
