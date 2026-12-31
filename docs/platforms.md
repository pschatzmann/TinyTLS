# Platforms and memory

## Memory placement

Large, rarely accessed buffers go to PSRAM when the board has it. Small and
frequently used data stays in internal RAM:

| Data | Size | Placement |
|------|------|-----------|
| TLS record buffers (rx, tx, handshake) | about 49.7 KB per session | PSRAM |
| Server certificate chain (6 entries) | about 3 KB | PSRAM |
| Trust store (4 certificates) | about 14 KB | PSRAM |
| PEM decode buffer (only while loading) | 3 KB | PSRAM |
| `Session` object, `TinyTLS` object | about 2.9 KB and 0.6 KB | internal RAM |
| Big-integer limbs, ECDSA and RSA workspaces | 0.2 to 1 KB, many per handshake | internal RAM |
| Key-schedule, entropy and label scratch | 0.2 to 0.5 KB | internal RAM |

On ESP32, PSRAM is requested with `heap_caps_malloc(MALLOC_CAP_SPIRAM)`. If no
PSRAM is present, the allocation falls back to RAM. For other boards (for example
Raspberry Pi Pico with PSRAM), define `TINYTLS_PSRAM_ALLOC(n)` and
`TINYTLS_PSRAM_FREE(p)`, or set `TINYTLS_USE_PSRAM 0` to keep everything in RAM.
The PSRAM branch is compiled but has not been run on hardware. It only takes effect
when the board is configured with PSRAM enabled.

## Stack use

The largest call frame in the certificate code is about 512 bytes. This was measured
with `-Os -fstack-usage` on a 64-bit host; 32-bit targets use less.

`X25519` and `Ed25519` keep their workspace on the stack and do not allocate memory.
Including the functions they call, they need about 1 KB (X25519) and 2.2 KB
(Ed25519) on a Cortex-M0+ with `-Os`.

## Allocation failure

Allocation failure aborts, because the library uses plain `new` and `malloc`. This
does not concern `Sha256`, `Sha512`, `X25519`, `Ed25519`, `ChaCha20`, `Poly1305` and
`Drbg`, which never allocate. `Entropy` allocates once, in its constructor.

Make sure the heap has room for one session before connecting. Destroying the
`TinyTLS` object, or letting its `SecureClient` go out of scope, frees the memory.

## Entropy

The library uses the hardware random number generator of the board (one class per
platform, see `entropy_platform.h`):

| Platform | Generator |
|----------|-----------|
| ESP32, ESP8266 | hardware RNG |
| Raspberry Pi Pico (arduino-pico core) | ring oscillator, mixed with `pico_rand` |
| Raspberry Pi Pico 2 (arduino-pico core) | hardware TRNG |
| STM32 with an RNG peripheral | RNG peripheral |
| Mbed cores (Pico, Nano 33 BLE, Giga and others) | Mbed TRNG driver |
| Arduino UNO R4 | TRNG of the secure crypto engine |

**All other boards** (for example AVR, SAMD, Due, and STM32 parts without an RNG
such as the F103, F401 and F411) have no default source. `connect()` then fails with
`Error::EntropyFailed`, and so does `Drbg::seed()`. Earlier versions used `micros()`
and `analogRead()` there, which makes keys that can be guessed. Use
[timing jitter](#timing-jitter) after checking it on the board, or supply your own
source, for example a secure element:

```cpp
class MySource : public tinytls::EntropySource {
 public:
  bool poll(uint8_t *out, size_t len, size_t *olen) override {
    bool ok = readRandomFromChip(out, len);   // your code
    *olen = ok ? len : 0;
    return ok;
  }
};
MySource source;
client.addEntropySource(source);   // or entropy.addSource(&source)
```

### Timing jitter

`JitterEntropySource` is a generic source for boards without a generator. It measures
clock steps, removes bias with a Von Neumann extractor, and combines eight extracted
bits into each output bit. You must register it yourself:

```cpp
tinytls::JitterEntropySource jitter;
client.addEntropySource(jitter);   // or entropy.addSource(&jitter)
```

A Von Neumann extractor removes bias, but it does not create randomness. If the CPU and
the timer run from the same crystal, which is common on small boards, the samples can
be a fixed pattern that repeats after each reset. Health tests (repetition count and
adaptive proportion from NIST SP 800-90B, and a test for periods up to 16) make
`poll()` fail in the obvious cases, but they cannot recognise every pattern. Therefore:

1. Run the `JitterTest` example on each type of board. Reset it about 10 times, also with
   a power cycle, and compare the samples. If `poll()` fails, or if the samples of two
   runs are equal or nearly equal, do not use the source on that board. Different
   samples are necessary, but they do not prove that the source is good.
2. If possible, pass a clock from a second oscillator, such as a low-speed RC
   oscillator: `JitterEntropySource jitter(myClock);`
3. Prefer a hardware generator or a secure element for long-term keys. The jitter
   source can be registered in addition; it never weakens the pool.

Do not mix `millis()` or a similar counter into the samples. Its value after a reset is
easy to guess, and it would hide a fixed pattern from the health tests and from
`JitterTest`.

### Notes

- **ESP32:** the generator is truly random only while Wi-Fi or Bluetooth is running.
  `connect()` seeds at that point. Start the radio before you create long-term keys.
- **Pico (RP2040):** the ring oscillator is not a certified random source. Each
  seeding takes 1024 samples from it; add a second source if your requirements are
  strict.
- **STM32:** the RNG needs its clock (usually 48 MHz). If the board configuration
  does not supply it, seeding fails.

Linux, macOS and Windows use `std::random_device`, even if `ARDUINO` is defined
(e.g. by a build with the Arduino emulator).

## Speed

AES-GCM uses a bit-serial GHASH. It is compact, but slow on small MCUs.

The `CryptoBenchmark` example measures X25519 and Ed25519 on your board.

## Compiled targets

Compiled without warnings for:

| Core | Boards |
|------|--------|
| esp32:esp32 4.0.0 | ESP32-S3 |
| esp8266:esp8266 3.1.2 | generic ESP8266 |
| rp2040:rp2040 6.4.0 | Pico, Pico W, Pico 2 |
| arduino:mbed_rp2040 and mbed_nano 4.6.0 | Pico, Nano 33 BLE |
| STMicroelectronics:stm32 3.1.0 | Nucleo F429ZI, L476RG, G474RE, H743ZI, U575ZI-Q, F411RE (no RNG) |
| arduino:renesas_uno 1.6.0 | UNO R4 WiFi |
| arduino:sam 1.6.12 | Due (no default entropy source) |

The library has not been run on hardware, and neither have the entropy sources.
