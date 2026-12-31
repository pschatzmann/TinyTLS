/*
 * TinyTLS example: checks whether JitterEntropySource is usable on a board.
 *
 * 1. Run the sketch and copy the output.
 * 2. Reset the board and compare; repeat this about 10 times, also with a power cycle.
 *
 * Do not use the source if poll() fails, or if the samples of two runs are equal or
 * nearly equal: the timing is then a fixed pattern and keys could be guessed.
 * Different samples are necessary, but they do not prove that the source is good.
 */
#include <TinyTLS.h>

using namespace tinytls;

JitterEntropySource jitter;
uint8_t samples[256];

void setup() {
  // Sample before Serial is started: its interrupts would add variation that
  // the application may not have.
  bool running = true;
  for (size_t i = 0; i < sizeof(samples) && running; i++) running = jitter.sample(samples[i]);

  uint8_t out[32];
  size_t len = 0;
  uint32_t start = millis();
  bool ok = jitter.poll(out, sizeof(out), &len);
  uint32_t ms = millis() - start;

  Serial.begin(115200);
  delay(3000);
  Serial.println("Raw samples:");
  for (size_t i = 0; i < sizeof(samples); i++) {
    Serial.print(samples[i]);
    Serial.print(i % 32 == 31 ? '\n' : ' ');
  }
  Serial.print("poll(): ");
  Serial.print(ok ? "ok" : "FAILED - do not use this source");
  Serial.print(", ");
  Serial.print(ms);
  Serial.println(" ms for 32 bytes");
}

void loop() {}
