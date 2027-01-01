/*
 * TinyTLS example: HTTPS server (ESP32, ESP8266, Raspberry Pi Pico W).
 *
 * Before running:
 *   1. Set the Wi-Fi credentials.
 *   2. Create a private key and a self-signed certificate on your computer. The key
 *      must be P-256 (which browsers support) or Ed25519; RSA keys are not supported:
 *
 *      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
 *        -days 365 -subj "/CN=tinytls.local" -addext "subjectAltName=DNS:tinytls.local" \
 *        -keyout key.pem -out cert.pem
 *
 *   3. Replace kCertificate and kPrivateKey with the content of cert.pem and key.pem.
 *      With a certificate from a CA, add the intermediate certificates after your own.
 *
 * Test it with: curl -k https://<IP address of the board>/
 * A browser warns about the certificate, because no CA has signed it.
 *
 * Anybody who can read the sketch or the flash memory can read the private key. Do not
 * publish it, and do not use the same key for anything else.
 */
#if defined(ESP8266)
#include <ESP8266WiFi.h>
#else
#include <WiFi.h>
#endif
#include <TinyTLS.h>

const char *ssid = "your-ssid";
const char *password = "your-password";

// Certificate chain in PEM format. Replace this placeholder.
static const char kCertificate[] =
    "-----BEGIN CERTIFICATE-----\n"
    "REPLACE THIS PLACEHOLDER WITH THE CONTENT OF cert.pem\n"
    "-----END CERTIFICATE-----\n";

// Private key in PEM format. Replace this placeholder.
static const char kPrivateKey[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "REPLACE THIS PLACEHOLDER WITH THE CONTENT OF key.pem\n"
    "-----END PRIVATE KEY-----\n";

tinytls::ServerIdentity identity;
SecureServer<WiFiServer, WiFiClient> server(443);

/** Reads the request up to the empty line after the headers. Returns false on a timeout. */
bool readRequest(TinyTLSServer &client) {
  uint32_t start = millis();
  int newlines = 0;
  while (client.connected() && millis() - start < 5000) {
    int c = client.read();
    if (c < 0) {
      delay(1);
      continue;
    }
    Serial.write((char)c);
    if (c == '\n') {
      if (++newlines == 2) return true;
    } else if (c != '\r') {
      newlines = 0;
    }
  }
  return false;
}

void setup() {
  Serial.begin(115200);
  WiFi.begin(ssid, password);
  while (WiFi.status() != WL_CONNECTED) delay(200);

  tinytls::Error rc = identity.load(kCertificate, kPrivateKey);
  if (rc != tinytls::Error::Ok) {
    Serial.print("Certificate or key: ");
    Serial.println(tinytls::errorString(rc));
    while (true) delay(1000);
  }
  server.setIdentity(identity);
  server.client().setTimeout(5000);  // a client that does not answer blocks the others
  server.begin();
  Serial.print("Listening on https://");
  Serial.println(WiFi.localIP());
}

void loop() {
  TinyTLSServer &client = server.client();
  if (!server.accept()) {
    if (client.lastError() != tinytls::Error::Ok) {  // otherwise nobody is waiting
      Serial.print("Handshake failed: ");
      Serial.println(client.errorText());
    }
    delay(1);
    return;
  }

  if (readRequest(client)) {
    const char response[] =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/plain\r\n"
        "Connection: close\r\n"
        "\r\n"
        "Hello from TinyTLS\n";
    client.write((const uint8_t *)response, sizeof(response) - 1);
  }
  client.stop();
}
