/*
 * HomeAutomation - ESP32 relay controller
 * ---------------------------------------
 * Controls 4 relay channels from the HomeAutomation web app over your LAN.
 *
 * Channel map (ESP32 GPIO):
 *   Channel 1 -> D23 (GPIO23)
 *   Channel 2 -> D22 (GPIO22)
 *   Channel 3 -> D21 (GPIO21)
 *   Channel 4 -> D19 (GPIO19)
 *
 * Arduino IDE setup:
 *   Boards Manager: install "esp32" (Espressif).
 *   Board: "ESP32 Dev Module" (or your board).
 *   Library Manager: install "ArduinoJson" (by Benoit Blanchon).
 *   The built-in WiFi, HTTPClient, Preferences, WebServer and DNSServer
 *   libraries ship with the ESP32 core.
 *
 * IMPORTANT: ESP32 only joins 2.4 GHz WiFi.
 * Runs against the hosted site over HTTPS, so the board works on any WiFi and
 * the phone can control it from a different network or mobile data.
 * Set SERVER_HOST below to your deployed URL before flashing.
 *
 * Setup AP ("HomeAutomation-A001", password "homeautomation") only appears on a
 * board that was never configured, or when you ask for it (serial "setup" or
 * "resetwifi", or the dashboard's Start setup mode / Turn WiFi off). Once a
 * network is saved the board never reopens the AP on its own: if WiFi drops it
 * keeps retrying the saved network until the router is back, and it accepts a
 * new network from the dashboard when it is online.
 */

#include <WiFi.h>
#include <HTTPClient.h>
#include <WiFiClient.h>
#include <WiFiClientSecure.h>
#include <ArduinoJson.h>
#include <Preferences.h>
#include <WebServer.h>
#include <DNSServer.h>

// ----- Edit these if needed -----
const char* DEVICE_CODE   = "A001";
const char* DEVICE_KEY    = "A001SECRET123";   // must match the key shown on the dashboard for A001

/*
 * Where the HomeAutomation app lives.
 *
 *   0 = the PC running XAMPP on your LAN (plain HTTP, only works at home)
 *   1 = the hosted site (HTTPS, works from any WiFi / mobile data)
 *
 * For a hosted site, set SERVER_HOST to your public domain and leave the
 * setCACert() call below in place: the API key travels on every request, so
 * the TLS certificate must be verified. Most free/shared hosts use a
 * Let's Encrypt certificate, which chains to the ISRG Root X1 bundled below.
 */
#define USE_REMOTE_SERVER 1

#if USE_REMOTE_SERVER
// Your deployed address ONLY, e.g. "homeautomation.onrender.com"
// (no https://, no trailing slash). If it is empty the board still joins WiFi,
// but it reports on serial that it needs a server and will not poll.
const char* SERVER_HOST   = "homeautomation-fnt4.onrender.com";
const uint16_t SERVER_PORT = 443;
const char* SERVER_PATH   = "/api/device.php";             // app deployed at the domain root
#define SERVER_TLS 1
#else
const char* SERVER_HOST   = "192.168.1.3";
const uint16_t SERVER_PORT = 80;
const char* SERVER_PATH   = "/HomeAutomation/api/device.php";
#define SERVER_TLS 0
#endif

// Roots for the hosted site: ISRG Root X1 (Let's Encrypt) and GTS Root R4
// (Google Trust Services). Render has served certificates from both, so trust
// both and the board keeps working whichever one it gets.
static const char ROOT_CA[] = R"EOF(
-----BEGIN CERTIFICATE-----
MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4
WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu
ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY
MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc
h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+
0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U
A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW
T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH
B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC
B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv
KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn
OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn
jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw
qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI
rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV
HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq
hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL
ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ
3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK
NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5
ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur
TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC
jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc
oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq
4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA
mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d
emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIICCTCCAY6gAwIBAgINAgPlwGjvYxqccpBQUjAKBggqhkjOPQQDAzBHMQswCQYD
VQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2VzIExMQzEUMBIG
A1UEAxMLR1RTIFJvb3QgUjQwHhcNMTYwNjIyMDAwMDAwWhcNMzYwNjIyMDAwMDAw
WjBHMQswCQYDVQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2Vz
IExMQzEUMBIGA1UEAxMLR1RTIFJvb3QgUjQwdjAQBgcqhkjOPQIBBgUrgQQAIgNi
AATzdHOnaItgrkO4NcWBMHtLSZ37wWHO5t5GvWvVYRg1rkDdc/eJkTBa6zzuhXyi
QHY7qca4R9gq55KRanPpsXI5nymfopjTX15YhmUPoYRlBtHci8nHc8iMai/lxKvR
HYqjQjBAMA4GA1UdDwEB/wQEAwIBhjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQW
BBSATNbrdP9JNqPV2Py1PsVq8JQdjDAKBggqhkjOPQQDAwNpADBmAjEA6ED/g94D
9J+uHXqnLrmvT/aDHQ4thQEd0dlq7A/Cr8deVl5c1RxYIigL9zC2L7F8AjEA8GE8
p/SgguMh1YQdc4acLa/KNJvxn7kjNuK8YAOdgLOaVsjh4rsUecrNIdSUtUlD
-----END CERTIFICATE-----
)EOF";

const char* SETUP_AP_PASSWORD = "homeautomation";
const char* WIFI_NAMESPACE    = "ha-wifi";

const int   RELAY_PINS[4]     = {23, 22, 21, 19};  // ch1..ch4
const bool  RELAY_ACTIVE_LOW  = true;              // set false for active-HIGH relay modules

// Open the setup AP straight away when the saved network is not visible on
// 2.4 GHz (typical for a 5 GHz-only SSID or a renamed router). Set to false to
// only retry instead. The AP closes itself once any network is joined.
const bool  RESCUE_AP_WHEN_SSID_MISSING = true;

const int   SWITCH_PIN        = 32;
const int   SWITCH_RELAY_INDEX = 0;               // physical switch controls channel 1
const int   SWITCH_ON_LEVEL   = LOW;               // switch L-L1 closed = ON (internal pull-up)
const unsigned long SWITCH_DEBOUNCE_MS      = 40;
const unsigned long PHYSICAL_REPORT_RETRY_MS = 2000;

// Every poll to a hosted site pays for a fresh TLS handshake (~5 KB each way),
// so poll less often there to stay inside a free hosting plan's bandwidth.
const unsigned long POLL_INTERVAL_MS = SERVER_TLS ? 5000 : 2000;  // how often to sync with the app
const unsigned long WIFI_RETRY_MS    = 5000;  // how often to retry WiFi
const unsigned long WIFI_CONNECT_TIMEOUT_MS = 15000;
const unsigned long WIFI_OFFLINE_LOG_MS     = 60000;  // how often to report a board that is still offline
const unsigned long WIFI_RESCUE_AFTER_MS    = 600000; // offline this long (network visible) -> rescue setup AP
const unsigned long WIFI_SCAN_CACHE_MS      = 60000;  // how long a scan result is reused
const unsigned long STATUS_REPORT_MS        = 30000;
const unsigned long HTTP_TIMEOUT_MS         = 10000;
// --------------------------------

const int RELAY_COUNT = 4;
bool relayState[RELAY_COUNT] = {false, false, false, false};
unsigned long lastPollMs = 0;
unsigned long lastWifiMs = 0;
unsigned long lastWifiOfflineLogMs = 0;
unsigned long lastStatusReportMs = 0;
unsigned long wifiDisconnectedSince = 0;
bool haveFirstSync = false;
bool wifiReported = false;
bool diagReported = false;
bool initialStatePrinted = false;
bool wifiStatusDirty = true;
bool setupMode = false;
bool setupModeRescue = false;          // true when the AP is only a temporary rescue window
bool setupHandlersReady = false;
unsigned long setupModeStartedMs = 0;
unsigned long lastSetupRequestMs = 0;

String wifiSsid;
String wifiPassword;
bool wifiEnabled = true;
String setupApSsid;

Preferences prefs;
WebServer setupServer(80);
DNSServer dnsServer;

int lastScanCount = -1;
unsigned long lastScanMs = 0;
bool lastScanFoundSaved = false;
unsigned long lastCommandId = 0;

// Forward declarations (the sketch is compiled in one file).
bool savedNetworkVisible(bool forceScan = false);
void retrySavedWiFi(unsigned long now, bool allowDisconnect = true);
void startSetupAP(bool rescue = false);
void stopSetupAP();

int switchRawLevel = HIGH;
int switchStableLevel = HIGH;
unsigned long switchLastChangeMs = 0;
unsigned long lastPhysicalReportAttemptMs = 0;
bool physicalReportPending = false;
bool physicalReportedState = false;

String htmlEscape(const String& value) {
  String out;
  out.reserve(value.length());
  for (size_t i = 0; i < value.length(); i++) {
    char c = value[i];
    if (c == '&') out += F("&amp;");
    else if (c == '<') out += F("&lt;");
    else if (c == '>') out += F("&gt;");
    else if (c == '"') out += F("&quot;");
    else if (c == '\'') out += F("&#39;");
    else out += c;
  }
  return out;
}

void saveWifiSettings(const String& ssid, const String& password, bool enabled) {
  prefs.begin(WIFI_NAMESPACE, false);
  prefs.putString("ssid", ssid);
  prefs.putString("password", password);
  prefs.putBool("enabled", enabled);
  prefs.end();

  wifiSsid = ssid;
  wifiPassword = password;
  wifiEnabled = enabled;
}

void loadWifiSettings() {
  prefs.begin(WIFI_NAMESPACE, true);
  wifiSsid = prefs.getString("ssid", "");
  wifiPassword = prefs.getString("password", "");
  wifiEnabled = prefs.getBool("enabled", true);
  prefs.end();
}

void writeRelay(int index, bool on) {
  bool level = on;
  if (RELAY_ACTIVE_LOW) level = !on;
  digitalWrite(RELAY_PINS[index], level ? HIGH : LOW);
}

void allRelaysOff() {
  for (int i = 0; i < RELAY_COUNT; i++) {
    relayState[i] = false;
    writeRelay(i, false);
  }
}

void printRelayState(const char* prefix) {
  Serial.print(prefix);
  for (int i = 0; i < RELAY_COUNT; i++) {
    Serial.print(" CH");
    Serial.print(i + 1);
    Serial.print('=');
    Serial.print(relayState[i] ? "ON" : "OFF");
  }
  Serial.println();
}

void relayPinTest() {
  Serial.println("Relay pin test: pulsing each channel. Watch/listen for clicks.");
  for (int i = 0; i < RELAY_COUNT; i++) {
    Serial.print("Test CH");
    Serial.print(i + 1);
    Serial.print(" on GPIO");
    Serial.print(RELAY_PINS[i]);
    Serial.print(RELAY_ACTIVE_LOW ? " -> LOW (ON)" : " -> HIGH (ON)");
    Serial.println();
    writeRelay(i, true);
    delay(700);
    writeRelay(i, false);
    Serial.print("Test CH");
    Serial.print(i + 1);
    Serial.println(" -> OFF");
    delay(300);
  }
  const int oldChannel2Pin = 20;
  Serial.print("Test old CH2 pin GPIO");
  Serial.print(oldChannel2Pin);
  Serial.print(RELAY_ACTIVE_LOW ? " -> LOW (ON)" : " -> HIGH (ON)");
  Serial.println();
  pinMode(oldChannel2Pin, OUTPUT);
  digitalWrite(oldChannel2Pin, RELAY_ACTIVE_LOW ? LOW : HIGH);
  delay(700);
  digitalWrite(oldChannel2Pin, RELAY_ACTIVE_LOW ? HIGH : LOW);
  Serial.print("Test old CH2 pin GPIO");
  Serial.print(oldChannel2Pin);
  Serial.println(" -> OFF");
  delay(300);

  for (int i = 0; i < RELAY_COUNT; i++) {
    relayState[i] = false;
  }
  Serial.println("Relay pin test done. App sync will restore states.");
}

void printWifiInfo() {
  Serial.print("WiFi enabled: ");
  Serial.println(wifiEnabled ? "yes" : "no");
  Serial.print("Saved SSID: ");
  Serial.println(wifiSsid.length() ? wifiSsid : "(none)");
  Serial.print("Mode: ");
  if (setupMode) {
    Serial.println("setup AP");
    Serial.print("Setup AP: ");
    Serial.println(setupApSsid);
    Serial.print("Setup URL: http://");
    Serial.println(WiFi.softAPIP());
  } else if (WiFi.status() == WL_CONNECTED) {
    Serial.println("station");
    Serial.print("Connected SSID: ");
    Serial.println(WiFi.SSID());
    Serial.print("IP: ");
    Serial.println(WiFi.localIP());
    Serial.print("RSSI: ");
    Serial.print(WiFi.RSSI());
    Serial.println(" dBm");
  } else {
    Serial.println("disconnected");
  }
}

void handleSerialCommand() {
  if (!Serial.available()) return;
  String command = Serial.readStringUntil('\n');
  command.trim();
  command.toLowerCase();
  if (command == "test") {
    relayPinTest();
  } else if (command == "wifi") {
    printWifiInfo();
  } else if (command == "resetwifi") {
    saveWifiSettings("", "", true);
    Serial.println("WiFi settings cleared. Rebooting into setup AP...");
    delay(500);
    ESP.restart();
  } else if (command == "setup") {
    saveWifiSettings(wifiSsid, wifiPassword, false);
    Serial.println("Rebooting into setup AP...");
    delay(500);
    ESP.restart();
  }
}

void handlePhysicalSwitch() {
  int raw = digitalRead(SWITCH_PIN);
  unsigned long now = millis();

  if (raw != switchRawLevel) {
    switchRawLevel = raw;
    switchLastChangeMs = now;
    return;
  }

  if (now - switchLastChangeMs < SWITCH_DEBOUNCE_MS) return;
  if (raw == switchStableLevel) return;

  switchStableLevel = raw;
  bool physicalOn = (switchStableLevel == SWITCH_ON_LEVEL);
  relayState[SWITCH_RELAY_INDEX] = physicalOn;
  writeRelay(SWITCH_RELAY_INDEX, physicalOn);
  physicalReportPending = true;
  physicalReportedState = physicalOn;
  lastPhysicalReportAttemptMs = 0;

  Serial.print("Physical switch: ");
  Serial.print(physicalOn ? "ON" : "OFF");
  Serial.print(" (GPIO");
  Serial.print(SWITCH_PIN);
  Serial.println(")");
}

WiFiClient plainClient;
WiFiClientSecure secureClient;

// Without a server address there is nothing to poll, so say so once instead of
// hammering DNS with an empty hostname.
bool serverConfigured() {
  if (strlen(SERVER_HOST) > 0) return true;

  static bool warned = false;
  if (!warned) {
    warned = true;
    Serial.println("SERVER_HOST is empty. Set it to your hosted URL in esp32code.ino (for example \"homeautomation.onrender.com\") and re-flash.");
  }
  return false;
}

// Opens the connection to the app and returns the client to use (null on failure).
Client* openServerConnection() {
  if (SERVER_TLS) {
    secureClient.stop();
    secureClient.setCACert(ROOT_CA);
    secureClient.setTimeout(HTTP_TIMEOUT_MS);
    secureClient.setHandshakeTimeout(10);  // seconds
    if (!secureClient.connect(SERVER_HOST, SERVER_PORT, HTTP_TIMEOUT_MS)) {
      return nullptr;
    }
    return &secureClient;
  }

  plainClient.stop();
  if (!plainClient.connect(SERVER_HOST, SERVER_PORT, HTTP_TIMEOUT_MS)) {
    return nullptr;
  }
  return &plainClient;
}

void closeServerConnection() {
  plainClient.stop();
  secureClient.stop();
}

bool beginServerRequest(HTTPClient& http, Client* client, const String& path) {
  if (client == nullptr) return false;

  http.setTimeout(HTTP_TIMEOUT_MS);

  // ESP32 core 3.x changed HTTPClient::begin() to take a NetworkClient&, while
  // core 2.x still takes a Client&. NetworkClient derives from Client, so the
  // pointer type stays the same and only this call has to differ.
  bool started;
#if defined(ESP_ARDUINO_VERSION_MAJOR) && ESP_ARDUINO_VERSION_MAJOR >= 3
  started = http.begin(static_cast<NetworkClient&>(*client), SERVER_HOST, SERVER_PORT, path, SERVER_TLS);
#else
  started = http.begin(*client, SERVER_HOST, SERVER_PORT, path, SERVER_TLS);
#endif

  if (!started) {
    closeServerConnection();
    return false;
  }
  return true;
}

int postDevicePayload(const String& payload) {
  if (!serverConfigured()) return -3;

  Client* client = openServerConnection();
  if (client == nullptr) {
    return -1;
  }

  HTTPClient http;
  if (!beginServerRequest(http, client, SERVER_PATH)) {
    return -2;
  }

  http.addHeader("Content-Type", "application/json");
  int statusCode = http.POST(payload);
  http.end();
  closeServerConnection();
  return statusCode;
}

bool reportPhysicalState() {
  if (!physicalReportPending) return true;
  if (WiFi.status() != WL_CONNECTED || setupMode) return false;

  unsigned long now = millis();
  if (lastPhysicalReportAttemptMs != 0 && now - lastPhysicalReportAttemptMs < PHYSICAL_REPORT_RETRY_MS) {
    return false;
  }
  lastPhysicalReportAttemptMs = now;

  StaticJsonDocument<256> doc;
  doc["code"] = DEVICE_CODE;
  doc["key"] = DEVICE_KEY;
  doc["channel"] = SWITCH_RELAY_INDEX + 1;
  doc["is_on"] = physicalReportedState ? 1 : 0;
  doc["source"] = "physical";

  String payload;
  serializeJson(doc, payload);

  int statusCode = postDevicePayload(payload);
  if (statusCode == 200) {
    physicalReportPending = false;
    Serial.print("Physical report: OK (CH");
    Serial.print(SWITCH_RELAY_INDEX + 1);
    Serial.print("=");
    Serial.print(physicalReportedState ? "ON" : "OFF");
    Serial.println(")");
  } else {
    Serial.print("Physical report failed: ");
    Serial.print(statusCode);
    Serial.println();
  }
  return statusCode == 200;
}

bool sendCommandAck(int commandId, bool ok, const char* result) {
  StaticJsonDocument<256> doc;
  doc["code"] = DEVICE_CODE;
  doc["key"] = DEVICE_KEY;
  doc["action"] = "ack";
  doc["command_id"] = commandId;
  doc["ok"] = ok ? 1 : 0;
  doc["result"] = result;

  String payload;
  serializeJson(doc, payload);

  int statusCode = postDevicePayload(payload);
  Serial.print("Command ");
  Serial.print(commandId);
  Serial.print(" ack: ");
  Serial.print(statusCode);
  Serial.print(" (");
  Serial.print(result);
  Serial.println(")");
  return statusCode == 200;
}

bool reportWifiStatus(bool force) {
  if (setupMode || WiFi.status() != WL_CONNECTED) return false;

  unsigned long now = millis();
  if (!force && lastStatusReportMs != 0 && now - lastStatusReportMs < STATUS_REPORT_MS) return false;
  lastStatusReportMs = now;

  StaticJsonDocument<384> doc;
  doc["code"] = DEVICE_CODE;
  doc["key"] = DEVICE_KEY;
  doc["action"] = "status";
  doc["wifi_enabled"] = wifiEnabled ? 1 : 0;
  doc["wifi_mode"] = "sta";
  doc["wifi_ssid"] = WiFi.SSID();
  doc["ip_address"] = WiFi.localIP().toString();
  doc["wifi_rssi"] = WiFi.RSSI();

  String payload;
  serializeJson(doc, payload);

  int statusCode = postDevicePayload(payload);
  if (statusCode == 200) {
    wifiStatusDirty = false;
    return true;
  }
  Serial.print("Status report failed: ");
  Serial.println(statusCode);
  return false;
}

void sendSetupMessage(const String& title, const String& message) {
  String page = F("<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>");
  page += htmlEscape(title);
  page += F("</title><style>body{font-family:system-ui,sans-serif;background:#071120;color:#e5edf8;margin:0;padding:28px}main{max-width:460px;margin:0 auto;background:#0f1d33;border:1px solid #243b5a;border-radius:16px;padding:24px}h1{font-size:1.35rem;margin:0 0 12px}p{line-height:1.55;color:#b8c7dc}a{color:#93c5fd}</style></head><body><main><h1>");
  page += htmlEscape(title);
  page += F("</h1><p>");
  page += htmlEscape(message);
  page += F("</p><p><a href='/'>Back to setup</a></p></main></body></html>");
  setupServer.send(200, "text/html; charset=utf-8", page);
}

void handleSetupRoot() {
  lastSetupRequestMs = millis();
  String page = F("<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>HomeAutomation WiFi setup</title><style>*{box-sizing:border-box}body{font-family:system-ui,sans-serif;background:#071120;color:#e5edf8;margin:0;padding:24px}main{max-width:480px;margin:0 auto;background:#0f1d33;border:1px solid #243b5a;border-radius:16px;padding:24px}h1{font-size:1.5rem;margin:0 0 6px}p{line-height:1.55;color:#b8c7dc}label{display:block;font-size:.8rem;text-transform:uppercase;letter-spacing:.08em;color:#93a8c4;margin:18px 0 6px}input{width:100%;padding:13px 14px;border-radius:10px;border:1px solid #2c4669;background:#081528;color:#f8fafc;font-size:1rem}button{width:100%;margin-top:20px;padding:14px;border:0;border-radius:10px;background:#2563eb;color:white;font-size:1rem;font-weight:700}code{color:#93c5fd}</style></head><body><main><h1>WiFi setup</h1><p>Board <code>");
  page += htmlEscape(String(DEVICE_CODE));
  page += F("</code> is in setup mode. Join <code>");
  page += htmlEscape(setupApSsid);
  page += F("</code> and enter your 2.4 GHz WiFi details.</p><form method='post' action='/save'><label for='ssid'>WiFi network name</label><input id='ssid' name='ssid' type='text' maxlength='32' required value='");
  page += htmlEscape(wifiSsid);
  page += F("'><label for='password'>WiFi password</label><input id='password' name='password' type='password' maxlength='63' autocomplete='new-password'><button type='submit'>Save and connect</button></form><p>Use a <strong>2.4 GHz</strong> network - the ESP32 cannot see 5 GHz WiFi. Leave the password blank only for an open network. The board will reboot and join the new network. If this AP opened by itself because the saved network was unreachable, it stays open until a network is joined, then closes automatically.</p></main></body></html>");
  setupServer.send(200, "text/html; charset=utf-8", page);
}

void handleSetupSave() {
  lastSetupRequestMs = millis();
  if (!setupServer.hasArg("ssid")) {
    sendSetupMessage("Missing network", "Enter a WiFi network name.");
    return;
  }

  String ssid = setupServer.arg("ssid");
  ssid.trim();
  String password = setupServer.arg("password");

  if (ssid.length() == 0 || ssid.length() > 32) {
    sendSetupMessage("Invalid network", "Enter a WiFi network name between 1 and 32 characters.");
    return;
  }
  if (password.length() > 0 && password.length() < 8) {
    sendSetupMessage("Invalid password", "WiFi password must be at least 8 characters, or blank for an open network.");
    return;
  }
  if (password.length() > 63) {
    sendSetupMessage("Invalid password", "WiFi password is too long.");
    return;
  }

  saveWifiSettings(ssid, password, true);
  sendSetupMessage("Saved", "Connecting to the new WiFi network. Rebooting now...");
  delay(1200);
  ESP.restart();
}

void handleSetupNotFound() {
  lastSetupRequestMs = millis();
  String location = String("http://") + WiFi.softAPIP().toString() + "/";
  setupServer.sendHeader("Location", location, true);
  setupServer.send(302, "text/plain", "");
}

void startSetupAP(bool rescue) {
  if (setupMode) return;

  if (rescue) {
    // Keep the station side alive so the board still reconnects on its own while
    // the rescue AP is open, and close the AP if the saved network comes back.
    WiFi.mode(WIFI_AP_STA);
  } else {
    WiFi.disconnect(true);
    delay(100);
    WiFi.mode(WIFI_AP);
  }
  setupApSsid = String("HomeAutomation-") + DEVICE_CODE;
  bool apStarted = WiFi.softAP(setupApSsid.c_str(), SETUP_AP_PASSWORD);
  if (!apStarted) {
    Serial.println("Setup AP failed to start. Will try again later.");
    if (rescue) {
      WiFi.mode(WIFI_STA);
      wifiDisconnectedSince = millis();   // wait another rescue interval before retrying
    }
    return;
  }

  delay(200);
  dnsServer.start(53, "*", WiFi.softAPIP());
  if (!setupHandlersReady) {          // register once: the AP can open again later
    setupServer.on("/", HTTP_GET, handleSetupRoot);
    setupServer.on("/save", HTTP_POST, handleSetupSave);
    setupServer.onNotFound(handleSetupNotFound);
    setupHandlersReady = true;
  }
  setupServer.begin();

  setupMode = true;
  setupModeRescue = rescue;
  setupModeStartedMs = millis();
  lastSetupRequestMs = setupModeStartedMs;
  wifiStatusDirty = true;

  if (rescue) {
    // The saved network is unusable (wrong network, wrong password, 5 GHz only...).
    // The AP stays open until the board joins a network (the saved one coming
    // back, or one you enter here), so there is never a timed-out wait.
    Serial.println("Rescue setup AP open. Enter a 2.4 GHz network; saved network kept until then.");
  }
  Serial.print("Setup AP started: ");
  Serial.println(setupApSsid);
  Serial.print("Setup password: ");
  Serial.println(SETUP_AP_PASSWORD);
  Serial.print("Setup URL: http://");
  Serial.println(WiFi.softAPIP());
}

void stopSetupAP() {
  if (!setupMode) return;

  setupServer.stop();
  dnsServer.stop();
  WiFi.softAPdisconnect(true);
  WiFi.mode(WIFI_STA);

  setupMode = false;
  setupModeRescue = false;
  wifiStatusDirty = true;
  wifiDisconnectedSince = millis();
  lastWifiOfflineLogMs = millis();
  lastWifiMs = 0;
  Serial.println("Rescue setup AP closed. Still waiting for the saved network.");
}

void connectWiFi() {
  loadWifiSettings();

  if (!wifiEnabled || wifiSsid.length() == 0) {
    Serial.println(wifiEnabled ? "No saved WiFi yet. Starting setup AP." : "WiFi is turned off. Starting setup AP.");
    startSetupAP();
    return;
  }

  Serial.print("Connecting to WiFi: ");
  Serial.println(wifiSsid);
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  WiFi.setAutoReconnect(true);
  WiFi.begin(wifiSsid.c_str(), wifiPassword.c_str());

  unsigned long startMs = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - startMs < WIFI_CONNECT_TIMEOUT_MS) {
    delay(100);
    Serial.print('.');
  }
  Serial.println();

  if (WiFi.status() == WL_CONNECTED) {
    wifiDisconnectedSince = 0;
    wifiStatusDirty = true;
    Serial.print("WiFi connected to: ");
    Serial.println(WiFi.SSID());
    Serial.print("ESP32 IP: ");
    Serial.println(WiFi.localIP());
    Serial.print("RSSI: ");
    Serial.print(WiFi.RSSI());
    Serial.println(" dBm");
  } else {
    wifiDisconnectedSince = millis();
    Serial.println("WiFi connection failed. Keeping the saved network and retrying.");

    // A 5 GHz-only SSID (or a renamed router) never appears in a 2.4 GHz scan,
    // so retrying is pointless. Open the setup AP immediately instead of making
    // the user wait: it closes itself as soon as a network is joined.
    if (RESCUE_AP_WHEN_SSID_MISSING && !savedNetworkVisible(true)) {
      Serial.print("Saved network \"");
      Serial.print(wifiSsid);
      Serial.println("\" is not visible on 2.4 GHz. Opening the setup AP so another network can be entered.");
      startSetupAP(true);
    }
  }
}

// Is the saved SSID present on 2.4 GHz? A 5 GHz-only network never shows up
// here, which is the usual reason an ESP32 "keeps waiting" forever.
bool savedNetworkVisible(bool forceScan) {
  unsigned long now = millis();
  if (!forceScan && lastScanCount >= 0 && now - lastScanMs < WIFI_SCAN_CACHE_MS) {
    return lastScanFoundSaved;
  }

  int found = WiFi.scanNetworks();
  lastScanCount = found;
  lastScanMs = now;
  lastScanFoundSaved = false;
  for (int i = 0; i < found; i++) {
    if (WiFi.SSID(i) == wifiSsid) {
      lastScanFoundSaved = true;
      break;
    }
  }
  WiFi.scanDelete();
  return lastScanFoundSaved;
}

void reportSavedNetworkVisibility() {
  if (WiFi.status() == WL_CONNECTED || wifiSsid.length() == 0) return;

  bool savedVisible = savedNetworkVisible(true);

  if (savedVisible) {
    Serial.print("\"");
    Serial.print(wifiSsid);
    Serial.println("\" is visible on 2.4 GHz, so the password or router may be the problem.");
  } else {
    Serial.print("WARNING: \"");
    Serial.print(wifiSsid);
    Serial.println("\" is not visible on 2.4 GHz. Use a 2.4 GHz network, or join the setup AP and enter one.");
  }
}

void retrySavedWiFi(unsigned long now, bool allowDisconnect) {
  if (now - lastWifiMs < WIFI_RETRY_MS) return;
  lastWifiMs = now;

  if (allowDisconnect) {
    WiFi.disconnect();
    WiFi.begin(wifiSsid.c_str(), wifiPassword.c_str());
    return;
  }

  // While the rescue AP is open, only nudge an idle station: restarting the
  // attempt every few seconds would keep aborting a connection in progress.
  wl_status_t status = WiFi.status();
  if (status == WL_DISCONNECTED || status == WL_NO_SSID_AVAIL || status == WL_CONNECT_FAILED) {
    WiFi.begin(wifiSsid.c_str(), wifiPassword.c_str());
  }
}

void ensureWiFi() {
  if (setupMode) return;
  if (WiFi.status() == WL_CONNECTED) {
    wifiDisconnectedSince = 0;
    return;
  }

  if (!wifiEnabled || wifiSsid.length() == 0) {
    startSetupAP();
    return;
  }

  // A configured board never goes back to full setup on its own: it waits for
  // the saved network and keeps retrying. Only after a long outage does it open
  // the temporary rescue AP (see below), which closes itself again.
  unsigned long now = millis();
  if (wifiDisconnectedSince == 0) wifiDisconnectedSince = now;

  // The saved network has been unreachable for a while (wrong password, router
  // off). Open the setup AP so another network can be entered without a USB
  // cable; it closes itself as soon as a network is joined and keeps the saved
  // credentials until a new network is submitted.
  if (now - wifiDisconnectedSince >= WIFI_RESCUE_AFTER_MS) {
    startSetupAP(true);
    return;
  }

  if (now - lastWifiOfflineLogMs >= WIFI_OFFLINE_LOG_MS) {
    lastWifiOfflineLogMs = now;
    Serial.print("WiFi offline for ");
    Serial.print((now - wifiDisconnectedSince) / 1000UL);
    Serial.print("s, waiting for ");
    Serial.println(wifiSsid);
    reportSavedNetworkVisibility();
  }

  retrySavedWiFi(now);
}

// The server re-sends a command until it is acked, and a reboot (set_wifi,
// wifi_setup, wifi_off) can happen before the ack lands. Remembering the highest
// command id in flash stops the board from repeating a command - especially one
// that reboots it into setup mode - after it already ran once.
void loadCommandCursor() {
  prefs.begin("ha-cmd", true);
  lastCommandId = prefs.getULong("last", 0);
  prefs.end();
}

void markCommandHandled(int id) {
  if ((unsigned long) id <= lastCommandId) return;
  lastCommandId = (unsigned long) id;
  prefs.begin("ha-cmd", false);
  prefs.putULong("last", lastCommandId);
  prefs.end();
}

void handleDeviceCommand(JsonObject command) {
  int id = command["id"] | 0;
  const char* name = command["command"] | "";
  if (id <= 0 || strlen(name) == 0) return;

  if ((unsigned long) id <= lastCommandId) {
    Serial.print("Command #");
    Serial.print(id);
    Serial.println(" already applied, re-acking to clear the queue.");
    sendCommandAck(id, true, "already_applied");
    return;
  }
  markCommandHandled(id);

  Serial.print("Command: ");
  Serial.print(name);
  Serial.print(" #");
  Serial.println(id);

  if (strcmp(name, "set_wifi") == 0) {
    JsonObject payload = command["payload"].as<JsonObject>();
    String ssid = payload["ssid"] | "";
    String password = payload["password"] | "";
    ssid.trim();
    if (ssid.length() == 0 || ssid.length() > 32) {
      sendCommandAck(id, false, "invalid_ssid");
      return;
    }
    if (password.length() > 0 && password.length() < 8) {
      sendCommandAck(id, false, "invalid_password");
      return;
    }
    sendCommandAck(id, true, "applied");
    saveWifiSettings(ssid, password, true);
    Serial.println("Saved new WiFi settings. Rebooting...");
    delay(500);
    ESP.restart();
  } else if (strcmp(name, "wifi_off") == 0) {
    sendCommandAck(id, true, "applied");
    saveWifiSettings(wifiSsid, wifiPassword, false);
    Serial.println("WiFi disabled. Rebooting into setup AP...");
    delay(500);
    ESP.restart();
  } else if (strcmp(name, "wifi_setup") == 0) {
    sendCommandAck(id, true, "applied");
    saveWifiSettings(wifiSsid, wifiPassword, false);
    Serial.println("Rebooting into setup AP...");
    delay(500);
    ESP.restart();
  } else if (strcmp(name, "wifi_on") == 0) {
    sendCommandAck(id, true, "applied");
    saveWifiSettings(wifiSsid, wifiPassword, true);
    Serial.println("WiFi enabled. Rebooting...");
    delay(500);
    ESP.restart();
  } else {
    sendCommandAck(id, false, "unknown_command");
  }
}

bool syncRelays() {
  if (WiFi.status() != WL_CONNECTED || setupMode) return false;
  if (!serverConfigured()) return false;

  String path = String(SERVER_PATH) + "?code=" + DEVICE_CODE + "&key=" + DEVICE_KEY + "&poll=1";

  Client* client = openServerConnection();
  if (client == nullptr) {
    Serial.print("Connect failed: ");
    Serial.print(SERVER_HOST);
    Serial.print(":");
    Serial.print(SERVER_PORT);
    Serial.print("  (ESP32 IP: ");
    Serial.print(WiFi.localIP());
    Serial.print(", GW: ");
    Serial.print(WiFi.gatewayIP());
    Serial.print(", RSSI: ");
    Serial.print(WiFi.RSSI());
    Serial.print(" dBm, BSSID: ");
    Serial.print(WiFi.BSSIDstr());
    Serial.println(")");
    if (!diagReported) {
      diagReported = true;
      Serial.println("Retrying; check the server URL, that the site is reachable, and the ESP signal.");
    }
    return false;
  }

  HTTPClient http;
  if (!beginServerRequest(http, client, path)) {
    return false;
  }
  int statusCode = http.GET();

  if (statusCode != 200) {
    Serial.print("Server responded: ");
    Serial.print(statusCode);
    Serial.print(" (");
    Serial.print(http.errorToString(statusCode));
    Serial.println(")");
    http.end();
    closeServerConnection();
    return false;
  }

  String payload = http.getString();
  http.end();
  closeServerConnection();

  StaticJsonDocument<2048> doc;
  DeserializationError err = deserializeJson(doc, payload);
  if (err) {
    Serial.print("JSON parse failed: ");
    Serial.println(err.c_str());
    return false;
  }

  JsonArray commands = doc["commands"].as<JsonArray>();
  for (JsonObject command : commands) {
    handleDeviceCommand(command);
  }

  bool found[RELAY_COUNT] = {false, false, false, false};

  JsonArray devices = doc["devices"].as<JsonArray>();
  for (JsonObject device : devices) {
    int channel = device["channel"] | 0;
    bool isOn = (device["is_on"] | 0) == 1;
    if (channel >= 1 && channel <= RELAY_COUNT) {
      int index = channel - 1;
      found[index] = true;
      if (index == SWITCH_RELAY_INDEX && physicalReportPending) {
        continue;
      }
      if (relayState[index] != isOn) {
        relayState[index] = isOn;
        writeRelay(index, isOn);
        Serial.print("Channel ");
        Serial.print(channel);
        Serial.print(" -> ");
        Serial.print(isOn ? "ON" : "OFF");
        Serial.print(" (GPIO");
        Serial.print(RELAY_PINS[index]);
        Serial.print(RELAY_ACTIVE_LOW ? (isOn ? " LOW" : " HIGH") : (isOn ? " HIGH" : " LOW"));
        Serial.println(")");
      }
    }
  }

  // Channels with no device configured in the app stay off.
  for (int i = 0; i < RELAY_COUNT; i++) {
    if (!found[i] && relayState[i]) {
      relayState[i] = false;
      writeRelay(i, false);
    }
  }

  if (!initialStatePrinted) {
    initialStatePrinted = true;
    printRelayState("Initial app state:");
  }

  return true;
}

void setup() {
  Serial.begin(115200);
  loadCommandCursor();
  delay(200);
  Serial.println();
  Serial.println("HomeAutomation ESP32 starting...");
  Serial.print("Relay map:");
  for (int i = 0; i < RELAY_COUNT; i++) {
    Serial.print(" CH");
    Serial.print(i + 1);
    Serial.print("=GPIO");
    Serial.print(RELAY_PINS[i]);
  }
  Serial.println();
  Serial.print("Relay mode: ");
  Serial.println(RELAY_ACTIVE_LOW ? "ACTIVE-LOW (IN=LOW turns ON)" : "ACTIVE-HIGH");
  Serial.print("Server: ");
  if (strlen(SERVER_HOST) == 0) {
    Serial.println("NOT CONFIGURED - set SERVER_HOST in esp32code.ino and re-flash");
  } else {
    Serial.print(SERVER_TLS ? "https://" : "http://");
    Serial.print(SERVER_HOST);
    Serial.print(':');
    Serial.print(SERVER_PORT);
    Serial.println(SERVER_PATH);
  }
  Serial.println("Serial commands: test, wifi, setup, resetwifi.");
  Serial.println("Diagnostic also pulses GPIO20 (old channel-2 mapping).");

  pinMode(SWITCH_PIN, INPUT_PULLUP);
  switchRawLevel = digitalRead(SWITCH_PIN);
  switchStableLevel = switchRawLevel;
  switchLastChangeMs = millis();
  Serial.print("Physical switch: GPIO");
  Serial.print(SWITCH_PIN);
  Serial.print(" (open=");
  Serial.print(SWITCH_ON_LEVEL == HIGH ? "ON" : "OFF");
  Serial.print(", closed=");
  Serial.print(SWITCH_ON_LEVEL == HIGH ? "OFF" : "ON");
  Serial.println(")");

  for (int i = 0; i < RELAY_COUNT; i++) {
    pinMode(RELAY_PINS[i], OUTPUT);
  }
  allRelaysOff();

  connectWiFi();
}

void loop() {
  handleSerialCommand();
  handlePhysicalSwitch();

  if (setupMode) {
    dnsServer.processNextRequest();
    setupServer.handleClient();

    if (setupModeRescue) {
      if (WiFi.status() == WL_CONNECTED) {
        Serial.println("Network joined. Closing the rescue setup AP.");
        stopSetupAP();
        return;
      }
      // Keep trying the saved network while the AP is open; it closes itself
      // the moment a network is joined, so there is no timed-out wait.
      retrySavedWiFi(millis(), false);
    }

    delay(5);
    return;
  }

  ensureWiFi();
  reportPhysicalState();
  reportWifiStatus(false);

  if (WiFi.status() == WL_CONNECTED && !wifiReported) {
    wifiReported = true;
    wifiStatusDirty = true;
    Serial.print("WiFi connected to: ");
    Serial.println(WiFi.SSID());
    Serial.print("ESP32 IP: ");
    Serial.println(WiFi.localIP());
    Serial.print("Gateway: ");
    Serial.println(WiFi.gatewayIP());
    Serial.print("RSSI: ");
    Serial.print(WiFi.RSSI());
    Serial.println(" dBm");
  } else if (WiFi.status() != WL_CONNECTED) {
    wifiReported = false;
  }

  unsigned long now = millis();
  if (now - lastPollMs >= POLL_INTERVAL_MS) {
    lastPollMs = now;
    bool ok = syncRelays();
    if (ok && !haveFirstSync) {
      haveFirstSync = true;
      Serial.println("Connected to HomeAutomation server.");
    }
  }

  delay(10);
}
