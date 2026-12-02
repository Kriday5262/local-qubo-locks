// Qubo "Deftun"/INATAN BLE smart lock protocol for ESPHome (models HLM02, HLM03, HLM04,
// HLM05, HLM07, HLM08, HLM09, HLM10 — the "Essential"/"Elite"/"Select"/"Prima"/"Alpha" line
// that pairs over Bluetooth rather than Wi-Fi). Reverse-engineered from the Qubo Android app
// (com.hero.iot); see ../docs/PROTOCOL.md for the full writeup.
//
// Byte-for-byte verified against the Qubo app's own Java code (p008a6.b) and against a real
// lock's replies.
#pragma once
#include "esphome.h"
#include "mbedtls/aes.h"
#include "qubo_key.h"    // #define QUBO_KEY "12345678"  (your 8-digit comm key; see README)
#include "qubo_users.h"  // optional: map fingerprint/PIN/card slot numbers to names
#include <string>
#include <vector>

namespace qubo {
static const char *const TAG = "qubo";

struct State {
  std::vector<uint8_t> last;
  bool got = false;
  bool has_nonce = false;
  uint8_t nonce[4] = {0, 0, 0, 0};
  int battery = -1;
};
inline State &st() {
  static State s;
  return s;
}

inline std::string hex(const std::vector<uint8_t> &v) {
  std::string s;
  char b[3];
  for (auto c : v) {
    snprintf(b, sizeof(b), "%02x", c);
    s += b;
  }
  return s;
}

inline void append_lrc_sum(std::vector<uint8_t> &f) {
  uint8_t x = 0, s = 0;
  for (auto c : f) {
    x ^= c;
    s += c;
  }
  f.push_back(x);
  f.push_back(s);
}

inline std::vector<uint8_t> plain(uint8_t cmd, std::vector<uint8_t> data = {}) {
  std::vector<uint8_t> f{0xF0, cmd};
  f.insert(f.end(), data.begin(), data.end());
  append_lrc_sum(f);
  return f;
}

inline bool key_known() { return std::string(QUBO_KEY) != "FFFFFFFF"; }

inline void make_key(uint8_t key[16]) {
  const std::string k = QUBO_KEY;
  for (int i = 0; i < 8; i++) key[i] = key_known() ? (uint8_t) (k[i] - '0') : 0xFF;
  for (int i = 0; i < 4; i++) {
    key[8 + i] = st().nonce[i];
    key[12 + i] = (uint8_t) ~st().nonce[i];
  }
}

// F1 frame: LRC/SUM over plaintext, then DATA replaced by AES-128-ECB-decrypt(key, DATA).
inline std::vector<uint8_t> enc(uint8_t cmd, const uint8_t data[16]) {
  std::vector<uint8_t> f{0xF1, cmd};
  f.insert(f.end(), data, data + 16);
  append_lrc_sum(f);
  uint8_t key[16], out[16];
  make_key(key);
  mbedtls_aes_context ctx;
  mbedtls_aes_init(&ctx);
  mbedtls_aes_setkey_dec(&ctx, key, 128);
  mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_DECRYPT, data, out);
  mbedtls_aes_free(&ctx);
  std::copy(out, out + 16, f.begin() + 2);
  return f;
}

inline uint8_t bcd(int v) { return (uint8_t) (((v / 10) % 10) << 4 | (v % 10)); }

inline std::vector<uint8_t> sync_time(const ESPTime &t) {  // F1 15
  uint8_t d[16] = {bcd(t.year % 100), bcd(t.month), bcd(t.day_of_month), bcd(t.hour), bcd(t.minute),
                   bcd(t.second), (uint8_t) (t.day_of_week - 1),  // lock: Sunday=0
                   0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
  for (int i = 0; i < 4; i++) d[12 + i] = st().nonce[i];
  return enc(0x15, d);
}

inline std::vector<uint8_t> unlock() {  // F1 20, userId 1111111111, userNo 00 (what the app sends)
  uint8_t d[16] = {0x00, 0x11, 0x11, 0x11, 0x11, 0x11, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
  for (int i = 0; i < 4; i++) d[12 + i] = st().nonce[i];
  return enc(0x20, d);
}

inline bool last_ok() { return st().last.size() == 4 && st().last[1] == 0x00; }

// ---- event history (queue of "not yet uploaded" records) ----
// F0 1D -> 6 B reply: f0 00 <count hi> <count lo> lrc sum
// F0 1E 0000 01 0N -> N x 16 B: f0 00 <type> <info 5B> <time yyMMddHHmmss BCD 6B> lrc sum
// F1 1F (encrypted) 000N FF*10 nonce -> clears the N records that were just read
struct Record {
  uint8_t type;
  uint8_t slot;
  std::string time;  // "YYYY-MM-DD HH:MM:SS"
  std::string raw;
};
inline std::vector<Record> &records() {
  static std::vector<Record> r;
  return r;
}
inline int &rec_count() {
  static int c = -1;
  return c;
}

inline std::vector<uint8_t> req_record_count() { return plain(0x1D); }
inline std::vector<uint8_t> req_records(int n) { return plain(0x1E, {0x00, 0x00, 0x01, (uint8_t) n}); }
inline std::vector<uint8_t> req_clear_records(int n) {
  uint8_t d[16] = {0x00, (uint8_t) n, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
  for (int i = 0; i < 4; i++) d[12 + i] = st().nonce[i];
  return enc(0x1F, d);
}

inline const char *method_name(uint8_t t) {
  switch (t) {
    case 0x01: return "PIN";
    case 0x02:
    case 0x04: return "Card";
    case 0x03: return "Fingerprint";
    case 0x05: return "App";
    case 0x06: return "Offline PIN";
    case 0x0B: return "Admin PIN";
    case 0x10:
    case 0x11: return "Alarm";
    case 0x12: return "Lockdown";
    default: return "Other";
  }
}

inline std::string who(const Record &r) {
  const char *n = qubo_users::name(r.type, r.slot);
  if (n) return std::string(n);
  if (r.type == 0x05) return "App";
  if (r.type == 0x0B) return "Admin PIN";
  if (r.type == 0x12) return "Lock";
  if (r.type == 0x10 || r.type == 0x11) return "Lock alarm";
  return std::string(method_name(r.type)) + " #" + std::to_string(r.slot);
}

// Direct, non-blocking write to the write characteristic. ESPHome's ble_write action can hang
// if the link drops mid-write, so the integration writes straight to the GATT handle instead.
inline uint16_t &wr_handle() {
  static uint16_t h = 0;
  return h;
}
inline void capture_handle(esphome::ble_client::BLEClient *c) {
  auto *ch = c->get_characteristic((uint16_t) 0xFEE0, (uint16_t) 0xFEE2);
  wr_handle() = ch ? ch->handle : 0;
  ESP_LOGI(TAG, "write handle 0x%04x", wr_handle());
}
inline bool send(esphome::ble_client::BLEClient *c, const std::vector<uint8_t> &v) {
  if (!c->connected() || wr_handle() == 0) {
    ESP_LOGW(TAG, "send skipped: not connected");
    return false;
  }
  std::vector<uint8_t> buf = v;
  auto err = esp_ble_gattc_write_char(c->get_gattc_if(), c->get_conn_id(), wr_handle(), buf.size(), buf.data(),
                                      ESP_GATT_WRITE_TYPE_RSP, ESP_GATT_AUTH_REQ_NONE);
  if (err != ESP_OK) ESP_LOGW(TAG, "write failed: %d", err);
  return err == ESP_OK;
}

inline void reset_rx() {
  st().got = false;
  st().last.clear();
}

inline void handle_record_frames(const std::vector<uint8_t> &x) {
  if (x.size() == 6 && x[0] == 0xF0 && x[1] == 0x00) {
    rec_count() = (x[2] << 8) | x[3];
    ESP_LOGI(TAG, "record count = %d", rec_count());
  } else if (x.size() == 16 && x[0] == 0xF0 && x[1] == 0x00) {
    Record r;
    r.type = x[2];
    r.slot = x[5];  // app: oprInfo.substring(4,6) -> 3rd info byte
    char b[24];
    snprintf(b, sizeof(b), "20%02x-%02x-%02x %02x:%02x:%02x", x[8], x[9], x[10], x[11], x[12], x[13]);
    r.time = b;
    r.raw = hex(x);
    ESP_LOGI(TAG, "RECORD %s type=%02x (%s) slot=%d time=%s", r.raw.c_str(), r.type, method_name(r.type), r.slot,
             r.time.c_str());
    records().push_back(r);
  }
}

inline void on_notify(const std::vector<uint8_t> &x) {
  auto &s = st();
  s.last = x;
  s.got = true;
  ESP_LOGI(TAG, "RX %u B: %s", (unsigned) x.size(), hex(x).c_str());
  handle_record_frames(x);
  if (x.size() == 17) {
    for (int i = 0; i < 4; i++) s.nonce[i] = x[11 + i];
    s.battery = x[8];
    s.has_nonce = true;
    ESP_LOGI(TAG, "SAMPLE_NONCE %02x%02x%02x%02x battery=%d", s.nonce[0], s.nonce[1], s.nonce[2], s.nonce[3],
             s.battery);
  } else if (x.size() == 20 && x[0] == 0xF1) {
    ESP_LOGI(TAG, "SAMPLE_ADMIN %s", hex(x).c_str());
  }
}
}  // namespace qubo
