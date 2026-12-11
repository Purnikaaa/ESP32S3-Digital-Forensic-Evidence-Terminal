#include <WiFi.h>
#include "esp_wifi.h"

static const uint8_t TARGET_CHANNEL = 6;

static volatile uint32_t packet_counter = 0;

static const char* frameTypeName(wifi_promiscuous_pkt_type_t type) {
  switch (type) {
    case WIFI_PKT_MGMT: return "MGMT";
    case WIFI_PKT_CTRL: return "CTRL";
    case WIFI_PKT_DATA: return "DATA";
    case WIFI_PKT_MISC: return "MISC";
    default:            return "UNKNOWN";
  }
}

static String macToString(const uint8_t* mac) {
  char buf[18];
  snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  return String(buf);
}

static void IRAM_ATTR promiscuousRxCallback(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (buf == nullptr) return;

  const wifi_promiscuous_pkt_t* pkt = static_cast<const wifi_promiscuous_pkt_t*>(buf);
  const wifi_pkt_rx_ctrl_t& rx = pkt->rx_ctrl;

  const uint8_t* payload = pkt->payload;
  char transmitterMac[18] = "UNKNOWN";
  uint8_t subtype = 0;

  // A frame-control byte is required before reading the subtype.
  if (rx.sig_len >= 1) {
    subtype = (payload[0] >> 4) & 0x0F;
  }
  // Address 2 (offset 10) is the transmitter address in the common
  // 802.11 MAC header. It is not always the original source address.
  if (rx.sig_len >= 16 && type != WIFI_PKT_CTRL) {
    snprintf(transmitterMac, sizeof(transmitterMac),
             "%02X:%02X:%02X:%02X:%02X:%02X",
             payload[10], payload[11], payload[12],
             payload[13], payload[14], payload[15]);
  }

  uint32_t seq = ++packet_counter;
  uint32_t ms = millis();

  Serial.printf(
    "{\"seq\":%lu,\"uptime_ms\":%lu,\"ch\":%u,\"type\":\"%s\",\"subtype\":%u,\"rssi\":%d,\"len\":%u,\"transmitter_mac\":\"%s\"}\n",
    static_cast<unsigned long>(seq),
    static_cast<unsigned long>(ms),
    static_cast<unsigned int>(rx.channel),
    frameTypeName(type),
    static_cast<unsigned int>(subtype),
    static_cast<int>(rx.rssi),
    static_cast<unsigned int>(rx.sig_len),
    transmitterMac
  );
}

void setup() {
  Serial.begin(115200);
  delay(800);

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(200);

  wifi_promiscuous_filter_t filter;
  filter.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA;

  esp_wifi_set_promiscuous(false);
  esp_wifi_set_promiscuous_filter(&filter);
  esp_wifi_set_channel(TARGET_CHANNEL, WIFI_SECOND_CHAN_NONE);
  esp_wifi_set_promiscuous_rx_cb(&promiscuousRxCallback);
  esp_wifi_set_promiscuous(true);

  Serial.printf("{\"status\":\"started\",\"channel\":%u,\"baud\":115200,\"filter\":\"MGMT+DATA\"}\n", TARGET_CHANNEL);
}

void loop() {
  delay(1000);
}