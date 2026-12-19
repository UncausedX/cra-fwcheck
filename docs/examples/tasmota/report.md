# cra-fwcheck report

- **Scanned:** `tasmota` (3 files, detected: platformio)
- **Date:** 2026-12-19 · cra-fwcheck 0.1.0
- **Findings:** 2 critical / 4 high / 1 medium

## Key dates

- **2025-08-01** — RED delegated act (EU) 2022/30 applies; EN 18031-1/-2/-3 harmonised standards
- **2026-09-11** — CRA: manufacturers must report actively exploited vulnerabilities and severe incidents
- **2027-12-11** — CRA: all essential requirements apply (CE marking for products with digital elements)

## Findings

| Severity | Rule | Location | Issue | Maps to |
|---|---|---|---|---|
| **CRITICAL** | `SRC-CRED-001` | `my_user_config.h:146` | Hardcoded credential in `MQTT_PASS` | CRA Annex I.I(2)(b) secure by default configuration<br>EN 18031-1 authentication mechanism (AUM) |
| **CRITICAL** | `SRC-OTA-001` | `platformio_tasmota_env32.ini:36` | Firmware update URL uses plain HTTP | CRA Annex I.I(2)(f) integrity of data, programs and configuration<br>EN 18031-1 secure update mechanism (SUM) |
| **HIGH** | `GOV-CVD-001` | `(repository root)` | No vulnerability disclosure policy / contact found | CRA Annex I Part II vulnerability handling (SBOM, CVD policy, contact address)<br>- |
| **HIGH** | `SRC-AUTH-001` | `my_user_config.h:209` | Empty default admin/web password `WEB_PASSWORD` | CRA Annex I.I(2)(d) protection from unauthorised access<br>EN 18031-1 access control mechanism (ACM) |
| **HIGH** | `SRC-MQTT-001` | `my_user_config.h:144` | Plaintext MQTT (port 1883 / mqtt://) | CRA Annex I.I(2)(e) confidentiality of stored/transmitted data<br>EN 18031-1 secure communication mechanism (SCM) |
| **HIGH** | `SRC-MQTT-002` | `my_user_config.h:202` | MQTT TLS disabled by default | CRA Annex I.I(2)(e) confidentiality of stored/transmitted data<br>EN 18031-1 secure communication mechanism (SCM) |
| **MEDIUM** | `PIO-HW-001` | `platformio.ini:32` | Legacy ESP8266 board | CRA Annex I.I(2)(f) integrity of data, programs and configuration<br>EN 18031-1 secure storage mechanism (SSM) |

## Details and fixes

### `SRC-CRED-001` Hardcoded credential in `MQTT_PASS`

A fixed secret/default password shipped in firmware is shared by every device (EN 18031 forbids universal default passwords).

Evidence: `#define MQTT_PASS              "DVES_PASS"       // [MqttPassword] MQTT password`

Suggested fix:

```
Provision a unique per-device secret at manufacturing, or force the user to set one on first use.
```

### `SRC-OTA-001` Firmware update URL uses plain HTTP

Updates can be tampered with in transit. (68 occurrences in this file; also lines 51, 66, 76, 89, 125, ...)

Evidence: `-DOTA_URL='"http://ota.tasmota.com/tasmota32/release/tasmota32-safeboot.bin"'`

Suggested fix:

```
Serve updates over HTTPS and verify image signatures.
```

### `GOV-CVD-001` No vulnerability disclosure policy / contact found

The CRA requires a coordinated vulnerability disclosure policy and a contact address. Manufacturers' reporting obligations for actively exploited vulnerabilities apply from 11 September 2026.

Evidence: `No SECURITY.md or security.txt`

Suggested fix:

```
Add SECURITY.md and publish /.well-known/security.txt (run with --templates).
```

### `SRC-AUTH-001` Empty default admin/web password `WEB_PASSWORD`

The management interface may be reachable without authentication by default.

Evidence: `#define WEB_PASSWORD           ""                // [WebPassword] Web server Admin mode Password for WEB_USERNAME (empty string = Disable)`

Suggested fix:

```
Require authentication on first use; never ship an open admin UI.
```

### `SRC-MQTT-001` Plaintext MQTT (port 1883 / mqtt://)

Commands and credentials travel unencrypted.

Evidence: `#define MQTT_PORT              1883              // [MqttPort] MQTT port (10123 on CloudMQTT)`

Suggested fix:

```
Use MQTT over TLS (mqtts://, port 8883) with server verification.
```

### `SRC-MQTT-002` MQTT TLS disabled by default

Same risk as plaintext MQTT.

Evidence: `#define MQTT_TLS_ENABLED       false             // [SetOption103] Enable TLS mode`

Suggested fix:

```
Enable TLS by default.
```

### `PIO-HW-001` Legacy ESP8266 board

Same limitation as above. (2 occurrences in this file; also lines 152)

Evidence: `board                       = esp8266_1M`

Suggested fix:

```
Consider ESP32-C3/C6/S3 for EU-bound products.
```

## Software components (SBOM)

| Component | Version | Source |
|---|---|---|
| `platformio/${core.platform}` | unpinned | `platformio.ini` |
| `platformio/platform-espressif8266.zip` | unpinned | `platformio.ini` |

---

_This is an automated engineering pre-check, not a conformity assessment, legal advice, or a Notified Body certificate. Rule-to-clause mappings are indicative. The manufacturer remains responsible for the EU Declaration of Conformity._
