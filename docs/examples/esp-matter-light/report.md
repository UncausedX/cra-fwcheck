# cra-fwcheck report

- **Scanned:** `input` (4 files, detected: esp-idf)
- **Date:** 2026-12-20 · cra-fwcheck 0.2.0
- **Findings:** 2 critical / 3 high / 2 medium

## Key dates

- **2025-08-01** — RED delegated act (EU) 2022/30 applies; EN 18031-1/-2/-3 harmonised standards
- **2026-09-11** — CRA: manufacturers must report actively exploited vulnerabilities and severe incidents
- **2027-12-11** — CRA: all essential requirements apply (CE marking for products with digital elements)

## Findings

| Severity | Rule | Location | Issue | Maps to |
|---|---|---|---|---|
| **CRITICAL** | `IDF-FE-001` | `sdkconfig.defaults` | Flash Encryption is not enabled | CRA Annex I.I(2)(e) confidentiality of stored/transmitted data<br>EN 18031-1 secure storage mechanism (SSM) |
| **CRITICAL** | `IDF-SB-001` | `sdkconfig.defaults` | Hardware Secure Boot is not enabled | CRA Annex I.I(2)(f) integrity of data, programs and configuration<br>EN 18031-1 secure update mechanism (SUM) |
| **HIGH** | `GOV-CVD-001` | `(repository root)` | No vulnerability disclosure policy / contact found | CRA Annex I Part II vulnerability handling (SBOM, CVD policy, contact address)<br>- |
| **HIGH** | `IDF-NVS-001` | `sdkconfig.defaults` | NVS encryption is not enabled | CRA Annex I.I(2)(e) confidentiality of stored/transmitted data<br>EN 18031-1 secure storage mechanism (SSM) |
| **HIGH** | `IDF-OTA-001` | `sdkconfig.defaults` | OTA enabled without anti-rollback | CRA Annex I.I(2)(c) vulnerabilities addressable through security updates<br>EN 18031-1 secure update mechanism (SUM) |
| **MEDIUM** | `IDF-DBG-001` | `sdkconfig.defaults:19` | Matter/CHIP debug shell enabled | CRA Annex I.I(2)(j) limit attack surfaces, including external interfaces<br>EN 18031-1 general equipment capabilities (GEC) |
| **MEDIUM** | `IDF-ROM-001` | `sdkconfig.defaults` | UART ROM download mode is not restricted | CRA Annex I.I(2)(j) limit attack surfaces, including external interfaces<br>EN 18031-1 general equipment capabilities (GEC) |

## Details and fixes

### `IDF-FE-001` Flash Encryption is not enabled

Firmware, Wi-Fi credentials and keys in external SPI flash can be read out with a programmer.

Evidence: `CONFIG_SECURE_FLASH_ENC_ENABLED not set`

Suggested fix:

```
CONFIG_SECURE_FLASH_ENC_ENABLED=y
CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y
WARNING: Secure Boot / Flash Encryption burn eFuses irreversibly. Follow Espressif's security guide on a sacrificial dev board first.
```

### `IDF-SB-001` Hardware Secure Boot is not enabled

The bootloader will run any image written to flash, so firmware integrity is not enforced.

Evidence: `CONFIG_SECURE_BOOT not set`

Suggested fix:

```
CONFIG_SECURE_BOOT=y
CONFIG_SECURE_BOOT_V2_ENABLED=y
WARNING: Secure Boot / Flash Encryption burn eFuses irreversibly. Follow Espressif's security guide on a sacrificial dev board first.
```

### `GOV-CVD-001` No vulnerability disclosure policy / contact found

The CRA requires a coordinated vulnerability disclosure policy and a contact address. Manufacturers' reporting obligations for actively exploited vulnerabilities apply from 11 September 2026.

Evidence: `No SECURITY.md or security.txt`

Suggested fix:

```
Add SECURITY.md and publish /.well-known/security.txt (run with --templates).
```

### `IDF-NVS-001` NVS encryption is not enabled

Credentials stored in NVS (Wi-Fi, cloud tokens) are kept in plaintext.

Evidence: `CONFIG_NVS_ENCRYPTION not set`

Suggested fix:

```
CONFIG_NVS_ENCRYPTION=y
```

### `IDF-OTA-001` OTA enabled without anti-rollback

An attacker can downgrade devices to an older, vulnerable firmware version.

Evidence: `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK not set`

Suggested fix:

```
CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y
CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK=y
```

### `IDF-DBG-001` Matter/CHIP debug shell enabled

An interactive shell is compiled into the firmware; disable it for production builds.

Evidence: `CONFIG_ENABLE_CHIP_SHELL=y`

Suggested fix:

```
CONFIG_ENABLE_CHIP_SHELL=n
```

### `IDF-ROM-001` UART ROM download mode is not restricted

The serial ROM bootloader remains fully available on production devices (chip-dependent option).

Evidence: `CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE not set`

Suggested fix:

```
CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE=y  (or CONFIG_SECURE_DISABLE_ROM_DL_MODE=y)
```

## Software components (SBOM)

| Component | Version | Source |
|---|---|---|
| `espressif/cmake_utilities` | version: | `idf_component.yml` |
| `esp-idf` | unknown | `inferred` |

---

_This is an automated engineering pre-check, not a conformity assessment, legal advice, or a Notified Body certificate. Rule-to-clause mappings are indicative. The manufacturer remains responsible for the EU Declaration of Conformity._
