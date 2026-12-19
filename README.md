# cra-fwcheck

**Try it instantly in your browser (zero upload, 100% client-side): https://uncausedx.github.io/cra-fwcheck/**

**Is your ESP32 / STM32 / Zephyr / Arduino firmware ready for the EU Cyber Resilience Act and RED EN 18031?**

`cra-fwcheck` is a free, offline command-line & browser checker that reads your firmware project's
*configuration* (`sdkconfig`, `dependencies.lock`, `platformio.ini`, `prj.conf`, `*.ioc`, `mbedtls_config.h`, `FreeRTOSConfig.h`, headers) and tells you, with file
and line numbers, what an EN 18031 test lab or CRA assessment is likely to flag — before you pay for the lab.

It also writes a **CycloneDX 1.5 SBOM**, a **SARIF** file for GitHub code scanning, a **CRA Annex VII technical-file checklist** (`--annex7`), and starter `SECURITY.md` / `security.txt` files.

```text
$ cra-fwcheck docs/examples/esp-matter-light/input
cra-fwcheck 0.1.0: 3 files, detected esp-idf
  [CRITICAL] IDF-FE-001    sdkconfig.defaults     Flash Encryption is not enabled
  [CRITICAL] IDF-SB-001    sdkconfig.defaults     Hardware Secure Boot is not enabled
  [HIGH    ] GOV-CVD-001   (repository root)      No vulnerability disclosure policy / contact found
  [HIGH    ] IDF-NVS-001   sdkconfig.defaults     NVS encryption is not enabled
  [HIGH    ] IDF-OTA-001   sdkconfig.defaults     OTA enabled without anti-rollback
  [MEDIUM  ] IDF-DBG-001   sdkconfig.defaults:19  Matter/CHIP debug shell enabled
  [MEDIUM  ] IDF-ROM-001   sdkconfig.defaults     UART ROM download mode is not restricted
```

(Real output on the configuration of Espressif's public `esp-matter` light example — which is a *demo*, so
these findings are expected. See [docs/examples](docs/examples).)

## Why now

| Date | What applies |
|---|---|
| **1 Aug 2025** | RED delegated act (EU) 2022/30 — radio equipment must meet cybersecurity requirements (EN 18031-1/-2/-3) |
| **11 Sep 2026** | CRA — manufacturers must report actively exploited vulnerabilities and severe incidents |
| **11 Dec 2027** | CRA — all essential requirements apply; no CE marking without them |

Enterprise SCA/SBOM platforms mostly target Linux/web stacks and are priced for large companies. Small hardware
teams shipping ESP32-class devices usually find out what is missing only when the lab report comes back.

## Install

```bash
pip install git+https://github.com/UncausedX/cra-fwcheck
cra-fwcheck path/to/your/firmware -o cra-report
```

No dependencies beyond Python 3.9+. Runs fully offline; your code never leaves your machine.
`--cve` optionally queries the public NVD API and CISA KEV catalog for candidate CVEs of detected components.

## GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: UncausedX/cra-fwcheck@v0.2.0
  with:
    path: .
    fail-on: critical      # or high / medium / never
```

Findings show up in the repository's **Security → Code scanning** tab (SARIF upload).

## What it checks

| Area | Examples |
|---|---|
| ESP-IDF | Secure Boot, Flash Encryption (and DEVELOPMENT mode), NVS encryption, OTA anti-rollback, HTTP OTA allowed, TLS verification disabled, JTAG left open, ROM download mode, debug shells, verbose logs |
| PlatformIO / Arduino | Hardcoded passwords/tokens, empty admin passwords, `setInsecure()`, `MBEDTLS_SSL_VERIFY_NONE`, plaintext MQTT, HTTP firmware URLs, legacy ESP8266 targets |
| Zephyr / nRF Connect | MCUboot / sysbuild signing with public sample keys, no verified boot, BLE peripheral without `CONFIG_BT_SMP`, shell enabled |
| STM32Cube / mbedTLS / FreeRTOS | STM32CubeMX `.ioc` SWD/JTAG debug pins + firmware package SBOM, deprecated TLS 1.0/1.1, weak DES/RC4 ciphers, FreeRTOS stack overflow check disabled |
| Governance & Annex VII | Missing vulnerability disclosure policy (`SECURITY.md` / `security.txt`), starter CRA Annex VII checklist (`--annex7`) |
| SBOM | Components from ESP-IDF `dependencies.lock` / `idf_component.yml` and PlatformIO `platform` / `lib_deps` |

Each finding maps (indicatively) to a CRA Annex I requirement and an EN 18031-1 mechanism family, with a concrete
fix. Enabling Secure Boot / Flash Encryption burns eFuses irreversibly — always validate on a spare board first.

## Outputs

`cra-report/report.md` · `report.json` · `report.sarif` · `sbom.cdx.json` · (`--annex7`) `CRA_ANNEX_VII_CHECKLIST.md` · (`--templates example.com`) `SECURITY.md`, `security.txt`

## Roadmap

- NXP MCUXpresso / PIC / Renesas RA rules
- Exact component versions from build artifacts (ELF / `project_description.json`)
- VEX output and automated multi-release history dashboard

Want a rule for your stack, or a hosted/team version? Open an issue — feedback decides what gets built next.

## Disclaimer

This is an automated engineering pre-check, not a conformity assessment, legal advice, or a Notified Body
certificate. Clause mappings are indicative. The manufacturer remains responsible for the EU Declaration of
Conformity.

## License

MIT
