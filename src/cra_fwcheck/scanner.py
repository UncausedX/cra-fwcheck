"""Project discovery and rule evaluation. Pure offline, standard library only."""

from __future__ import annotations

import os
import re
from pathlib import Path

from .model import Component, Finding, ScanResult

SKIP_DIRS = {".git", "build", ".pio", "managed_components", "node_modules", ".venv", "venv",
             "__pycache__", ".idea", ".vscode", "dist", "out", "esp-idf", "zephyr-sdk"}
SOURCE_EXT = {".h", ".hpp", ".c", ".cc", ".cpp", ".ino", ".ini", ".conf", ".yml", ".yaml", ".cfg", ".ioc"}
MAX_FILE_BYTES = 2_000_000

# Annex I Part I(2) letters of Regulation (EU) 2024/2847 (indicative mapping only)
CRA = {
    "a": "CRA Annex I.I(2)(a) no known exploitable vulnerabilities",
    "b": "CRA Annex I.I(2)(b) secure by default configuration",
    "c": "CRA Annex I.I(2)(c) vulnerabilities addressable through security updates",
    "d": "CRA Annex I.I(2)(d) protection from unauthorised access",
    "e": "CRA Annex I.I(2)(e) confidentiality of stored/transmitted data",
    "f": "CRA Annex I.I(2)(f) integrity of data, programs and configuration",
    "j": "CRA Annex I.I(2)(j) limit attack surfaces, including external interfaces",
    "l": "CRA Annex I.I(2)(l) security-relevant logging",
    "vh": "CRA Annex I Part II vulnerability handling (SBOM, CVD policy, contact address)",
}
EN = {
    "ACM": "EN 18031-1 access control mechanism (ACM)",
    "AUM": "EN 18031-1 authentication mechanism (AUM)",
    "SUM": "EN 18031-1 secure update mechanism (SUM)",
    "SSM": "EN 18031-1 secure storage mechanism (SSM)",
    "SCM": "EN 18031-1 secure communication mechanism (SCM)",
    "GEC": "EN 18031-1 general equipment capabilities (GEC)",
    "CRY": "EN 18031-1 cryptography (CRY)",
    "-": "-",
}

EFUSE_WARNING = ("WARNING: Secure Boot / Flash Encryption burn eFuses irreversibly. "
                 "Follow Espressif's security guide on a sacrificial dev board first.")


def _iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                if p.stat().st_size <= MAX_FILE_BYTES:
                    yield p
            except OSError:
                continue


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _rel(root: Path, p: Path) -> str:
    try:
        return p.relative_to(root).as_posix()
    except ValueError:
        return p.as_posix()


def parse_kconfig(text: str) -> dict[str, tuple[str, int]]:
    out: dict[str, tuple[str, int]] = {}
    for i, ln in enumerate(text.splitlines(), 1):
        s = ln.strip()
        m = re.match(r"^#\s*(CONFIG_\w+)\s+is not set", s)
        if m:
            out[m.group(1)] = ("n", i)
            continue
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        out[k.strip()] = (v.strip().strip('"'), i)
    return out


class Scanner:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.res = ScanResult(root=self.root)

    def add(self, rule_id, sev, title, detail, path, line, evidence, fix, cra, en):
        self.res.findings.append(Finding(rule_id, sev, title, detail,
                                         _rel(self.root, path) if isinstance(path, Path) else path,
                                         line, evidence.strip()[:200], fix, CRA[cra], EN[en]))

    # ------------------------------------------------------------------ main
    def run(self) -> ScanResult:
        files = list(_iter_files(self.root))
        self.res.files_scanned = len(files)
        names = {p.name for p in files}

        sdk = [p for p in files if p.name == "sdkconfig" or p.name.startswith("sdkconfig.defaults")]
        if sdk or any(p.name in ("idf_component.yml", "dependencies.lock") for p in files):
            self.res.project_types.append("esp-idf")
            self.check_esp_idf(files, sdk)
        pio = [p for p in files if p.name == "platformio.ini"]
        if pio:
            self.res.project_types.append("platformio")
            self.check_platformio(pio)
        prj = [p for p in files if p.name == "prj.conf"]
        if prj:
            self.res.project_types.append("zephyr")
            self.check_zephyr(prj)
        ioc = [p for p in files if p.suffix.lower() == ".ioc"]
        mbed = [p for p in files if "mbedtls" in p.name.lower() and p.suffix.lower() == ".h"]
        frtos = [p for p in files if p.name.lower() == "freertosconfig.h"]
        if ioc or mbed or frtos:
            if ioc:
                self.res.project_types.append("stm32cube")
            self.check_stm32_mbedtls_freertos(ioc, mbed, frtos)

        self.check_sources([p for p in files if p.suffix.lower() in SOURCE_EXT])
        self.check_governance(names)
        self._merge_repeats()
        return self.res

    def _merge_repeats(self) -> None:
        """Collapse repeated hits of the same rule in the same file into one finding."""
        groups: dict[tuple[str, str], list[Finding]] = {}
        for f in self.res.findings:
            groups.setdefault((f.rule_id, f.file), []).append(f)
        merged = []
        for items in groups.values():
            first = min(items, key=lambda x: x.line or 0)
            if len(items) > 1:
                lines = ", ".join(str(x.line) for x in sorted(items, key=lambda x: x.line or 0)[1:6])
                more = "" if len(items) <= 6 else ", ..."
                first.detail += f" ({len(items)} occurrences in this file; also lines {lines}{more})"
            merged.append(first)
        self.res.findings = merged

    # --------------------------------------------------------------- ESP-IDF
    def check_esp_idf(self, files: list[Path], sdk_files: list[Path]) -> None:
        # Effective config: generated `sdkconfig` wins; otherwise merge all defaults files.
        full = [p for p in sdk_files if p.name == "sdkconfig"]
        chosen = full[:1] or sorted(sdk_files)
        cfg: dict[str, tuple[str, int, Path]] = {}
        for p in chosen:
            for k, (v, ln) in parse_kconfig(_read(p)).items():
                cfg[k] = (v, ln, p)
        anchor = chosen[0] if chosen else self.root

        def on(key: str) -> bool:
            return cfg.get(key, ("n",))[0] == "y"

        def at(key: str):
            v = cfg.get(key)
            return (v[2], v[1], f"{key}={v[0]}") if v else (anchor, None, f"{key} not set")

        has_ota = on("CONFIG_ENABLE_OTA_REQUESTOR") or on("CONFIG_PARTITION_TABLE_TWO_OTA") or any(
            p.suffix == ".csv" and "ota_0" in _read(p) for p in files)

        if not on("CONFIG_SECURE_BOOT"):
            self.add("IDF-SB-001", "critical", "Hardware Secure Boot is not enabled",
                     "The bootloader will run any image written to flash, so firmware integrity is not enforced.",
                     *at("CONFIG_SECURE_BOOT"),
                     "CONFIG_SECURE_BOOT=y\nCONFIG_SECURE_BOOT_V2_ENABLED=y\n" + EFUSE_WARNING, "f", "SUM")
        elif on("CONFIG_SECURE_BOOT_ALLOW_JTAG"):
            self.add("IDF-SB-002", "high", "Secure Boot allows JTAG debugging",
                     "JTAG stays usable after Secure Boot, leaving a debug path into production devices.",
                     *at("CONFIG_SECURE_BOOT_ALLOW_JTAG"), "CONFIG_SECURE_BOOT_ALLOW_JTAG=n", "j", "GEC")

        if not on("CONFIG_SECURE_FLASH_ENC_ENABLED"):
            self.add("IDF-FE-001", "critical", "Flash Encryption is not enabled",
                     "Firmware, Wi-Fi credentials and keys in external SPI flash can be read out with a programmer.",
                     *at("CONFIG_SECURE_FLASH_ENC_ENABLED"),
                     "CONFIG_SECURE_FLASH_ENC_ENABLED=y\nCONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y\n" + EFUSE_WARNING,
                     "e", "SSM")
        elif on("CONFIG_SECURE_FLASH_ENCRYPTION_MODE_DEVELOPMENT"):
            self.add("IDF-FE-002", "high", "Flash Encryption is in DEVELOPMENT mode",
                     "Development mode keeps UART re-flashing available; production devices should use RELEASE mode.",
                     *at("CONFIG_SECURE_FLASH_ENCRYPTION_MODE_DEVELOPMENT"),
                     "CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y", "e", "SSM")

        if not on("CONFIG_NVS_ENCRYPTION"):
            self.add("IDF-NVS-001", "high", "NVS encryption is not enabled",
                     "Credentials stored in NVS (Wi-Fi, cloud tokens) are kept in plaintext.",
                     *at("CONFIG_NVS_ENCRYPTION"), "CONFIG_NVS_ENCRYPTION=y", "e", "SSM")

        if has_ota and not on("CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK"):
            self.add("IDF-OTA-001", "high", "OTA enabled without anti-rollback",
                     "An attacker can downgrade devices to an older, vulnerable firmware version.",
                     *at("CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK"),
                     "CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y\nCONFIG_BOOTLOADER_APP_ANTI_ROLLBACK=y", "c", "SUM")

        if on("CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP"):
            self.add("IDF-OTA-002", "critical", "OTA over plain HTTP is allowed",
                     "Firmware updates can be intercepted or replaced in transit.",
                     *at("CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP"), "CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP=n", "f", "SUM")

        for key in ("CONFIG_ESP_TLS_INSECURE", "CONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY"):
            if on(key):
                self.add("IDF-TLS-001", "critical", "TLS server certificate verification is disabled",
                         "Any server can impersonate your cloud endpoint (man-in-the-middle).",
                         *at(key), f"{key}=n  (provide a CA bundle via CONFIG_MBEDTLS_CERTIFICATE_BUNDLE=y)",
                         "e", "SCM")

        if not (on("CONFIG_SECURE_DISABLE_ROM_DL_MODE") or on("CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE")):
            self.add("IDF-ROM-001", "medium", "UART ROM download mode is not restricted",
                     "The serial ROM bootloader remains fully available on production devices (chip-dependent option).",
                     *at("CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE"),
                     "CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE=y  (or CONFIG_SECURE_DISABLE_ROM_DL_MODE=y)", "j", "GEC")

        if on("CONFIG_ENABLE_CHIP_SHELL"):
            self.add("IDF-DBG-001", "medium", "Matter/CHIP debug shell enabled",
                     "An interactive shell is compiled into the firmware; disable it for production builds.",
                     *at("CONFIG_ENABLE_CHIP_SHELL"), "CONFIG_ENABLE_CHIP_SHELL=n", "j", "GEC")

        for key in ("CONFIG_LOG_DEFAULT_LEVEL_DEBUG", "CONFIG_LOG_DEFAULT_LEVEL_VERBOSE"):
            if on(key):
                self.add("IDF-LOG-001", "low", "Verbose default log level",
                         "Debug/verbose logs can leak secrets over UART in production.",
                         *at(key), "CONFIG_LOG_DEFAULT_LEVEL_INFO=y (or WARN)", "e", "GEC")

        self._idf_components(files)

    def _idf_components(self, files: list[Path]) -> None:
        lock = next((p for p in files if p.name == "dependencies.lock"), None)
        if lock:
            cur = None
            for ln in _read(lock).splitlines():
                m = re.match(r"^  ([\w./-]+):\s*$", ln)
                if m:
                    cur = m.group(1)
                    continue
                v = re.match(r"^    version:\s*['\"]?([^'\"\s]+)", ln)
                if cur and v:
                    name = "esp-idf" if cur == "idf" else cur
                    self.res.components.append(Component(name, v.group(1), _purl(name, v.group(1)), _rel(self.root, lock)))
                    cur = None
            return
        for p in files:
            if p.name != "idf_component.yml":
                continue
            for m in re.finditer(r"^\s{2}([\w./-]+):\s*['\"]?([^'\"\n{]*)", _read(p), flags=re.M):
                name, ver = m.group(1), m.group(2).strip() or "unpinned"
                if name in ("dependencies", "version", "rules", "if", "override_path", "path", "git"):
                    continue
                name = "esp-idf" if name == "idf" else name
                self.res.components.append(Component(name, ver, _purl(name, ver), _rel(self.root, p)))
        if not any(c.name == "esp-idf" for c in self.res.components):
            self.res.components.append(Component("esp-idf", "unknown", "pkg:generic/espressif/esp-idf", "inferred"))

    # ------------------------------------------------------------ PlatformIO
    def check_platformio(self, pio_files: list[Path]) -> None:
        for p in pio_files:
            text = _read(p)
            for i, ln in enumerate(text.splitlines(), 1):
                s = ln.strip()
                m = re.match(r"^platform\s*=\s*([^\s;@]+)(?:\s*@\s*([^\s;]+))?", s)
                if m:
                    self.res.components.append(Component(f"platformio/{m.group(1).split('/')[-1]}", m.group(2) or "unpinned",
                                                         _purl(m.group(1), m.group(2) or "unpinned"), _rel(self.root, p)))
                    if "espressif8266" in m.group(1):
                        self.add("PIO-HW-001", "medium", "Legacy ESP8266 target",
                                 "ESP8266 has no hardware Secure Boot or Flash Encryption, which makes CRA/EN 18031 "
                                 "integrity and secure-storage requirements hard to meet.",
                                 p, i, s, "Consider ESP32-C3/C6/S3 (ESP-IDF 5.x) for EU-bound products.", "f", "SSM")
                if re.match(r"^board\s*=\s*esp8266", s):
                    self.add("PIO-HW-001", "medium", "Legacy ESP8266 board", "Same limitation as above.",
                             p, i, s, "Consider ESP32-C3/C6/S3 for EU-bound products.", "f", "SSM")
                d = re.match(r"^(?:lib_deps\s*=\s*)?([\w.-]+/[\w.-]+)\s*@\s*([^\s;]+)\s*$", s)
                if d:
                    self.res.components.append(Component(d.group(1), d.group(2), _purl(d.group(1), d.group(2)),
                                                         _rel(self.root, p)))
                if re.search(r"CORE_DEBUG_LEVEL=[45]\b", s):
                    self.add("PIO-LOG-001", "low", "Verbose Arduino core debug level", "Debug output may leak secrets.",
                             p, i, s, "-DCORE_DEBUG_LEVEL=0 or 1 for release builds", "e", "GEC")

    # ---------------------------------------------------------------- Zephyr
    def check_zephyr(self, prj_files: list[Path]) -> None:
        for p in prj_files:
            cfg = parse_kconfig(_read(p))
            key = cfg.get("CONFIG_MCUBOOT_SIGNATURE_KEY_FILE")
            if key and re.search(r"root-(rsa-2048|rsa-3072|ec-p256|ed25519)\.pem", key[0]):
                self.add("ZEP-SB-001", "critical", "MCUboot signs images with a public sample key",
                         "The MCUboot repository's sample signing keys are public; anyone can sign firmware your device accepts.",
                         p, key[1], f"CONFIG_MCUBOOT_SIGNATURE_KEY_FILE={key[0]}",
                         "Generate a private key with `imgtool keygen` and keep it off the repository.", "f", "SUM")
            if cfg.get("CONFIG_BOOTLOADER_MCUBOOT", ("n",))[0] != "y":
                self.add("ZEP-SB-002", "high", "No MCUboot / verified boot configured",
                         "Without a verifying bootloader, firmware integrity and secure updates are not enforced.",
                         p, None, "CONFIG_BOOTLOADER_MCUBOOT not set", "CONFIG_BOOTLOADER_MCUBOOT=y", "f", "SUM")
            if cfg.get("CONFIG_SHELL", ("n",))[0] == "y":
                self.add("ZEP-DBG-001", "medium", "Zephyr shell enabled",
                         "An interactive shell is compiled in; disable it or protect it for production.",
                         p, cfg["CONFIG_SHELL"][1], "CONFIG_SHELL=y", "CONFIG_SHELL=n in prod overlay", "j", "GEC")
            if cfg.get("CONFIG_BT_PERIPHERAL", ("n",))[0] == "y" and cfg.get("CONFIG_BT_SMP", ("n",))[0] != "y":
                self.add("ZEP-BT-001", "high", "BLE peripheral enabled without Security Manager Protocol (SMP)",
                         "Without CONFIG_BT_SMP=y, Bluetooth LE bonding/encryption is disabled.",
                         p, cfg["CONFIG_BT_PERIPHERAL"][1], "CONFIG_BT_PERIPHERAL=y (CONFIG_BT_SMP not set)",
                         "CONFIG_BT_SMP=y", "e", "SCM")
            sb_key = cfg.get("CONFIG_SB_SIGNING_KEY_FILE")
            if sb_key and re.search(r"root-(rsa|ec|ed25519)|sample|default", sb_key[0], re.I):
                self.add("ZEP-SB-003", "critical", "nRF sysbuild uses a sample/default signing key",
                         "Sample signing keys are public; production firmware must use an HSM or private key outside git.",
                         p, sb_key[1], f"CONFIG_SB_SIGNING_KEY_FILE={sb_key[0]}",
                         "Generate a private production signing key and inject it from CI secrets.", "f", "SUM")

    # ---------------------------------------- STM32Cube / mbedTLS / FreeRTOS
    def check_stm32_mbedtls_freertos(self, ioc_files: list[Path], mbed_files: list[Path], frtos_files: list[Path]) -> None:
        for p in ioc_files:
            text = _read(p)
            m_dev = re.search(r"^Mcu\.Name=([^\r\n]+)", text, flags=re.M)
            m_fw = re.search(r"^ProjectManager\.FirmwarePackage=([^\r\n]+)", text, flags=re.M)
            if m_fw:
                pkg = m_fw.group(1).strip()
                parts = pkg.split("V")
                name = parts[0].strip(" _-") or "STM32Cube"
                ver = parts[1] if len(parts) > 1 else "unpinned"
                self.res.components.append(Component(name, ver, _purl(f"st/{name}", ver), _rel(self.root, p)))
            elif m_dev:
                self.res.components.append(Component(m_dev.group(1), "hw-target", _purl(f"st/{m_dev.group(1)}", "hw"), _rel(self.root, p)))
            for i, ln in enumerate(text.splitlines(), 1):
                if re.search(r"SYS_JTCK-SWCLK|SYS_JTMS-SWDIO|SYS\.Mode=.*Serial_Wire|SYS\.Mode=.*JTAG", ln):
                    self.add("STM-DBG-001", "medium", "STM32 SWD/JTAG debug pins enabled in CubeMX config",
                             "Keep SWD/JTAG locked in production via Option Bytes (RDP Level 2 or Level 1 + TZ/SBSFU).",
                             p, i, ln, "Configure Option Bytes RDP Level 1/2 (or OEMiROT/SBSFU) on the production programmer.",
                             "j", "GEC")
                    break

        for p in mbed_files:
            text = _read(p)
            self.res.components.append(Component("mbedtls", "configured-in-header", "pkg:github/Mbed-TLS/mbedtls", _rel(self.root, p)))
            for i, ln in enumerate(text.splitlines(), 1):
                s = ln.strip()
                if s.startswith("//") or s.startswith("/*"):
                    continue
                if re.match(r"^#\s*define\s+MBEDTLS_SSL_PROTO_TLS1(?:_1)?\b", s):
                    self.add("CRY-TLS-001", "high", "Deprecated TLS 1.0 / 1.1 enabled in mbedTLS",
                             "TLS 1.0 and 1.1 are deprecated; EN 18031 and CRA expect modern cryptography (TLS 1.2/1.3).",
                             p, i, s, "Comment out MBEDTLS_SSL_PROTO_TLS1 / MBEDTLS_SSL_PROTO_TLS1_1; keep TLS 1.2/1.3.",
                             "e", "CRY")
                if re.match(r"^#\s*define\s+MBEDTLS_(?:DES_C|ARC4_C)\b", s):
                    self.add("CRY-WEAK-001", "high", "Broken symmetric cipher (DES/3DES/RC4) enabled in mbedTLS",
                             "Legacy ciphers fail EN 18031 CRY best-practice checks.",
                             p, i, s, "Disable MBEDTLS_DES_C and MBEDTLS_ARC4_C; use AES-GCM / ChaCha20-Poly1305.",
                             "e", "CRY")

        for p in frtos_files:
            text = _read(p)
            self.res.components.append(Component("FreeRTOS-Kernel", "configured-in-header", "pkg:github/FreeRTOS/FreeRTOS-Kernel", _rel(self.root, p)))
            m_ovf = re.search(r"^\s*#\s*define\s+configCHECK_FOR_STACK_OVERFLOW\s+(\d+)", text, flags=re.M)
            if not m_ovf or m_ovf.group(1) == "0":
                ln = text[:m_ovf.start()].count("\n") + 1 if m_ovf else None
                self.add("RTOS-MEM-001", "medium", "FreeRTOS stack overflow checking disabled",
                         "Memory corruption / stack overflows are a top embedded attack vector.",
                         p, ln, m_ovf.group(0).strip() if m_ovf else "configCHECK_FOR_STACK_OVERFLOW not set",
                         "#define configCHECK_FOR_STACK_OVERFLOW 2", "f", "GEC")

    # ------------------------------------------------------- source patterns
    CRED_DEFINE = re.compile(
        r'^\s*#\s*define\s+(\w*(?:PASS|PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_?KEY)\w*)\s+"([^"]+)"', re.I)
    CRED_ASSIGN = re.compile(
        r'\b(\w*(?:password|passwd|pwd|secret|token|api_?key)\w*)\s*(?:\[\s*\])?\s*=\s*"([^"]{4,})"', re.I)
    EMPTY_ADMIN = re.compile(r'^\s*#\s*define\s+(\w*(?:WEB|ADMIN|HTTP|UI)\w*(?:PASS|PASSWORD)\w*)\s+""', re.I)
    PLACEHOLDER = {"password", "pass", "passwd", "secret", "token", "pwd", "api key", "apikey"}

    def check_sources(self, files: list[Path]) -> None:
        for p in files:
            text = _read(p)
            if not text:
                continue
            for i, ln in enumerate(text.splitlines(), 1):
                if len(ln) > 400:
                    continue
                m = self.CRED_DEFINE.search(ln) or self.CRED_ASSIGN.search(ln)
                if m:
                    name, val = m.group(1), m.group(2)
                    if (val.lower() not in self.PLACEHOLDER and " " not in val and "%" not in val
                            and not name.upper().startswith("D_") and "$" not in val and "{" not in val):
                        self.add("SRC-CRED-001", "critical", f"Hardcoded credential in `{name}`",
                                 "A fixed secret/default password shipped in firmware is shared by every device "
                                 "(EN 18031 forbids universal default passwords).",
                                 p, i, ln, "Provision a unique per-device secret at manufacturing, or force the user "
                                 "to set one on first use.", "b", "AUM")
                m = self.EMPTY_ADMIN.search(ln)
                if m:
                    self.add("SRC-AUTH-001", "high", f"Empty default admin/web password `{m.group(1)}`",
                             "The management interface may be reachable without authentication by default.",
                             p, i, ln, "Require authentication on first use; never ship an open admin UI.", "d", "ACM")
                if re.search(r"\.setInsecure\s*\(\s*\)", ln):
                    self.add("SRC-TLS-001", "critical", "TLS certificate validation disabled (setInsecure)",
                             "WiFiClientSecure::setInsecure() accepts any server certificate.",
                             p, i, ln, "Use setCACert()/a CA bundle and validate the server.", "e", "SCM")
                if re.search(r"MBEDTLS_SSL_VERIFY_NONE", ln) and "define" not in ln:
                    self.add("SRC-TLS-002", "critical", "mbedTLS peer verification disabled",
                             "MBEDTLS_SSL_VERIFY_NONE turns off server authentication.",
                             p, i, ln, "Use MBEDTLS_SSL_VERIFY_REQUIRED with a trusted CA chain.", "e", "SCM")
                if re.search(r'"http://[^"\s]*(ota|firmware|update|upgrade)[^"\s]*"', ln, re.I):
                    self.add("SRC-OTA-001", "critical", "Firmware update URL uses plain HTTP",
                             "Updates can be tampered with in transit.", p, i, ln,
                             "Serve updates over HTTPS and verify image signatures.", "f", "SUM")
                if re.search(r'"mqtt://|\bMQTT_PORT\s+1883\b|:1883"', ln):
                    self.add("SRC-MQTT-001", "high", "Plaintext MQTT (port 1883 / mqtt://)",
                             "Commands and credentials travel unencrypted.", p, i, ln,
                             "Use MQTT over TLS (mqtts://, port 8883) with server verification.", "e", "SCM")
                if re.search(r"^\s*#\s*define\s+MQTT_TLS_ENABLED\s+false\b", ln):
                    self.add("SRC-MQTT-002", "high", "MQTT TLS disabled by default", "Same risk as plaintext MQTT.",
                             p, i, ln, "Enable TLS by default.", "e", "SCM")

    # ------------------------------------------------------------ governance
    def check_governance(self, names: set[str]) -> None:
        if not ({"SECURITY.md", "security.txt"} & names):
            self.add("GOV-CVD-001", "high", "No vulnerability disclosure policy / contact found",
                     "The CRA requires a coordinated vulnerability disclosure policy and a contact address. Manufacturers' "
                     "reporting obligations for actively exploited vulnerabilities apply from 11 September 2026.",
                     "(repository root)", None, "No SECURITY.md or security.txt",
                     "Add SECURITY.md and publish /.well-known/security.txt (run with --templates).", "vh", "-")


def _purl(name: str, ver: str) -> str:
    name = name.strip()
    if name.startswith("http"):
        return f"pkg:generic/{re.sub(r'[^A-Za-z0-9._-]', '_', name)}@{ver}"
    parts = name.split("/")
    if len(parts) == 2:
        return f"pkg:generic/{parts[0]}/{parts[1]}@{ver}"
    return f"pkg:generic/{name}@{ver}"


def scan(path: str | Path) -> ScanResult:
    return Scanner(Path(path)).run()
