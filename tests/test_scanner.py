import json
from pathlib import Path

from cra_fwcheck.cli import main
from cra_fwcheck.scanner import scan


def write(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def ids(res):
    return {f.rule_id for f in res.findings}


def test_insecure_esp_idf(tmp_path):
    write(tmp_path, "sdkconfig.defaults",
          "CONFIG_ENABLE_OTA_REQUESTOR=y\nCONFIG_ESP_TLS_INSECURE=y\nCONFIG_ENABLE_CHIP_SHELL=y\n"
          "CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP=y\n")
    write(tmp_path, "dependencies.lock",
          "dependencies:\n  espressif/esp-matter:\n    component_hash: abc\n    version: 1.4.0\n"
          "  idf:\n    source:\n      type: idf\n    version: 5.2.3\n")
    res = scan(tmp_path)
    assert "esp-idf" in res.project_types
    assert {"IDF-SB-001", "IDF-FE-001", "IDF-NVS-001", "IDF-OTA-001", "IDF-OTA-002",
            "IDF-TLS-001", "IDF-DBG-001", "GOV-CVD-001"} <= ids(res)
    comps = {c.name: c.version for c in res.components}
    assert comps["espressif/esp-matter"] == "1.4.0"
    assert comps["esp-idf"] == "5.2.3"
    shell = next(f for f in res.findings if f.rule_id == "IDF-DBG-001")
    assert shell.line == 3 and shell.file == "sdkconfig.defaults"


def test_hardened_esp_idf_is_clean(tmp_path):
    write(tmp_path, "sdkconfig.defaults",
          "CONFIG_SECURE_BOOT=y\nCONFIG_SECURE_BOOT_V2_ENABLED=y\nCONFIG_SECURE_FLASH_ENC_ENABLED=y\n"
          "CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y\nCONFIG_NVS_ENCRYPTION=y\n"
          "CONFIG_PARTITION_TABLE_TWO_OTA=y\nCONFIG_BOOTLOADER_APP_ANTI_ROLLBACK=y\n"
          "CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE=y\n")
    write(tmp_path, "SECURITY.md", "# Security\n")
    res = scan(tmp_path)
    assert [f.rule_id for f in res.findings] == []


def test_arduino_patterns(tmp_path):
    write(tmp_path, "platformio.ini",
          "[env:plug]\nplatform = espressif8266 @ 4.2.1\nboard = esp8266_1M\nlib_deps =\n"
          "    knolleary/PubSubClient @ ^2.8\n")
    write(tmp_path, "src/main.cpp",
          '#define MQTT_PASS "DVES_PASS"\n#define WEB_PASSWORD ""\n#define MQTT_PORT 1883\n'
          'client.setInsecure();\nconst char* ota = "http://example.com/firmware.bin";\n'
          '#define D_PASSWORD "Password"\n')
    res = scan(tmp_path)
    found = ids(res)
    assert {"PIO-HW-001", "SRC-CRED-001", "SRC-AUTH-001", "SRC-MQTT-001", "SRC-TLS-001", "SRC-OTA-001"} <= found
    creds = [f for f in res.findings if f.rule_id == "SRC-CRED-001"]
    assert len(creds) == 1 and creds[0].line == 1  # UI label "Password" is not flagged
    assert any(c.name == "knolleary/PubSubClient" for c in res.components)


def test_zephyr_sample_key_and_ble_smp(tmp_path):
    write(tmp_path, "prj.conf",
          "CONFIG_BOOTLOADER_MCUBOOT=y\n"
          'CONFIG_MCUBOOT_SIGNATURE_KEY_FILE="bootloader/mcuboot/root-rsa-2048.pem"\n'
          "CONFIG_BT_PERIPHERAL=y\nCONFIG_SHELL=y\n")
    res = scan(tmp_path)
    assert {"ZEP-SB-001", "ZEP-DBG-001", "ZEP-BT-001"} <= ids(res)
    assert "ZEP-SB-002" not in ids(res)


def test_stm32_mbedtls_freertos(tmp_path):
    write(tmp_path, "board.ioc",
          "Mcu.Name=STM32F407VGTx\nProjectManager.FirmwarePackage=STM32Cube FW_F4 V1.28.0\n"
          "PA13.Signal=SYS_JTMS-SWDIO\n")
    write(tmp_path, "Inc/mbedtls_config.h",
          "#define MBEDTLS_SSL_PROTO_TLS1_1\n#define MBEDTLS_DES_C\n")
    write(tmp_path, "Inc/FreeRTOSConfig.h",
          "#define configCHECK_FOR_STACK_OVERFLOW 0\n")
    res = scan(tmp_path)
    assert "stm32cube" in res.project_types
    assert {"STM-DBG-001", "CRY-TLS-001", "CRY-WEAK-001", "RTOS-MEM-001"} <= ids(res)
    assert any(c.name == "STM32Cube FW_F4" and c.version == "1.28.0" for c in res.components)


def test_cli_outputs_and_fail_on(tmp_path):
    write(tmp_path, "proj/sdkconfig.defaults", "CONFIG_ESP_TLS_INSECURE=y\n")
    out = tmp_path / "out"
    assert main([str(tmp_path / "proj"), "-o", str(out), "-q", "--templates", "example.com", "--annex7"]) == 0
    assert main([str(tmp_path / "proj"), "-o", str(out), "-q", "--fail-on", "high"]) == 1
    for name in ("report.md", "report.json", "report.sarif", "sbom.cdx.json",
                 "SECURITY.md", "security.txt", "CRA_ANNEX_VII_CHECKLIST.md"):
        assert (out / name).exists()
    sarif = json.loads((out / "report.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]
    sbom = json.loads((out / "sbom.cdx.json").read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX" and sbom["specVersion"] == "1.5"
