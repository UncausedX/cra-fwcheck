"""Optional online lookup: NVD CVE API 2.0 keyword search + CISA KEV cross-check.

Keyword matching is noisy; results are *candidates* to verify against exact versions.
"""

from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
UA = {"User-Agent": "cra-fwcheck (+https://github.com/UncausedX/cra-fwcheck)"}

KEYWORDS = {"esp-idf": "esp-idf", "mbedtls": "mbed tls", "lwip": "lwip", "freertos": "freertos",
            "nimble": "nimble", "esp-matter": "matter", "connectedhomeip": "matter", "pubsubclient": "pubsubclient",
            "littlefs": "littlefs", "zephyr": "zephyr", "mcuboot": "mcuboot", "wolfssl": "wolfssl"}


def _get(url: str) -> dict:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def lookup(component_names: list[str], per_component: int = 5) -> dict[str, list[dict]]:
    try:
        kev = {v["cveID"] for v in _get(KEV_URL).get("vulnerabilities", [])}
    except Exception:
        kev = set()
    out: dict[str, list[dict]] = {}
    done = set()
    for name in component_names:
        low = name.lower()
        kw = next((v for k, v in KEYWORDS.items() if k in low), None)
        if not kw or kw in done:
            continue
        done.add(kw)
        time.sleep(6.5)  # NVD public rate limit: 5 requests / 30 s without an API key
        try:
            data = _get(f"{NVD_URL}?keywordSearch={urllib.parse.quote(kw)}&resultsPerPage=50")
        except Exception:
            continue
        items = []
        for it in data.get("vulnerabilities", []):
            c = it.get("cve", {})
            score = None
            for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if c.get("metrics", {}).get(k):
                    score = c["metrics"][k][0]["cvssData"].get("baseScore")
                    break
            items.append({"id": c.get("id"), "published": c.get("published", "")[:10], "cvss": score,
                          "kev": c.get("id") in kev})
        items.sort(key=lambda x: x["published"], reverse=True)
        out[kw] = items[:per_component]
    return out
