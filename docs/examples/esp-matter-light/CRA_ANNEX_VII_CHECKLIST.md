# EU CRA Annex VII — Technical Documentation Starter Checklist

- **Product:** `input`
- **Generated:** 2026-12-20 by cra-fwcheck 0.2.0
- **Current pre-check status:** 2 critical, 3 high open findings

> _Starter engineering checklist only — not legal advice or a conformity assessment. Confirm exact EU CRA
> (Regulation (EU) 2024/2847) Annex VII & Module A/B/C applicability for your product category._

## 1. General product description (Annex VII.1)
- [ ] Intended purpose, hardware revision, wireless interfaces (Wi-Fi/BLE/Thread/Cellular)
- [ ] Software/firmware versions affecting compliance & user instructions (Annex II)
- [ ] Product classification confirmed: Default (Module A self-assessment) vs. Important Class I/II vs. Critical

## 2. Design, development & vulnerability handling (Annex VII.2)
- [ ] System architecture & hardware security features (Secure Boot, Flash/NVS encryption, debug port lock)
- [ ] Coordinated Vulnerability Disclosure (CVD) policy (`SECURITY.md` + `/.well-known/security.txt`)
- [ ] Internal 24h / 72h ENISA & CSIRT reporting SOP for actively exploited vulnerabilities (mandatory since 11 Sep 2026)
- [ ] Support period declared (minimum 5 years unless expected product lifetime is shorter)

## 3. Cybersecurity risk assessment (Annex VII.3)
- [ ] Threat model covering network interfaces, OTA updates, credential storage, and physical debug ports
- [ ] Resolution evidence for all open `cra-fwcheck` findings (currently 2 critical / 3 high)

## 4. Applied standards & test reports (Annex VII.4–5)
- [ ] RED EN 18031-1 / -2 / -3 harmonised standard compliance evidence (mandatory since 1 Aug 2025)
- [ ] Penetration test / lab evaluation report (if required or voluntarily performed)

## 5. SBOM & EU Declaration of Conformity (Annex VII.6–7)
- [ ] Machine-readable CycloneDX/SPDX SBOM archived per release (`sbom.cdx.json` — 2 components extracted)
- [ ] Signed EU Declaration of Conformity (Annex V) retained for 10 years
