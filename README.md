# `machlog-1230-lite` — EU Machinery Reg (EU) 2023/1230 & EU CRA 2024/2847 Safety Baseline Gate

[![CI](https://github.com/pjrpjr/machlog-1230-lite/actions/workflows/ci.yml/badge.svg)](https://github.com/pjrpjr/machlog-1230-lite/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B%20stdlib%20only-brightgreen.svg)](#3-second-quickstart)
[![Live Browser Demo](https://img.shields.io/badge/Demo-Interactive%20Art.18%20%26%20CRA%20Inspector-38bdf8.svg)](https://pjrpjr.github.io/machlog-1230-lite/)

> **Freeze multi-brand PLC safety baselines before the 2027-01-20 zero-grace EU Machinery Regulation cliff — and relay straight into the 2027-12-11 EU CRA CE deadline.**
> Single-file Python 3 stdlib CLI · Zero `pip` dependencies · Fail-closed exit code `2` · 100% client-side dark-mode browser inspector (`docs/index.html`).

> **Live Interactive Browser Demo**: https://pjrpjr.github.io/machlog-1230-lite/

---

## Why 2027-01-20 Is a Zero-Grace Cliff for Multi-Brand Lines & Non-EU Machinery Exporters

On **20 January 2027**, **Regulation (EU) 2023/1230** replaces the 2006/42/EC Machinery Directive with **zero grace period** and **zero inventory clearance buffer**:

1. **Multi-Brand Line Fragmentation**: Siemens TIA Safety, Beckhoff TwinSAFE, Pilz PNOZmulti, and Rockwell GuardLogix each lock only their own PLC. Real European lines combine 3–5 brands with zero unified FAT/SAT safety baseline freeze.
2. **Article 18 Substantial Modification Liability Transfer**: Under **Art. 18**, unauthorized post-delivery changes to safety PLC parameters (e.g., raising SLS speed limits or bypassing guard interlocks) shift legal manufacturer liability. Without a frozen Day-0 FAT/SAT baseline diff, OEMs and integrators cannot prove post-handover tampering.
3. **Annex III §1.1.9 & §1.2.1(f)**: Requires corruption protection, intervention evidence, and **5-year retention** of safety software versions alongside **10-year Annex IV** technical files.
4. **2027-12-11 EU CRA (EU) 2024/2847 Relay**: Connects Machinery Annex IV directly into CRA Annex VII, mandatory **60-month security update support**, **CycloneDX/SPDX SBOM + OpenVEX CVE triage**, and **EAR (European Authorised Representative)** intake packages for non-EU exporters.

`machlog-1230-lite` consumes official vendor safety exports (never fabricating proprietary PLC binary CRCs) plus standard `Syft`/`Trivy` CycloneDX SBOM & OpenVEX JSON to enforce a deterministic fail-closed compliance gate.

---

## 3-Second Quickstart

No `pip install`. No API keys. Runs completely offline on Python 3.10+ — or open [`docs/index.html`](./docs/index.html) locally / at [pjrpjr.github.io/machlog-1230-lite](https://pjrpjr.github.io/machlog-1230-lite/).

### 1. Verify a Passing Multi-Brand SAT + CRA + EAR Package (Exit Code `0`)

```bash
python3 machlog_1230_lite.py \
  --package examples/line_pass_sat_ear.json \
  --export examples/siemens_tia_fat.xml \
  --export examples/beckhoff_twinsafe_fat.xml \
  --export examples/pilz_pnoz_fat.xml \
  --baseline examples/fat_baseline_snapshot.json \
  --sbom examples/sbom_cyclonedx_1_6.json \
  --vex examples/vex_openvex_clean.json
```

### 2. Catch an Unauthorized Article 18 PLC Safety Modification (Fail-Closed Exit Code `2`)

```bash
python3 machlog_1230_lite.py \
  --package examples/line_pass_sat_ear.json \
  --export examples/siemens_tia_art18_tampered.xml \
  --export examples/beckhoff_twinsafe_fat.xml \
  --export examples/pilz_pnoz_fat.xml \
  --baseline examples/fat_baseline_snapshot.json \
  --sbom examples/sbom_cyclonedx_1_6.json \
  --vex examples/vex_openvex_clean.json
```

---

## Fail-Closed Gates & Exit Codes

| Gate | Deterministic Check | Failure Exit Code |
|---|---|---:|
| **Multi-Brand PLC Baseline Freeze** | Parses Siemens TIA, Beckhoff TwinSAFE, Pilz PNOZ, Rockwell L5X, CODESYS/ROS2 official checksums & safety parameter tree | `2` |
| **Article 18 Modification Diff** | `IDENTICAL`, `AUTHORIZED_UPDATE` (exact SHA-256 ECO match), or `UNAUTHORIZED_DRIFT_ART18_TRIGGER` | `2` |
| **EU 2023/1230 Annex IV** | Verifies all 7 mandatory technical file hashes (ISO 12100, ISO 13849, EHSR, FAT/SAT, Digital Instructions, EU DoC) | `2` |
| **EU CRA Annex VII & SBOM/OpenVEX** | Enforces ≥60-month support period, zero unaddressed High/Critical CVEs, and rejects justification-less `not_affected` waivers | `2` |
| **EAR Non-EU Export Package** | Validates EU Authorised Representative EORI, EU address, and signed mandate SHA-256 | `2` |
| **Corrupt Input** | Malformed XML/JSON export or manifest | `3` |

---

## Run Standalone Tests

```bash
python3 -W error::ResourceWarning -m unittest test_standalone.py -v
```

---

## Enterprise Dual-Key Ed25519 + RFC 3161 TSA + eIDAS Full Edition

`machlog-1230-lite` evaluates local XML/JSON exports without cryptographic non-repudiation. When releasing **30% SAT milestone payments**, signing off **EAR customs intake**, or separating **Article 18 product-liability** in EU courts, single-party local snapshots cannot defeat backdating challenges.

**MachLog-1230 + CRA Full Edition** adds:
- **Bilateral Dual-Key Ed25519 Co-Signing** (OEM + Integrator / Buyer Safety Officer / EU Authorised Representative — rejects same-key self-cosigning).
- **Native OpenSSL RFC 3161 TSA Anchoring** + **eIDAS X.509 detached `.p7s` hook** for EU Market Surveillance Authorities.
- **Offline Digital DoC Verification Dossiers** (HTML/MD + hash-chained 5-year/10-year statutory retention ledger).
