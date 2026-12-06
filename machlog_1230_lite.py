#!/usr/bin/env python3
"""machlog-1230-lite — Standalone EU Machinery Reg (EU) 2023/1230 & CRA (EU) 2024/2847 Gate.

MIT Licensed · Pure Python 3 stdlib (zero pip dependencies, zero sovereign_core imports).
Enforces:
  1. Multi-brand official PLC safety export parsing (Siemens TIA Safety XML, Beckhoff
     TwinSAFE XML, Pilz PNOZmulti XML, Rockwell GuardLogix L5X XML, CODESYS/ROS2 JSON)
     — consumes official vendor checksums without fabricating proprietary PLC CRCs
  2. Day-0 FAT -> Site SAT -> Post-Delivery Article 18 substantial-modification diff
     (`IDENTICAL | AUTHORIZED_UPDATE | UNAUTHORIZED_DRIFT_ART18_TRIGGER`)
  3. EU 2023/1230 Annex IV (2027-01-20 zero-grace cliff) & EU CRA 2024/2847 Annex VII
     (2027-12-11 relay) deterministic technical-file completeness gate
  4. CycloneDX 1.4-1.6 / SPDX 2.3 SBOM + OpenVEX v0.2.0 High/Critical CVE triage
  5. EAR (European Authorised Representative) non-EU export intake manifest

Fail-closed exit codes:
  0 = PASS_CE_BASELINE_READY
  2 = HOLD_FAIL_CLOSED / ART18_LIABILITY_SHIFT_HOLD
  3 = INVALID_INPUT
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence
import xml.etree.ElementTree as ET

__version__ = "0.1.0"
MACHINERY_CLIFF_DATE = "2027-01-20"
CRA_ENFORCEMENT_DATE = "2027-12-11"

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_NON_SAFETY_PREFIXES = ("meta_", "display_", "label_", "comment_", "ui_")

ANNEX_IV_REQUIRED_HASHES: tuple[str, ...] = (
    "general_description_sha256",
    "risk_assessment_iso12100_sha256",
    "essential_hsr_checklist_sha256",
    "safety_control_arch_iso13849_sha256",
    "fat_sat_test_report_sha256",
    "digital_instructions_sha256",
    "eu_doc_draft_sha256",
)

ANNEX_VII_CRA_REQUIRED_HASHES: tuple[str, ...] = (
    "cra_cyber_risk_assessment_sha256",
    "vuln_handling_policy_sha256",
    "secure_update_spec_sha256",
)

VALID_OPENVEX_JUSTIFICATIONS = frozenset(
    {
        "component_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist",
    }
)


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def merkle_root_hex(leaves: Sequence[tuple[str, str]]) -> str:
    if not leaves:
        return sha256_hex(b"merkle:empty")
    normalized = sorted((str(label), str(digest).lower()) for label, digest in leaves)
    level = [
        hashlib.sha256(f"leaf:{label}:{digest}".encode("utf-8")).digest()
        for label, digest in normalized
    ]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            next_level.append(hashlib.sha256(b"node:" + level[idx] + level[idx + 1]).digest())
        level = next_level
    return level[0].hex()


def _is_valid_sha256(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.match(val.strip()))


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _find_first_text(root: ET.Element, tag_names: Sequence[str]) -> str | None:
    targets = set(tag_names)
    for elem in root.iter():
        if _strip_ns(elem.tag) in targets and elem.text and elem.text.strip():
            return elem.text.strip()
    return None


def _extract_xml_params(root: ET.Element) -> dict[str, str]:
    params: dict[str, str] = {}
    for elem in root.iter():
        if _strip_ns(elem.tag) in {"Param", "Parameter", "SafetyParam", "SafetyTag"}:
            name = (
                elem.attrib.get("name")
                or elem.attrib.get("Name")
                or elem.attrib.get("key")
                or elem.attrib.get("id")
            )
            val = (
                elem.attrib.get("value")
                or elem.attrib.get("Value")
                or (elem.text.strip() if elem.text else None)
            )
            if name is not None and val is not None:
                params[str(name).strip()] = str(val).strip()
    return dict(sorted(params.items()))


def parse_vendor_safety_export(
    source: Path | str | bytes,
    *,
    vendor_hint: str = "",
) -> dict[str, Any]:
    if isinstance(source, Path):
        raw_bytes = source.read_bytes()
        source_name = source.name
    elif isinstance(source, bytes):
        raw_bytes = source
        source_name = "inline_export"
    else:
        p = Path(source)
        if p.is_file():
            raw_bytes = p.read_bytes()
            source_name = p.name
        else:
            raw_bytes = source.encode("utf-8")
            source_name = "inline_export"

    export_sha256 = sha256_hex(raw_bytes)
    text = raw_bytes.decode("utf-8").strip()

    if text.startswith("{"):
        data = json.loads(text)
        official_sig = str(data.get("official_sig") or data.get("safety_signature") or "").strip()
        if not official_sig:
            raise ValueError(f"Missing official_sig in JSON export ({source_name})")
        raw_params = data.get("safety_params") or data.get("params") or {}
        fw_list = [
            {"name": str(fw.get("name", "fw.bin")), "sha256": str(fw.get("sha256", "")).lower()}
            for fw in (data.get("firmware_artifacts", []) or [])
            if _is_valid_sha256(fw.get("sha256"))
        ]
        return {
            "vendor": str(data.get("vendor") or vendor_hint or "codesys_ros2").lower(),
            "ctrl_id": str(data.get("ctrl_id") or "CTRL-UNKNOWN"),
            "official_sig": official_sig,
            "program_version": str(data.get("program_version", "1.0")),
            "export_sha256": export_sha256,
            "params": {str(k): str(v) for k, v in sorted(raw_params.items())},
            "firmware_artifacts": fw_list,
        }

    root = ET.fromstring(raw_bytes)
    root_tag = _strip_ns(root.tag)
    hint = vendor_hint.strip().lower()
    ctrl_id: str | None = None
    official_sig: str | None = None
    prog_ver: str | None = None

    if root_tag == "RSLogix5000Content" or hint == "rockwell_l5x":
        vendor = "rockwell_l5x"
        for elem in root.iter():
            t = _strip_ns(elem.tag)
            if t == "Controller":
                ctrl_id = elem.attrib.get("Name") or ctrl_id
                official_sig = elem.attrib.get("SafetySignature") or official_sig
                prog_ver = elem.attrib.get("MajorRev") or prog_ver
            elif t == "SafetyInfo":
                official_sig = elem.attrib.get("SafetySignature") or official_sig
    elif root_tag in {"TwinSAFEProject", "TwinSAFEExport"} or hint == "beckhoff_twinsafe":
        vendor = "beckhoff_twinsafe"
        ctrl_id = _find_first_text(root, ("TargetSystem", "ControllerId", "SafetyGroupId"))
        official_sig = _find_first_text(root, ("ProjectCRC", "SafetyCRC"))
        prog_ver = _find_first_text(root, ("ProjectVersion", "Version"))
    elif root_tag in {"PNOZmultiExport", "PilzSafetyExport"} or hint == "pilz_pnoz":
        vendor = "pilz_pnoz"
        ctrl_id = _find_first_text(root, ("DeviceId", "ControllerId", "ProjectName"))
        official_sig = _find_first_text(root, ("ProjectChecksum", "SafetyChecksum"))
        prog_ver = _find_first_text(root, ("FirmwareVersion", "Version"))
    else:
        vendor = hint or "siemens_tia"
        ctrl_id = _find_first_text(root, ("ControllerId", "StationName", "PLCName"))
        official_sig = _find_first_text(root, ("CollectiveFSignature", "SafetySignature", "FSignature"))
        prog_ver = _find_first_text(root, ("SafetyProgramVersion", "Version"))

    if not official_sig:
        raise ValueError(f"Could not locate vendor safety signature in {source_name}")

    fw_list = []
    for elem in root.iter():
        if _strip_ns(elem.tag) in {"Firmware", "FirmwareArtifact"}:
            fsha = str(elem.attrib.get("sha256", "")).strip().lower()
            if _is_valid_sha256(fsha):
                fw_list.append({"name": elem.attrib.get("name", "fw.bin"), "sha256": fsha})

    return {
        "vendor": vendor,
        "ctrl_id": (ctrl_id or "CTRL-UNKNOWN").strip(),
        "official_sig": official_sig.strip(),
        "program_version": (prog_ver or "1.0").strip(),
        "export_sha256": export_sha256,
        "params": _extract_xml_params(root),
        "firmware_artifacts": fw_list,
    }


def build_safety_snapshot(
    exports: Sequence[Mapping[str, Any]],
    *,
    extra_firmware: Sequence[Mapping[str, str]] = (),
) -> dict[str, Any]:
    sigs: list[dict[str, str]] = []
    tree: dict[str, dict[str, Any]] = {}
    fw_leaves: list[tuple[str, str]] = []
    for exp in exports:
        cid = str(exp["ctrl_id"]).strip()
        vendor = str(exp["vendor"]).strip().lower()
        sig = str(exp["official_sig"]).strip()
        esha = str(exp["export_sha256"]).strip().lower()
        params = {str(k): str(v) for k, v in sorted((exp.get("params") or {}).items())}
        sigs.append({"vendor": vendor, "ctrl_id": cid, "official_sig": sig, "export_sha256": esha})
        tree[cid] = {
            "vendor": vendor,
            "official_sig": sig,
            "program_version": str(exp.get("program_version", "1.0")),
            "params": params,
        }
        fw_leaves.append((f"export:{vendor}:{cid}", esha))
        for fw in exp.get("firmware_artifacts", []) or []:
            fsha = str(fw.get("sha256", "")).lower()
            if _is_valid_sha256(fsha):
                fw_leaves.append((f"fw:{cid}:{fw.get('name', 'fw.bin')}", fsha))
    for fw in extra_firmware:
        fsha = str(fw.get("sha256", "")).lower()
        if _is_valid_sha256(fsha):
            fw_leaves.append((f"extra:{fw.get('name', 'art.bin')}", fsha))

    sigs.sort(key=lambda x: (x["ctrl_id"], x["vendor"]))
    ordered = {k: tree[k] for k in sorted(tree.keys())}
    return {
        "vendor_safety_signatures": sigs,
        "param_tree": ordered,
        "param_tree_sha256": sha256_hex(canonical_json(ordered)),
        "firmware_artifacts_merkle_root": merkle_root_hex(fw_leaves),
        "firmware_artifact_count": len(fw_leaves),
    }


def diff_safety_baseline(
    baseline: Mapping[str, Any] | None,
    current: Mapping[str, Any],
    *,
    change_authorization: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if baseline is None:
        return {
            "baseline_diff_status": "IDENTICAL",
            "param_diff_count": 0,
            "safety_critical_diff_count": 0,
            "art18_triggered": False,
            "diffs": [],
        }

    bt = baseline.get("param_tree", {})
    ct = current.get("param_tree", {})
    diffs: list[dict[str, Any]] = []
    for cid in sorted(set(bt.keys()) | set(ct.keys())):
        if cid not in bt:
            diffs.append({"ctrl_id": cid, "field": "__controller__", "kind": "CONTROLLER_ADDED", "baseline": None, "current": ct[cid]["official_sig"], "safety_critical": True})
            continue
        if cid not in ct:
            diffs.append({"ctrl_id": cid, "field": "__controller__", "kind": "CONTROLLER_REMOVED", "baseline": bt[cid]["official_sig"], "current": None, "safety_critical": True})
            continue
        if bt[cid].get("official_sig") != ct[cid].get("official_sig"):
            diffs.append({"ctrl_id": cid, "field": "official_sig", "kind": "SAFETY_SIGNATURE_DRIFT", "baseline": bt[cid].get("official_sig"), "current": ct[cid].get("official_sig"), "safety_critical": True})
        bp = bt[cid].get("params", {})
        cp = ct[cid].get("params", {})
        for pk in sorted(set(bp.keys()) | set(cp.keys())):
            if bp.get(pk) != cp.get(pk):
                diffs.append({"ctrl_id": cid, "field": pk, "kind": "PARAM_DRIFT", "baseline": bp.get(pk), "current": cp.get(pk), "safety_critical": not pk.lower().startswith(_NON_SAFETY_PREFIXES)})

    if baseline.get("firmware_artifacts_merkle_root") != current.get("firmware_artifacts_merkle_root"):
        diffs.append({"ctrl_id": "__line__", "field": "firmware_artifacts_merkle_root", "kind": "FIRMWARE_MERKLE_DRIFT", "baseline": baseline.get("firmware_artifacts_merkle_root"), "current": current.get("firmware_artifacts_merkle_root"), "safety_critical": True})

    if not diffs:
        return {"baseline_diff_status": "IDENTICAL", "param_diff_count": 0, "safety_critical_diff_count": 0, "art18_triggered": False, "diffs": []}

    crit_cnt = sum(1 for d in diffs if d["safety_critical"])
    auth_ok = False
    if change_authorization:
        tid = str(change_authorization.get("ticket_id", "")).strip()
        approver = str(change_authorization.get("approved_by_role", "")).strip()
        auth_sha = str(change_authorization.get("authorized_param_tree_sha256", "")).strip().lower()
        if tid and approver and auth_sha == str(current["param_tree_sha256"]).lower():
            auth_ok = True

    if auth_ok or crit_cnt == 0:
        return {"baseline_diff_status": "AUTHORIZED_UPDATE", "param_diff_count": len(diffs), "safety_critical_diff_count": crit_cnt, "art18_triggered": False, "diffs": diffs}
    return {"baseline_diff_status": "UNAUTHORIZED_DRIFT_ART18_TRIGGER", "param_diff_count": len(diffs), "safety_critical_diff_count": crit_cnt, "art18_triggered": True, "diffs": diffs}


def triage_sbom_and_vex(
    sbom_data: Mapping[str, Any] | None,
    vex_data: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if not sbom_data:
        return {
            "sbom_present": False, "sbom_format": "MISSING", "sbom_sha256": "", "open_vex_sha256": "",
            "component_count": 0, "total_high_crit_cve_cnt": 0, "vex_exempted_cve_cnt": 0,
            "unaddressed_high_crit_cve_cnt": 0, "unaddressed_cves": [], "invalid_vex_waivers": [],
        }

    sbom_sha = sha256_hex(canonical_json(sbom_data))
    if sbom_data.get("bomFormat") == "CycloneDX":
        fmt = f"CycloneDX-{sbom_data.get('specVersion', '1.6')}"
        comps = sbom_data.get("components", []) or []
        vulns = sbom_data.get("vulnerabilities", []) or []
    elif "spdxVersion" in sbom_data:
        fmt = str(sbom_data["spdxVersion"])
        comps = sbom_data.get("packages", []) or []
        vulns = sbom_data.get("vulnerabilities", []) or []
    else:
        raise ValueError("Unsupported SBOM format: expected CycloneDX or SPDX JSON")

    vex_sha = sha256_hex(canonical_json(vex_data)) if vex_data else ""
    vex_map: dict[str, list[dict[str, Any]]] = {}
    if vex_data:
        for st in vex_data.get("statements", []) or []:
            v = st.get("vulnerability")
            cid = str(v.get("name") or v.get("@id") if isinstance(v, dict) else v or "").strip().upper()
            if cid:
                vex_map.setdefault(cid, []).append(dict(st))

    total_hc = 0
    exempted = 0
    unaddressed: list[dict[str, Any]] = []
    invalid_waivers: list[str] = []
    rank = {"UNKNOWN": 0, "NONE": 0, "LOW": 1, "MEDIUM": 2, "MODERATE": 2, "HIGH": 3, "CRITICAL": 4}

    for vuln in vulns:
        cid = str(vuln.get("id", "CVE-UNKNOWN")).strip().upper()
        best_sev, best_score = "UNKNOWN", 0.0
        for r in vuln.get("ratings", []) or []:
            sev = str(r.get("severity", "UNKNOWN")).upper()
            sc = float(r.get("score", 0.0) or 0.0)
            if sc >= 9.0 and rank.get(sev, 0) < 4:
                sev = "CRITICAL"
            elif sc >= 7.0 and rank.get(sev, 0) < 3:
                sev = "HIGH"
            if rank.get(sev, 0) > rank.get(best_sev, 0):
                best_sev = sev
            best_score = max(best_score, sc)
        if best_sev not in {"HIGH", "CRITICAL"} and best_score < 7.0:
            continue
        total_hc += 1
        mitigated = False
        for st in vex_map.get(cid, []):
            status = str(st.get("status", "")).lower()
            just = str(st.get("justification", "")).lower()
            if status == "fixed":
                mitigated = True
                break
            if status == "not_affected":
                if just in VALID_OPENVEX_JUSTIFICATIONS:
                    mitigated = True
                    break
                invalid_waivers.append(f"{cid}:INVALID_OR_MISSING_JUSTIFICATION")
        if mitigated:
            exempted += 1
        else:
            unaddressed.append({"cve_id": cid, "severity": best_sev, "cvss_score": best_score})

    return {
        "sbom_present": True, "sbom_format": fmt, "sbom_sha256": sbom_sha, "open_vex_sha256": vex_sha,
        "component_count": len(comps), "total_high_crit_cve_cnt": total_hc,
        "vex_exempted_cve_cnt": exempted, "unaddressed_high_crit_cve_cnt": len(unaddressed),
        "unaddressed_cves": unaddressed, "invalid_vex_waivers": invalid_waivers,
    }


def audit_machinery_line(
    package: Mapping[str, Any],
    *,
    export_sources: Sequence[Path | str | bytes] = (),
    baseline_snapshot: Mapping[str, Any] | None = None,
    sbom_data: Mapping[str, Any] | None = None,
    vex_data: Mapping[str, Any] | None = None,
    enforce_cra: bool = True,
) -> dict[str, Any]:
    parsed = [parse_vendor_safety_export(s) for s in export_sources]
    snapshot = build_safety_snapshot(parsed, extra_firmware=package.get("firmware_artifacts", []) or [])
    diff = diff_safety_baseline(baseline_snapshot, snapshot, change_authorization=package.get("change_authorization"))

    a4_docs = package.get("annex_iv_docs", {}) or {}
    a4_gaps = []
    if not snapshot["vendor_safety_signatures"]:
        a4_gaps.append("MISSING_VENDOR_SAFETY_SIGNATURES")
    for k in ANNEX_IV_REQUIRED_HASHES:
        if not _is_valid_sha256(a4_docs.get(k)):
            a4_gaps.append(f"ANNEX_IV_MISSING:{k}")

    cve = triage_sbom_and_vex(sbom_data if sbom_data is not None else package.get("sbom"), vex_data if vex_data is not None else package.get("open_vex"))
    cra_docs = package.get("annex_vii_cra_docs", {}) or {}
    a7_gaps = []
    if not cve["sbom_present"]:
        a7_gaps.append("ANNEX_VII_MISSING:sbom")
    for k in ANNEX_VII_CRA_REQUIRED_HASHES:
        if not _is_valid_sha256(cra_docs.get(k)):
            a7_gaps.append(f"ANNEX_VII_MISSING:{k}")
    if not str(cra_docs.get("coordinated_disclosure_contact", "")).strip():
        a7_gaps.append("ANNEX_VII_MISSING:coordinated_disclosure_contact")
    months = int(cra_docs.get("security_support_period_months", 0) or 0)
    if months < 60:
        a7_gaps.append(f"CRA_ART13_SUPPORT_PERIOD_UNDER_60M(got={months})")
    if cve["invalid_vex_waivers"]:
        a7_gaps.extend(f"INVALID_VEX_WAIVER:{w}" for w in cve["invalid_vex_waivers"])

    ear_profile = package.get("ear_profile")
    ear_pkg = None
    if ear_profile:
        ear_gaps = []
        for req in ("non_eu_manufacturer", "origin_country", "ear_legal_name", "ear_eu_address", "ear_eori"):
            if not str(ear_profile.get(req, "")).strip():
                ear_gaps.append(f"EAR_MISSING:{req}")
        if not _is_valid_sha256(ear_profile.get("ear_mandate_sha256")):
            ear_gaps.append("EAR_MISSING_OR_INVALID:ear_mandate_sha256")
        ear_pkg = {
            **dict(ear_profile),
            "machinery_2023_1230_ready": len(a4_gaps) == 0 and not diff["art18_triggered"],
            "cra_2024_2847_ready": len(a7_gaps) == 0 and cve["sbom_present"] and cve["unaddressed_high_crit_cve_cnt"] == 0,
            "ear_intake_gaps": ear_gaps,
        }
        ear_pkg["ear_package_sha256"] = sha256_hex(canonical_json(ear_pkg))

    blockers = []
    if diff["art18_triggered"]:
        blockers.append(f"ART18_UNAUTHORIZED_SAFETY_MODIFICATION(diffs={diff['safety_critical_diff_count']})")
    if a4_gaps:
        blockers.append(f"EU_2023_1230_ANNEX_IV_GAPS(count={len(a4_gaps)})")
    if enforce_cra and a7_gaps:
        blockers.append(f"EU_CRA_2024_2847_ANNEX_VII_GAPS(count={len(a7_gaps)})")
    if enforce_cra and cve["unaddressed_high_crit_cve_cnt"] > 0:
        blockers.append(f"CRA_UNADDRESSED_HIGH_CRIT_CVES(count={cve['unaddressed_high_crit_cve_cnt']})")
    if ear_pkg and ear_pkg["ear_intake_gaps"]:
        blockers.append(f"EAR_EXPORT_PACKAGE_GAPS(count={len(ear_pkg['ear_intake_gaps'])})")

    passed = len(blockers) == 0
    verdict = (
        "ART18_LIABILITY_SHIFT_HOLD" if diff["art18_triggered"]
        else ("PASS_CE_BASELINE_READY" if passed else "HOLD_FAIL_CLOSED")
    )

    return {
        "tool": "machlog-1230-lite",
        "version": __version__,
        "machine_or_line_sn": str(package.get("machine_or_line_sn", "LINE-UNKNOWN")),
        "model_rev": str(package.get("model_rev", "REV-1.0")),
        "stage": str(package.get("stage", "SITE_SAT")).upper(),
        "release_pass": passed,
        "verdict": verdict,
        "exit_code": 0 if passed else 2,
        "snapshot": snapshot,
        "diff": diff,
        "annex_iv_machinery_gap_cnt": len(a4_gaps),
        "annex_iv_gaps": a4_gaps,
        "annex_vii_cra_gap_cnt": len(a7_gaps),
        "annex_vii_gaps": a7_gaps,
        "cve_triage": cve,
        "ear_export_package": ear_pkg,
        "blockers": blockers,
        "attestation_status": "UNATTESTED_LITE_EDITION (Upgrade to Full Edition for OEM + Integrator/EAR Dual-Key Ed25519 + RFC 3161 TSA + eIDAS Hook)",
    }


def render_markdown(report: Mapping[str, Any]) -> str:
    snap = report["snapshot"]
    diff = report["diff"]
    cve = report["cve_triage"]
    lines = [
        f"# MachLog-1230 + CRA Lite Audit — `{report['machine_or_line_sn']}` [{report['verdict']}]",
        "",
        f"- **Verdict**: **`{report['verdict']}`** (Exit Code `{report['exit_code']}`) · **Stage**: `{report['stage']}`",
        f"- **2027 Dual Statutory Cliffs**: EU 2023/1230 `{MACHINERY_CLIFF_DATE}` (zero-grace) -> EU CRA 2024/2847 `{CRA_ENFORCEMENT_DATE}`",
        f"- **Param Tree SHA-256**: `{snap['param_tree_sha256']}`",
        "",
        "## Executive Compliance Summary",
        "| Gate | Status |",
        "|---|---|",
        f"| Multi-Brand PLC Baseline & Art. 18 | **{diff['baseline_diff_status']}** ({len(snap['vendor_safety_signatures'])} controllers, {diff['param_diff_count']} diffs) |",
        f"| EU 2023/1230 Annex IV Readiness | **{'READY' if report['annex_iv_machinery_gap_cnt']==0 else 'BLOCKED'}** ({report['annex_iv_machinery_gap_cnt']} gaps) |",
        f"| EU CRA 2024/2847 Annex VII & SBOM/VEX | **{cve['sbom_format']}** · **{cve['unaddressed_high_crit_cve_cnt']}** open High/Crit CVEs · **{report['annex_vii_cra_gap_cnt']}** Annex VII gaps |",
        f"| Cryptographic Seal | `{report['attestation_status']}` |",
    ]
    if report["blockers"]:
        lines.extend(["", "## Fail-Closed Blockers"])
        lines.extend(f"- `{b}`" for b in report["blockers"])
    if diff["diffs"]:
        lines.extend(["", "## Article 18 Baseline Parameter Diffs"])
        for d in diff["diffs"]:
            lines.append(f"- `[{d['kind']}]` `{d['ctrl_id']}.{d['field']}`: `{d['baseline']}` -> `{d['current']}` (safety_critical=`{d['safety_critical']}`)")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="machlog-1230-lite",
        description="EU Machinery Reg (EU) 2023/1230 & CRA 2024/2847 Safety Baseline, Art. 18 Diff & SBOM/VEX Gate",
    )
    parser.add_argument("--package", required=True, help="Machinery assessment manifest JSON")
    parser.add_argument("--export", action="append", default=[], help="Official PLC safety export XML/JSON (repeatable)")
    parser.add_argument("--baseline", default="", help="Optional prior FAT/SAT snapshot JSON for Art. 18 diff")
    parser.add_argument("--sbom", default="", help="Optional CycloneDX/SPDX SBOM JSON")
    parser.add_argument("--vex", default="", help="Optional OpenVEX v0.2.0 JSON")
    parser.add_argument("--write-snapshot", default="", help="Optional path to save frozen baseline snapshot JSON")
    parser.add_argument("--no-enforce-cra", action="store_true", help="Check EU 2023/1230 only")
    parser.add_argument("--format", choices=("md", "json"), default="md")
    args = parser.parse_args(argv)

    try:
        with open(args.package, "r", encoding="utf-8") as fh:
            pkg = json.load(fh)
        baseline = None
        if args.baseline:
            with open(args.baseline, "r", encoding="utf-8") as fh:
                baseline = json.load(fh)
        sbom = None
        if args.sbom:
            with open(args.sbom, "r", encoding="utf-8") as fh:
                sbom = json.load(fh)
        vex = None
        if args.vex:
            with open(args.vex, "r", encoding="utf-8") as fh:
                vex = json.load(fh)

        report = audit_machinery_line(
            pkg,
            export_sources=[Path(p) for p in args.export],
            baseline_snapshot=baseline,
            sbom_data=sbom,
            vex_data=vex,
            enforce_cra=not args.no_enforce_cra,
        )
        if args.write_snapshot:
            Path(args.write_snapshot).write_text(
                json.dumps(report["snapshot"], indent=2, sort_keys=True),
                encoding="utf-8",
            )
    except Exception as exc:
        err = {"error": str(exc), "exit_code": 3}
        print(json.dumps(err, indent=2) if args.format == "json" else f"ERROR (exit 3): {exc}", file=sys.stderr)
        return 3

    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_markdown(report))
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
