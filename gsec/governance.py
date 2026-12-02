"""G-SEC governance, asset cleanup, IT asset disposal, and implementation roadmap."""

from __future__ import annotations

from typing import Any, Dict, List


def audit_ghost_assets(assets: List[Dict[str, Any]] | None = None) -> Dict[str, Any]:
    """Identify idle VMs, orphaned snapshots, and legacy servers."""
    sample_assets = assets or [
        {"id": "vm-legacy-erp01", "type": "VM", "cpu_util_pct": 0.4, "days_idle": 142, "power_watts": 180, "unpatched_cves": 14},
        {"id": "vm-dev-sandbox09", "type": "VM", "cpu_util_pct": 0.8, "days_idle": 95, "power_watts": 95, "unpatched_cves": 8},
        {"id": "snap-orphaned-2024", "type": "Snapshot", "cpu_util_pct": 0.0, "days_idle": 410, "power_watts": 35, "unpatched_cves": 0},
        {"id": "prod-xdr-collector", "type": "Server", "cpu_util_pct": 44.0, "days_idle": 0, "power_watts": 240, "unpatched_cves": 0},
        {"id": "prod-auth-zerotrust", "type": "Server", "cpu_util_pct": 61.5, "days_idle": 0, "power_watts": 210, "unpatched_cves": 0},
        {"id": "iot-gw-substation04", "type": "OT-Gateway", "cpu_util_pct": 18.2, "days_idle": 0, "power_watts": 18, "unpatched_cves": 1},
    ]

    ghosts = [a for a in sample_assets if a.get("days_idle", 0) >= 60 or a.get("cpu_util_pct", 0) < 1.5]
    reclaimable_watts = sum(g.get("power_watts", 0) for g in ghosts)
    annual_kwh_saved = round((reclaimable_watts * 24 * 365) / 1000.0, 1)
    cves_eliminated = sum(g.get("unpatched_cves", 0) for g in ghosts)

    return {
        "total_assets_scanned": len(sample_assets),
        "ghost_assets_detected": len(ghosts),
        "ghost_asset_list": ghosts,
        "reclaimable_power_watts": reclaimable_watts,
        "annual_kwh_saved": annual_kwh_saved,
        "unpatched_cves_eliminated": max(0, int(cves_eliminated)),
    }


def get_ims_compliance_checklist() -> List[Dict[str, str]]:
    """Return the integrated ISO/IEC 27001, ISO 14001, CSRD, and NIS2 controls."""
    return [
        {
            "domain": "Governance & Leadership (Annex SL Clause 5)",
            "iso_27001": "A.5.1 Information Security Policies",
            "iso_14001": "5.2 Environmental Policy",
            "gsec_control": "Joint CISO-CSO GreenSecOps charter & Security Non-Degradation policy",
            "status": "Active",
        },
        {
            "domain": "Asset & Ghost Management",
            "iso_27001": "A.5.9 Inventory of Information & Assets",
            "iso_14001": "6.1.2 Environmental Aspects",
            "gsec_control": "Automated CMDB tagging of idle VMs, ROT stores & power draw",
            "status": "Active",
        },
        {
            "domain": "Logging & Telemetry Hygiene",
            "iso_27001": "A.8.15 Logging",
            "iso_14001": "8.1 Operational Planning & Control",
            "gsec_control": "OCSF edge pre-filtering, stateful aggregation & automated cold TTLs",
            "status": "Active",
        },
        {
            "domain": "Supplier & Cloud Sustainability",
            "iso_27001": "A.5.21 ICT Supply Chain Security",
            "iso_14001": "8.1 Life Cycle Perspective",
            "gsec_control": "Mandatory cloud/MSSP PUE <= 1.30 & ISO/IEC 21031 SCI disclosures",
            "status": "In Progress",
        },
        {
            "domain": "Circular ITAD & Sanitization",
            "iso_27001": "A.8.10 Information Deletion / Disposal",
            "iso_14001": "8.1 Waste & Circularity Control",
            "gsec_control": "NIST SP 800-88 cryptographic erasure prior to certified hardware reuse",
            "status": "Active",
        },
    ]


def get_roadmap_phases() -> List[Dict[str, Any]]:
    """Return the four-phase, 18-month G-SEC implementation roadmap."""
    return [
        {
            "phase": "Phase 1: ESG-Cyber Governance & SCI Baseline",
            "timeline": "Months 1-3",
            "deliverables": [
                "Establish joint CISO-CSO steering committee",
                "Define ISO/IEC 21031 boundary & record baseline SCI_sec / S_eff",
                "Complete CMDB ghost-VM & overlapping-agent audit",
            ],
        },
        {
            "phase": "Phase 2: XDR Consolidation & Edge SIEM Filtering",
            "timeline": "Months 4-9",
            "deliverables": [
                "Decommission ghost assets & consolidate to unified XDR",
                "Deploy OCSF edge pre-processors & ROT data purge TTLs",
                "Migrate Tier-2/3 backups to immutable cold object storage",
            ],
        },
        {
            "phase": "Phase 3: Carbon-Aware Cloud, Green AI & Ascon LWC",
            "timeline": "Months 10-14",
            "deliverables": [
                "Integrate grid carbon-intensity APIs into batch SOAR/ML schedulers",
                "Replace heavy Red-AI models with quantized INT8 Green AI detectors",
                "Roll out NIST SP 800-232 Ascon across constrained IoT/OT nodes",
            ],
        },
        {
            "phase": "Phase 4: Circular ITAD & Continuous GSEI Audit",
            "timeline": "Months 15-18",
            "deliverables": [
                "Enforce NIST SP 800-88 wipe + certified circular hardware reuse",
                "Audit vendor PUE/SCI compliance against contractual SLAs",
                "Publish assured GSEI metrics in annual ESG / CSRD reports",
            ],
        },
    ]
